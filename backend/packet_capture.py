"""Background-threaded Scapy packet capture engine for NetScope.

Captures packets ONLY on user-selected authorized network interfaces and
provides offline PCAP loading for safe educational labs without root access.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

from scapy.all import conf, get_if_addr, get_if_list, rdpcap, sniff
from scapy.packet import Packet

from backend.packet_analyzer import analyze_packet
from backend.packet_storage import PacketStorage
from config import Config

logger = logging.getLogger(__name__)

# Basic allowlist regex for BPF filter expressions to reject obviously malformed/unsafe inputs
_BPF_ALLOWED_REGEX = re.compile(r"^[a-zA-Z0-9\s.:/\-_()=!<>|&]+$")


def validate_bpf_filter(bpf_filter: str | None) -> str:
    """Validate and normalize an optional BPF capture filter."""
    if not bpf_filter:
        return ""
    cleaned = bpf_filter.strip()
    if len(cleaned) > 256:
        raise ValueError("BPF filter must be 256 characters or fewer.")
    if not _BPF_ALLOWED_REGEX.match(cleaned):
        raise ValueError("BPF filter contains unsupported characters.")
    return cleaned


def list_network_interfaces() -> list[dict[str, Any]]:
    """Safely enumerate available network interfaces on Linux/Parrot OS."""
    names: list[str] = []
    try:
        names = list(get_if_list())
    except Exception as exc:
        logger.warning("Scapy get_if_list() failed: %s", exc)

    if not names:
        sys_net = Path("/sys/class/net")
        if sys_net.exists():
            names = sorted(p.name for p in sys_net.iterdir())

    interfaces: list[dict[str, Any]] = []
    for name in names:
        ip_addr = "N/A"
        try:
            addr = get_if_addr(name)
            if addr and addr != "0.0.0.0":
                ip_addr = addr
        except Exception:
            pass

        is_loopback = name == "lo" or name.startswith("lo")
        operstate = "unknown"
        state_file = Path("/sys/class/net") / name / "operstate"
        if state_file.exists():
            try:
                operstate = state_file.read_text(encoding="utf-8").strip()
            except OSError:
                pass

        interfaces.append({
            "name": name,
            "ip": ip_addr,
            "loopback": is_loopback,
            "state": operstate,
            "label": f"{name} ({ip_addr})" + (" [Loopback]" if is_loopback else ""),
        })

    # Prefer active non-loopback interfaces first
    interfaces.sort(key=lambda item: (item["loopback"], item["state"] != "up", item["name"]))
    return interfaces


def check_capture_privileges() -> tuple[bool, str]:
    """Check whether the current process likely has packet capture permissions."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True, "Running with root privileges."
    return (
        False,
        "Not running as root. Live capture requires CAP_NET_RAW/CAP_NET_ADMIN capabilities "
        "or sudo. You can still load offline PCAP files without elevated privileges.",
    )


class PacketCaptureManager:
    """Manages non-blocking background packet capture and raw PCAP buffering."""

    def __init__(
        self,
        storage: PacketStorage,
        on_packet: Callable[[dict[str, Any]], None] | None = None,
        on_status: Callable[[dict[str, Any]], None] | None = None,
        on_error: Callable[[str], None] | None = None,
        max_buffer: int = Config.MAX_PCAP_BUFFER_PACKETS,
    ) -> None:
        self.storage = storage
        self.on_packet = on_packet
        self.on_status = on_status
        self.on_error = on_error

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._running = False
        self._interface: str | None = None
        self._bpf_filter: str = ""
        self._started_at: float | None = None
        self._session_packet_count = 0
        self._last_error: str | None = None
        self._packet_timestamps: deque[float] = deque(maxlen=500)
        self._raw_buffer: deque[Packet] = deque(maxlen=max(50, int(max_buffer)))

    def get_status(self) -> dict[str, Any]:
        """Return current capture engine status."""
        with self._lock:
            now = time.time()
            # Packets per second over the last 5 seconds
            recent = sum(1 for ts in self._packet_timestamps if now - ts <= 5.0)
            pps = round(recent / 5.0, 1)
            uptime = round(now - self._started_at, 1) if (self._running and self._started_at) else 0.0
            has_priv, priv_note = check_capture_privileges()
            return {
                "running": self._running,
                "interface": self._interface,
                "bpf_filter": self._bpf_filter,
                "session_packets": self._session_packet_count,
                "total_stored": self.storage.count_packets(),
                "pcap_buffer_count": len(self._raw_buffer),
                "packets_per_sec": pps,
                "uptime_seconds": uptime,
                "last_error": self._last_error,
                "has_capture_privileges": has_priv,
                "privilege_note": priv_note,
            }

    def get_raw_packets(self) -> list[Packet]:
        """Return a snapshot list of buffered Scapy raw packets for PCAP export."""
        with self._lock:
            return list(self._raw_buffer)

    def clear_raw_buffer(self) -> None:
        """Clear in-memory raw packet buffer."""
        with self._lock:
            self._raw_buffer.clear()
            self._packet_timestamps.clear()
            self._session_packet_count = 0

    def start_capture(self, interface: str, bpf_filter: str | None = None) -> tuple[bool, str]:
        """Validate interface and start background live packet capture."""
        if not interface or not isinstance(interface, str):
            return False, "Please select a valid network interface."

        iface_name = interface.strip()
        available = {iface["name"] for iface in list_network_interfaces()}
        if available and iface_name not in available:
            return False, f"Invalid interface '{iface_name}'. Available interfaces: {', '.join(sorted(available))}"

        try:
            clean_filter = validate_bpf_filter(bpf_filter)
        except ValueError as exc:
            return False, str(exc)

        with self._lock:
            if self._running:
                return False, f"Capture is already running on interface '{self._interface}'."

            self._stop_event.clear()
            self._interface = iface_name
            self._bpf_filter = clean_filter
            self._session_packet_count = 0
            self._started_at = time.time()
            self._last_error = None
            self._running = True

            self._thread = threading.Thread(
                target=self._capture_worker,
                args=(iface_name, clean_filter),
                name=f"netscope-capture-{iface_name}",
                daemon=True,
            )
            self._thread.start()

        self._emit_status()
        return True, f"Started live capture on '{iface_name}'."

    def stop_capture(self) -> tuple[bool, str]:
        """Signal the background capture thread to stop cleanly."""
        with self._lock:
            if not self._running:
                return True, "Capture is already stopped."
            self._stop_event.set()
            thread = self._thread

        if thread and thread.is_alive():
            thread.join(timeout=3.0)

        with self._lock:
            self._running = False
            self._thread = None

        self._emit_status()
        return True, "Packet capture stopped."

    def _capture_worker(self, interface: str, bpf_filter: str) -> None:
        """Worker loop executed in a daemon thread."""
        def _handle_packet(pkt: Packet) -> None:
            if self._stop_event.is_set():
                return
            self._process_packet(pkt, interface=interface)

        try:
            # Ensure Scapy uses libpcap when available for smoother BPF filtering on Linux
            sniff_kwargs: dict[str, Any] = {
                "iface": interface,
                "prn": _handle_packet,
                "store": False,
                "stop_filter": lambda _: self._stop_event.is_set(),
                "timeout": None,
            }
            if bpf_filter:
                sniff_kwargs["filter"] = bpf_filter
            if Config.MAX_CAPTURE_SECONDS > 0:
                sniff_kwargs["timeout"] = Config.MAX_CAPTURE_SECONDS

            sniff(**sniff_kwargs)
        except PermissionError:
            msg = (
                "Permission denied while opening raw socket. Run with sudo or grant capabilities: "
                "sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)"
            )
            self._record_error(msg)
        except OSError as exc:
            if exc.errno in (1, 13):
                msg = (
                    "Insufficient permissions for live packet capture. "
                    "Use sudo or setcap cap_net_raw,cap_net_admin=eip on your Python binary, "
                    "or load the included offline sample PCAP."
                )
            else:
                msg = f"Network interface error on '{interface}': {exc}"
            self._record_error(msg)
        except Exception as exc:
            self._record_error(f"Packet capture stopped unexpectedly: {exc}")
        finally:
            with self._lock:
                self._running = False
                self._thread = None
            self._emit_status()

    def _process_packet(self, packet: Packet, interface: str, emit: bool = True) -> dict[str, Any] | None:
        """Analyze, persist, buffer, and optionally emit a single packet."""
        try:
            analyzed = analyze_packet(packet, interface=interface)
            saved = self.storage.save_packet(analyzed)
            saved["details"] = analyzed["details"]  # attach for live detail preview if needed
            with self._lock:
                self._raw_buffer.append(packet)
                self._session_packet_count += 1
                self._packet_timestamps.append(time.time())
            if emit and self.on_packet:
                # Emit lightweight summary dict to keep WebSocket messages fast
                summary_event = {k: v for k, v in saved.items() if k != "details"}
                self.on_packet(summary_event)
            return saved
        except Exception as exc:
            logger.debug("Skipping malformed packet: %s", exc)
            return None

    def load_pcap_file(self, filepath: str | Path, interface_label: str = "offline-pcap", max_packets: int = 1000) -> dict[str, Any]:
        """Safely load an offline PCAP/PCAPNG file into NetScope."""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"PCAP file not found: {path}")
        if path.suffix.lower() not in Config.ALLOWED_PCAP_EXTENSIONS:
            raise ValueError("Unsupported file type. Allowed: .pcap, .pcapng, .cap")

        raw_packets = list(rdpcap(str(path)))[:max(1, int(max_packets))]
        analyzed_batch: list[dict[str, Any]] = []
        for pkt in raw_packets:
            try:
                analyzed_batch.append(analyze_packet(pkt, interface=interface_label))
            except Exception as exc:
                logger.debug("Skipping malformed offline packet: %s", exc)

        saved_records = self.storage.save_packets_batch(analyzed_batch)
        with self._lock:
            for pkt in raw_packets:
                self._raw_buffer.append(pkt)
            self._session_packet_count += len(saved_records)
            now = time.time()
            for _ in saved_records[-20:]:
                self._packet_timestamps.append(now)

        if self.on_status:
            self._emit_status()

        return {
            "file": path.name,
            "loaded_count": len(saved_records),
            "packets": saved_records[-20:],
        }

    def _record_error(self, message: str) -> None:
        logger.warning("Capture error: %s", message)
        with self._lock:
            self._last_error = message
            self._running = False
        if self.on_error:
            self.on_error(message)

    def _emit_status(self) -> None:
        if self.on_status:
            try:
                self.on_status(self.get_status())
            except Exception as exc:
                logger.debug("Status callback error: %s", exc)
