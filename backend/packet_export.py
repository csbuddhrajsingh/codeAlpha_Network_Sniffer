"""Export helpers for NetScope (CSV, JSON, and authorized PCAP files)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from scapy.packet import Packet
from scapy.utils import wrpcap

from config import Config, EXPORTS_DIR

CSV_COLUMNS = [
    "id",
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "src_port",
    "dst_port",
    "length",
    "src_mac",
    "dst_mac",
    "ttl",
    "tcp_flags",
    "dns_query",
    "interface",
    "summary",
]


def _sanitize_csv_cell(value: Any) -> str:
    """Protect exported CSV files against spreadsheet formula injection."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def generate_export_filename(prefix: str, extension: str) -> str:
    """Generate a safe timestamped export filename."""
    safe_prefix = "".join(ch for ch in prefix if ch.isalnum() or ch in ("_", "-")) or "netscope_capture"
    safe_ext = extension.lstrip(".").lower()
    if safe_ext not in {"csv", "json", "pcap"}:
        raise ValueError(f"Unsupported export extension: {extension}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"{safe_prefix}_{stamp}.{safe_ext}"


def export_packets_to_csv(packets: Iterable[dict[str, Any]]) -> str:
    """Serialize packet metadata rows into an RFC-4180 CSV string."""
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for pkt in packets:
        writer.writerow([_sanitize_csv_cell(pkt.get(col, "")) for col in CSV_COLUMNS])
    return output.getvalue()


def export_packets_to_json(packets: Iterable[dict[str, Any]], metadata: dict[str, Any] | None = None) -> str:
    """Serialize packet records (including analyzed details) to formatted JSON."""
    packet_list = list(packets)
    payload = {
        "application": Config.APP_NAME,
        "version": Config.APP_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "packet_count": len(packet_list),
        "security_notice": (
            "Sensitive HTTP headers/credentials are redacted automatically. "
            "Encrypted HTTPS/TLS payloads are not decrypted."
        ),
        "metadata": metadata or {},
        "packets": packet_list,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def export_packets_to_pcap(raw_packets: Iterable[Packet], output_path: Path | None = None) -> Path:
    """Save authorized captured Scapy packets to a PCAP file."""
    packets = list(raw_packets)
    if not packets:
        raise ValueError("No raw packets available in the capture buffer to export as PCAP.")

    if output_path is None:
        EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        output_path = EXPORTS_DIR / generate_export_filename("netscope_capture", "pcap")
    else:
        output_path = Path(output_path).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)

    wrpcap(str(output_path), packets)
    return output_path
