"""Packet parsing, safe payload redaction, and hex/ASCII formatting for NetScope."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

from backend.protocol_detector import (
    decode_tcp_flags,
    detect_protocols,
    get_icmp_type_label,
    is_http_payload,
)
from config import Config

DNS_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

# Compiled redaction patterns for potentially sensitive key/value data in plaintext payloads
_SENSITIVE_FIELDS_PATTERN = "|".join(re.escape(f) for f in Config.SENSITIVE_FIELD_NAMES)
_KV_FORM_REGEX = re.compile(
    rf"(?i)\b({_SENSITIVE_FIELDS_PATTERN})\s*([=:])\s*([^&\s;,'\"]+)"
)
_KV_JSON_REGEX = re.compile(
    rf'(?i)("(?:{_SENSITIVE_FIELDS_PATTERN})"\s*:\s*")([^"]*)(")'
)
_BEARER_REGEX = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")


def redact_text(text: str) -> tuple[str, bool]:
    """Redact common sensitive headers, tokens, and credentials from plaintext text."""
    redacted = False
    lines = text.splitlines()
    out_lines: list[str] = []

    for line in lines:
        if ":" in line:
            header_name, _, header_val = line.partition(":")
            if header_name.strip().lower() in Config.SENSITIVE_HTTP_HEADERS and header_val.strip():
                out_lines.append(f"{header_name}: [REDACTED]")
                redacted = True
                continue
        out_lines.append(line)

    result = "\n".join(out_lines)

    new_result, count = _BEARER_REGEX.subn(r"\1 [REDACTED]", result)
    if count:
        result = new_result
        redacted = True

    new_result, count = _KV_JSON_REGEX.subn(r"\1[REDACTED]\3", result)
    if count:
        result = new_result
        redacted = True

    new_result, count = _KV_FORM_REGEX.subn(r"\1\2[REDACTED]", result)
    if count:
        result = new_result
        redacted = True

    return result, redacted


def format_hex_dump(data: bytes, max_bytes: int = Config.MAX_PAYLOAD_DISPLAY_BYTES) -> list[dict[str, str]]:
    """Build a structured 16-byte-per-row hexadecimal + printable ASCII dump."""
    if not data:
        return []

    clipped = data[:max_bytes]
    rows: list[dict[str, str]] = []
    for offset in range(0, len(clipped), 16):
        chunk = clipped[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append({
            "offset": f"{offset:04x}",
            "hex": hex_part,
            "ascii": ascii_part,
        })
    return rows


def to_printable_ascii(data: bytes, max_bytes: int = Config.MAX_PAYLOAD_DISPLAY_BYTES) -> str:
    """Convert bytes to safe printable ASCII string (non-printable bytes become '.')."""
    if not data:
        return ""
    clipped = data[:max_bytes]
    return "".join(
        chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "."
        for b in clipped
    )


def _decode_dns_name(raw_name: Any) -> str:
    """Safely decode a Scapy DNS qname/rrname value into a clean string."""
    if raw_name is None:
        return ""
    if isinstance(raw_name, bytes):
        return raw_name.decode("utf-8", errors="ignore").rstrip(".")
    return str(raw_name).rstrip(".")


def _extract_dns_info(packet: Packet) -> dict[str, Any] | None:
    """Extract query and answer records from a DNS packet."""
    if not packet.haslayer(DNS):
        return None
    dns = packet[DNS]
    is_response = bool(dns.qr)
    queries: list[dict[str, Any]] = []
    answers: list[dict[str, Any]] = []

    try:
        qd = dns.qd
        if qd is not None:
            qd_list = qd if isinstance(qd, (list, tuple)) else [qd]
            for entry in qd_list[:10]:
                try:
                    qtype_val = int(getattr(entry, "qtype", 0))
                    queries.append({
                        "name": _decode_dns_name(getattr(entry, "qname", b"")),
                        "type": DNS_QTYPES.get(qtype_val, str(qtype_val)),
                        "type_code": qtype_val,
                    })
                except Exception:
                    continue
    except Exception:
        pass

    try:
        an = dns.an
        if an is not None:
            if isinstance(an, (list, tuple)):
                an_entries = an[:10]
            else:
                an_entries = []
                curr = an
                while curr is not None and len(an_entries) < min(int(dns.ancount or 10), 10):
                    an_entries.append(curr)
                    nxt = getattr(curr, "payload", None)
                    if nxt is None or not isinstance(nxt, DNSRR):
                        break
                    curr = nxt

            for entry in an_entries:
                if hasattr(entry, "rrname") and hasattr(entry, "rdata"):
                    rtype_val = int(getattr(entry, "type", 0))
                    rdata = getattr(entry, "rdata", "")
                    if isinstance(rdata, bytes):
                        rdata_str = rdata.decode("utf-8", errors="ignore").rstrip(".")
                    else:
                        rdata_str = str(rdata)
                    answers.append({
                        "name": _decode_dns_name(getattr(entry, "rrname", b"")),
                        "type": DNS_QTYPES.get(rtype_val, str(rtype_val)),
                        "data": rdata_str,
                        "ttl": int(getattr(entry, "ttl", 0)),
                    })
    except Exception:
        pass

    # Fallback if DNSQR exists directly
    if not queries and packet.haslayer(DNSQR):
        qr = packet[DNSQR]
        qtype_val = int(getattr(qr, "qtype", 0))
        queries.append({
            "name": _decode_dns_name(getattr(qr, "qname", b"")),
            "type": DNS_QTYPES.get(qtype_val, str(qtype_val)),
            "type_code": qtype_val,
        })

    return {
        "transaction_id": f"0x{int(dns.id or 0):04x}",
        "is_response": is_response,
        "role": "Response" if is_response else "Query",
        "rcode": int(dns.rcode or 0),
        "qdcount": int(dns.qdcount or 0),
        "ancount": int(dns.ancount or 0),
        "queries": queries,
        "answers": answers,
        "primary_query": queries[0]["name"] if queries else "",
    }


def _extract_http_info(payload: bytes) -> dict[str, Any] | None:
    """Extract redacted plaintext HTTP request/response line and headers."""
    if not is_http_payload(payload):
        return None
    try:
        text = payload[:Config.MAX_PAYLOAD_DISPLAY_BYTES].decode("utf-8", errors="replace")
    except Exception:
        return None

    head_section = text.split("\r\n\r\n", 1)[0]
    lines = [line for line in head_section.splitlines() if line.strip()]
    if not lines:
        return None

    start_line = lines[0][:200]
    headers: dict[str, str] = {}
    redacted_any = False

    for line in lines[1:25]:
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        key = k.strip()
        val = v.strip()
        if key.lower() in Config.SENSITIVE_HTTP_HEADERS:
            headers[key] = "[REDACTED]"
            redacted_any = True
        else:
            headers[key] = val[:200]

    is_response = start_line.startswith("HTTP/1.")
    return {
        "kind": "Response" if is_response else "Request",
        "start_line": start_line,
        "headers": headers,
        "redacted": redacted_any,
        "note": "Sensitive headers such as Authorization and Cookie are automatically redacted.",
    }


def analyze_packet(
    packet: Packet,
    interface: str = "offline",
    max_payload_bytes: int = Config.MAX_PAYLOAD_DISPLAY_BYTES,
) -> dict[str, Any]:
    """Analyze a Scapy packet into a structured, safe, JSON-serializable dictionary."""
    pkt_time = float(getattr(packet, "time", datetime.now(timezone.utc).timestamp()))
    timestamp_iso = datetime.fromtimestamp(pkt_time, tz=timezone.utc).isoformat()
    packet_len = len(packet)

    proto_info = detect_protocols(packet)
    protocol = proto_info["primary"]

    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    ttl: int | None = None
    tcp_flags: str | None = None
    dns_query: str | None = None

    layers_detail: dict[str, Any] = {}

    # Link layer: Ethernet
    if packet.haslayer(Ether):
        eth = packet[Ether]
        src_mac = str(eth.src)
        dst_mac = str(eth.dst)
        layers_detail["ethernet"] = {
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "ethertype": f"0x{int(eth.type):04x}",
        }

    # Network layer: ARP / IPv4 / IPv6
    if packet.haslayer(ARP):
        arp = packet[ARP]
        src_ip = str(arp.psrc)
        dst_ip = str(arp.pdst)
        src_mac = src_mac or str(arp.hwsrc)
        dst_mac = dst_mac or str(arp.hwdst)
        op_label = "Who-has (Request)" if int(arp.op) == 1 else "Is-at (Reply)" if int(arp.op) == 2 else f"Op {arp.op}"
        layers_detail["network"] = {
            "type": "ARP",
            "operation": op_label,
            "sender_mac": str(arp.hwsrc),
            "sender_ip": str(arp.psrc),
            "target_mac": str(arp.hwdst),
            "target_ip": str(arp.pdst),
        }
    elif packet.haslayer(IP):
        ip = packet[IP]
        src_ip = str(ip.src)
        dst_ip = str(ip.dst)
        ttl = int(ip.ttl)
        layers_detail["network"] = {
            "type": "IPv4",
            "version": int(ip.version),
            "ihl": int(ip.ihl) * 4 if ip.ihl is not None else 20,
            "ttl": ttl,
            "protocol_number": int(ip.proto),
            "total_length": int(ip.len) if ip.len is not None else packet_len,
            "identification": f"0x{int(ip.id or 0):04x}",
            "flags": str(ip.flags),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
        }
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        src_ip = str(ip6.src)
        dst_ip = str(ip6.dst)
        ttl = int(ip6.hlim)
        layers_detail["network"] = {
            "type": "IPv6",
            "version": int(ip6.version),
            "hop_limit": ttl,
            "traffic_class": int(ip6.tc),
            "flow_label": int(ip6.fl),
            "next_header": int(ip6.nh),
            "payload_length": int(ip6.plen) if ip6.plen is not None else 0,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
        }

    # Transport layer: TCP / UDP / ICMP / ICMPv6
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        decoded_flags = decode_tcp_flags(tcp.flags)
        tcp_flags = decoded_flags["raw"]
        layers_detail["transport"] = {
            "type": "TCP",
            "src_port": src_port,
            "dst_port": dst_port,
            "seq": int(tcp.seq),
            "ack": int(tcp.ack),
            "flags": decoded_flags["raw"],
            "flag_names": decoded_flags["names"],
            "window": int(tcp.window),
            "header_length": int(tcp.dataofs) * 4 if tcp.dataofs is not None else 20,
            "service_hint": proto_info.get("service_hint"),
        }
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        layers_detail["transport"] = {
            "type": "UDP",
            "src_port": src_port,
            "dst_port": dst_port,
            "length": int(udp.len) if udp.len is not None else None,
            "service_hint": proto_info.get("service_hint"),
        }
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        icmp_type = int(icmp.type)
        layers_detail["transport"] = {
            "type": "ICMP",
            "icmp_type": icmp_type,
            "icmp_type_label": get_icmp_type_label(icmp_type),
            "code": int(icmp.code),
            "id": int(getattr(icmp, "id", 0) or 0),
            "seq": int(getattr(icmp, "seq", 0) or 0),
        }
    elif proto_info["transport_protocol"] == "ICMPv6":
        layers_detail["transport"] = {
            "type": "ICMPv6",
            "description": "ICMPv6 control/neighbor discovery message",
        }

    # Payload extraction (bounded & redacted)
    raw_payload = b""
    if packet.haslayer(Raw):
        try:
            raw_payload = bytes(packet[Raw].load)
        except Exception:
            raw_payload = b""

    payload_length = len(raw_payload)
    truncated = payload_length > max_payload_bytes
    display_payload = raw_payload[:max_payload_bytes]

    # Application layer metadata
    dns_info = _extract_dns_info(packet) if protocol == "DNS" or packet.haslayer(DNS) else None
    http_info = _extract_http_info(raw_payload) if protocol == "HTTP" else None
    tls_info = proto_info.get("tls_metadata")

    redacted_flag = False
    payload_ascii = ""
    hex_dump: list[dict[str, str]] = []
    safe_raw_bytes = b""

    if tls_info is not None and tls_info.get("encrypted"):
        payload_ascii = (
            "[Encrypted TLS Application Data — NetScope does not decrypt HTTPS/TLS traffic. "
            "Only TLS record header metadata is displayed.]"
        )
        # Still show bounded raw ciphertext bytes in hex dump for educational inspection of TLS record format
        hex_dump = format_hex_dump(display_payload, max_bytes=min(128, max_payload_bytes))
    elif display_payload:
        ascii_preview = to_printable_ascii(display_payload, max_bytes=max_payload_bytes)
        payload_ascii, redacted_flag = redact_text(ascii_preview)
        if redacted_flag:
            # Redact bytes displayed in hex dump when sensitive strings were scrubbed
            safe_raw_bytes = payload_ascii.encode("ascii", errors="replace")
            hex_dump = format_hex_dump(safe_raw_bytes, max_bytes=max_payload_bytes)
        else:
            hex_dump = format_hex_dump(display_payload, max_bytes=max_payload_bytes)

    if http_info and http_info.get("redacted"):
        redacted_flag = True

    if dns_info:
        dns_query = dns_info.get("primary_query") or None
        layers_detail["application"] = {"type": "DNS", **dns_info}
    elif http_info:
        layers_detail["application"] = {"type": "HTTP", **http_info}
    elif tls_info:
        layers_detail["application"] = {"type": "TLS", **tls_info}

    # Build concise summary line similar to Wireshark's Info column
    summary = _build_summary(
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        dns_info=dns_info,
        http_info=http_info,
        tls_info=tls_info,
        layers_detail=layers_detail,
        payload_length=payload_length,
    )

    # Full bounded packet hex dump (entire frame, up to max_payload_bytes)
    frame_bytes = bytes(packet)
    frame_hex_dump = (
        format_hex_dump(safe_raw_bytes, max_bytes=max_payload_bytes)
        if redacted_flag and safe_raw_bytes
        else format_hex_dump(frame_bytes, max_bytes=max_payload_bytes)
    )

    return {
        "timestamp": timestamp_iso,
        "interface": str(interface),
        "protocol": protocol,
        "protocol_stack": proto_info["layers"],
        "network_protocol": proto_info["network_protocol"],
        "transport_protocol": proto_info["transport_protocol"],
        "app_protocol": proto_info["app_protocol"],
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": packet_len,
        "ttl": ttl,
        "tcp_flags": tcp_flags,
        "dns_query": dns_query,
        "summary": summary,
        "details": {
            "layers": layers_detail,
            "payload": {
                "length": payload_length,
                "truncated": truncated,
                "redacted": redacted_flag,
                "encrypted": bool(tls_info and tls_info.get("encrypted")),
                "ascii": payload_ascii,
                "hex_dump": hex_dump,
            },
            "frame_hex_dump": frame_hex_dump,
            "frame_truncated": len(frame_bytes) > max_payload_bytes,
            "frame_redacted": redacted_flag,
        },
    }


def _build_summary(
    *,
    protocol: str,
    src_ip: str | None,
    dst_ip: str | None,
    src_port: int | None,
    dst_port: int | None,
    tcp_flags: str | None,
    dns_info: dict[str, Any] | None,
    http_info: dict[str, Any] | None,
    tls_info: dict[str, Any] | None,
    layers_detail: dict[str, Any],
    payload_length: int,
) -> str:
    """Create a concise, educational one-line packet summary."""
    if protocol == "DNS" and dns_info:
        if dns_info["queries"]:
            q = dns_info["queries"][0]
            if dns_info["is_response"] and dns_info["answers"]:
                ans = dns_info["answers"][0]["data"]
                return f"DNS {q['type']} Response: {q['name']} → {ans}"
            return f"DNS {q['type']} {dns_info['role']}: {q['name']}"
        return f"DNS {dns_info['role']}"

    if protocol == "HTTP" and http_info:
        return f"HTTP {http_info['kind']}: {http_info['start_line']}"

    if protocol == "TLS" and tls_info:
        parts = [tls_info["record_version"]]
        if tls_info.get("handshake_type"):
            parts.append(tls_info["handshake_type"])
        else:
            parts.append(tls_info["content_type"])
        if tls_info.get("sni"):
            parts.append(f"SNI={tls_info['sni']}")
        return "TLS " + " | ".join(parts)

    if protocol == "ARP":
        net = layers_detail.get("network", {})
        if net.get("operation") == "Who-has (Request)":
            return f"Who has {dst_ip}? Tell {src_ip}"
        return f"{src_ip} is at {net.get('sender_mac', '?')}"

    if protocol == "ICMP":
        tr = layers_detail.get("transport", {})
        return f"ICMP {tr.get('icmp_type_label', 'Message')} (seq={tr.get('seq', 0)})"

    if protocol == "ICMPv6":
        return "ICMPv6 message"

    if protocol == "TCP":
        flag_str = f"[{tcp_flags}]" if tcp_flags else "[]"
        return f"{src_port} → {dst_port} {flag_str} Len={payload_length}"

    if protocol == "UDP":
        return f"{src_port} → {dst_port} Len={payload_length}"

    return f"{protocol} frame"
