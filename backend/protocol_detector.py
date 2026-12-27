"""Protocol detection helpers for NetScope.

Identifies network, transport, and application-layer metadata from Scapy
packets without decrypting encrypted traffic or modifying packets.
"""

from __future__ import annotations

import struct
from typing import Any

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

# Common ICMPv6 layer classes (optional safe lookup)
try:
    from scapy.layers.inet6 import (
        ICMPv6DestUnreach,
        ICMPv6EchoReply,
        ICMPv6EchoRequest,
        ICMPv6ND_NA,
        ICMPv6ND_NS,
        ICMPv6ND_RA,
        ICMPv6ND_RS,
        ICMPv6PacketTooBig,
        ICMPv6TimeExceeded,
        ICMPv6Unknown,
    )

    ICMPV6_LAYERS = (
        ICMPv6EchoRequest,
        ICMPv6EchoReply,
        ICMPv6ND_NS,
        ICMPv6ND_NA,
        ICMPv6ND_RS,
        ICMPv6ND_RA,
        ICMPv6DestUnreach,
        ICMPv6PacketTooBig,
        ICMPv6TimeExceeded,
        ICMPv6Unknown,
    )
except ImportError:
    ICMPV6_LAYERS = ()

TCP_FLAG_MAP = (
    ("F", "FIN"),
    ("S", "SYN"),
    ("R", "RST"),
    ("P", "PSH"),
    ("A", "ACK"),
    ("U", "URG"),
    ("E", "ECE"),
    ("C", "CWR"),
)

WELL_KNOWN_PORTS: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-ALT",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
}

HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
)

TLS_CONTENT_TYPES = {
    20: "ChangeCipherSpec",
    21: "Alert",
    22: "Handshake",
    23: "Application Data (Encrypted)",
}

TLS_VERSIONS = {
    (3, 0): "SSL 3.0",
    (3, 1): "TLS 1.0",
    (3, 2): "TLS 1.1",
    (3, 3): "TLS 1.2 / 1.3 (legacy record)",
    (3, 4): "TLS 1.3",
}

TLS_HANDSHAKE_TYPES = {
    0: "HelloRequest",
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    8: "EncryptedExtensions",
    11: "Certificate",
    12: "ServerKeyExchange",
    13: "CertificateRequest",
    14: "ServerHelloDone",
    15: "CertificateVerify",
    16: "ClientKeyExchange",
    20: "Finished",
}

ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
    12: "Parameter Problem",
    13: "Timestamp Request",
    14: "Timestamp Reply",
}


def decode_tcp_flags(flag_value: Any) -> dict[str, Any]:
    """Return both short string (e.g. 'SA') and descriptive list (['SYN', 'ACK'])."""
    short = str(flag_value or "")
    names = [label for code, label in TCP_FLAG_MAP if code in short]
    return {"raw": short, "names": names}


def get_service_name(port: int | None) -> str | None:
    """Return a friendly service name for common TCP/UDP ports."""
    if port is None:
        return None
    return WELL_KNOWN_PORTS.get(port)


def is_http_payload(payload: bytes) -> bool:
    """Check whether raw TCP payload starts with a plaintext HTTP request or response."""
    if not payload:
        return False
    return payload.startswith(b"HTTP/1.") or payload.startswith(HTTP_METHODS)


def _extract_tls_sni(handshake_body: bytes) -> str | None:
    """Safely extract Server Name Indication (SNI) from a TLS ClientHello message."""
    try:
        # ClientHello: version(2) + random(32) + session_id_len(1)
        if len(handshake_body) < 35:
            return None
        offset = 34
        session_id_len = handshake_body[offset]
        offset += 1 + session_id_len

        if offset + 2 > len(handshake_body):
            return None
        cipher_suites_len = struct.unpack("!H", handshake_body[offset:offset + 2])[0]
        offset += 2 + cipher_suites_len

        if offset + 1 > len(handshake_body):
            return None
        compression_len = handshake_body[offset]
        offset += 1 + compression_len

        if offset + 2 > len(handshake_body):
            return None
        extensions_len = struct.unpack("!H", handshake_body[offset:offset + 2])[0]
        offset += 2
        extensions_end = min(len(handshake_body), offset + extensions_len)

        while offset + 4 <= extensions_end:
            ext_type, ext_len = struct.unpack("!HH", handshake_body[offset:offset + 4])
            offset += 4
            if offset + ext_len > extensions_end:
                break
            if ext_type == 0 and ext_len >= 5:  # server_name extension
                list_len = struct.unpack("!H", handshake_body[offset:offset + 2])[0]
                ptr = offset + 2
                list_end = min(offset + ext_len, ptr + list_len)
                while ptr + 3 <= list_end:
                    name_type = handshake_body[ptr]
                    name_len = struct.unpack("!H", handshake_body[ptr + 1:ptr + 3])[0]
                    ptr += 3
                    if ptr + name_len > list_end:
                        break
                    if name_type == 0:  # host_name
                        return handshake_body[ptr:ptr + name_len].decode("ascii", errors="ignore")
                    ptr += name_len
            offset += ext_len
    except (struct.error, IndexError, ValueError):
        return None
    return None


def parse_tls_metadata(payload: bytes, sport: int | None = None, dport: int | None = None) -> dict[str, Any] | None:
    """Detect TLS record metadata without attempting to decrypt application data."""
    if not payload or len(payload) < 5:
        return None

    content_type = payload[0]
    major = payload[1]
    minor = payload[2]
    record_length = struct.unpack("!H", payload[3:5])[0]

    if content_type not in TLS_CONTENT_TYPES:
        return None
    if major != 3 or minor not in (0, 1, 2, 3, 4):
        return None
    if record_length == 0 or record_length > 18432:
        return None

    info: dict[str, Any] = {
        "detected": True,
        "content_type_code": content_type,
        "content_type": TLS_CONTENT_TYPES[content_type],
        "record_version": TLS_VERSIONS.get((major, minor), f"TLS {major}.{minor}"),
        "record_length": record_length,
        "handshake_type": None,
        "sni": None,
        "encrypted": content_type == 23,
        "note": (
            "Encrypted TLS payload cannot be decrypted automatically. "
            "Only unencrypted record/handshake metadata is shown."
        ),
    }

    # Inspect unencrypted TLS Handshake header (ClientHello/ServerHello)
    if content_type == 22 and len(payload) >= 9:
        handshake_type = payload[5]
        info["handshake_type"] = TLS_HANDSHAKE_TYPES.get(handshake_type, f"Type {handshake_type}")
        if handshake_type == 1:  # ClientHello
            hs_len = int.from_bytes(payload[6:9], "big")
            hs_body = payload[9:9 + hs_len]
            sni = _extract_tls_sni(hs_body)
            if sni:
                info["sni"] = sni
    elif content_type == 23 and (sport in (443, 8443) or dport in (443, 8443)):
        info["encrypted"] = True

    return info


def is_icmpv6_packet(packet: Packet) -> bool:
    """Return True if packet contains any ICMPv6 layer."""
    if ICMPV6_LAYERS and any(packet.haslayer(layer) for layer in ICMPV6_LAYERS):
        return True
    if packet.haslayer(IPv6) and packet[IPv6].nh == 58:
        return True
    return False


def get_icmp_type_label(icmp_type: int | None) -> str:
    """Return human-readable label for an ICMPv4 type number."""
    if icmp_type is None:
        return "Unknown"
    return ICMP_TYPES.get(icmp_type, f"Type {icmp_type}")


def detect_protocols(packet: Packet) -> dict[str, Any]:
    """Classify the protocol stack of a Scapy packet.

    Returns:
        Dictionary with keys:
          - primary: Top-most human-readable protocol label (e.g., 'DNS', 'HTTP', 'TLS', 'TCP', 'UDP', 'ICMP', 'ARP')
          - layers: Ordered list of detected protocol names
          - link_protocol: e.g. 'Ethernet' or None
          - network_protocol: e.g. 'IPv4', 'IPv6', 'ARP', or None
          - transport_protocol: e.g. 'TCP', 'UDP', 'ICMP', 'ICMPv6', or None
          - app_protocol: e.g. 'DNS', 'HTTP', 'TLS', or None
          - tls_metadata: Dict if TLS record metadata was detected, else None
    """
    layers: list[str] = []
    link_protocol: str | None = None
    network_protocol: str | None = None
    transport_protocol: str | None = None
    app_protocol: str | None = None
    tls_metadata: dict[str, Any] | None = None

    if packet.haslayer(Ether):
        link_protocol = "Ethernet"
        layers.append("Ethernet")

    if packet.haslayer(ARP):
        network_protocol = "ARP"
        layers.append("ARP")
    elif packet.haslayer(IP):
        network_protocol = "IPv4"
        layers.append("IPv4")
    elif packet.haslayer(IPv6):
        network_protocol = "IPv6"
        layers.append("IPv6")

    sport: int | None = None
    dport: int | None = None

    if packet.haslayer(TCP):
        transport_protocol = "TCP"
        layers.append("TCP")
        sport = int(packet[TCP].sport)
        dport = int(packet[TCP].dport)
    elif packet.haslayer(UDP):
        transport_protocol = "UDP"
        layers.append("UDP")
        sport = int(packet[UDP].sport)
        dport = int(packet[UDP].dport)
    elif packet.haslayer(ICMP):
        transport_protocol = "ICMP"
        layers.append("ICMP")
    elif is_icmpv6_packet(packet):
        transport_protocol = "ICMPv6"
        layers.append("ICMPv6")

    # Application-layer identification
    payload_bytes = b""
    if packet.haslayer(Raw):
        try:
            payload_bytes = bytes(packet[Raw].load)
        except Exception:
            payload_bytes = b""

    if packet.haslayer(DNS) or (transport_protocol in ("UDP", "TCP") and (sport == 53 or dport == 53)):
        app_protocol = "DNS"
        layers.append("DNS")
    elif transport_protocol == "TCP":
        if is_http_payload(payload_bytes):
            app_protocol = "HTTP"
            layers.append("HTTP")
        else:
            tls_metadata = parse_tls_metadata(payload_bytes, sport=sport, dport=dport)
            if tls_metadata is not None:
                app_protocol = "TLS"
                layers.append("TLS")
            elif sport in (443, 8443) or dport in (443, 8443):
                # Encrypted port traffic with no plaintext record header (e.g. control packet)
                # Leave primary as TCP if no TLS record is present, while noting service hint.
                pass

    primary = app_protocol or transport_protocol or network_protocol or link_protocol or "OTHER"

    return {
        "primary": primary,
        "layers": layers,
        "link_protocol": link_protocol,
        "network_protocol": network_protocol,
        "transport_protocol": transport_protocol,
        "app_protocol": app_protocol,
        "tls_metadata": tls_metadata,
        "service_hint": get_service_name(dport) or get_service_name(sport),
    }
