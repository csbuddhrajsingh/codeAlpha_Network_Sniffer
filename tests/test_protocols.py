"""Unit tests for NetScope protocol detection."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, Ether, Raw, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.protocol_detector import decode_tcp_flags, detect_protocols, parse_tls_metadata


def _sample_tls_client_hello(sni: str = "netscope.local") -> bytes:
    sni_bytes = sni.encode("ascii")
    entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sn_list = struct.pack("!H", len(entry)) + entry
    sn_ext = struct.pack("!HH", 0, len(sn_list)) + sn_list
    exts = struct.pack("!H", len(sn_ext)) + sn_ext
    body = b"\x03\x03" + (b"\x22" * 32) + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def test_ipv4_tcp_detection():
    pkt = Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50000, dport=8080, flags="SA")
    info = detect_protocols(pkt)
    assert info["network_protocol"] == "IPv4"
    assert info["transport_protocol"] == "TCP"
    assert info["primary"] == "TCP"
    assert "Ethernet" in info["layers"]
    assert "IPv4" in info["layers"]
    assert "TCP" in info["layers"]


def test_ipv6_tcp_detection():
    pkt = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=40000, dport=22, flags="S")
    info = detect_protocols(pkt)
    assert info["network_protocol"] == "IPv6"
    assert info["transport_protocol"] == "TCP"
    assert info["primary"] == "TCP"
    assert info["service_hint"] == "SSH"


def test_udp_detection():
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=45000, dport=9000) / Raw(load=b"hello")
    info = detect_protocols(pkt)
    assert info["network_protocol"] == "IPv4"
    assert info["transport_protocol"] == "UDP"
    assert info["primary"] == "UDP"


def test_icmp_and_icmpv6_detection():
    pkt4 = Ether() / IP(src="10.0.0.1", dst="8.8.8.8") / ICMP(type=8, code=0)
    info4 = detect_protocols(pkt4)
    assert info4["transport_protocol"] == "ICMP"
    assert info4["primary"] == "ICMP"

    pkt6 = Ether() / IPv6(src="fe80::1", dst="ff02::1") / ICMPv6EchoRequest(id=1, seq=1)
    info6 = detect_protocols(pkt6)
    assert info6["transport_protocol"] == "ICMPv6"
    assert info6["primary"] == "ICMPv6"


def test_dns_detection():
    pkt = Ether() / IP(src="192.168.1.5", dst="8.8.8.8") / UDP(sport=53211, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    info = detect_protocols(pkt)
    assert info["app_protocol"] == "DNS"
    assert info["primary"] == "DNS"


def test_http_detection():
    req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    pkt = Ether() / IP(src="192.168.1.5", dst="93.184.216.34") / TCP(sport=51000, dport=80, flags="PA") / Raw(load=req)
    info = detect_protocols(pkt)
    assert info["app_protocol"] == "HTTP"
    assert info["primary"] == "HTTP"


def test_tls_metadata_and_sni_detection():
    hello = _sample_tls_client_hello("docs.example.org")
    pkt = Ether() / IP(src="192.168.1.5", dst="93.184.216.34") / TCP(sport=51001, dport=443, flags="PA") / Raw(load=hello)
    info = detect_protocols(pkt)
    assert info["primary"] == "TLS"
    assert info["tls_metadata"] is not None
    assert info["tls_metadata"]["handshake_type"] == "ClientHello"
    assert info["tls_metadata"]["sni"] == "docs.example.org"
    assert info["tls_metadata"]["encrypted"] is False

    app_data = b"\x17\x03\x03" + struct.pack("!H", 16) + b"\xaa" * 16
    tls_app = parse_tls_metadata(app_data, sport=443, dport=51001)
    assert tls_app is not None
    assert tls_app["encrypted"] is True
    assert "cannot be decrypted" in tls_app["note"].lower()


def test_arp_and_tcp_flags():
    pkt = Ether() / ARP(op=1, psrc="192.168.1.2", pdst="192.168.1.1")
    info = detect_protocols(pkt)
    assert info["primary"] == "ARP"

    flags = decode_tcp_flags("SPA")
    assert "SYN" in flags["names"]
    assert "PSH" in flags["names"]
    assert "ACK" in flags["names"]
