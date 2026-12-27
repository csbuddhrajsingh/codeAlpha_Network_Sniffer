"""Unit tests for NetScope packet analyzer and payload redaction."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, IP, IPv6, Ether, Raw, TCP, UDP

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.packet_analyzer import analyze_packet, format_hex_dump, redact_text


def test_packet_size_and_headers():
    pkt = (
        Ether(src="08:00:27:11:22:33", dst="52:54:00:aa:bb:cc")
        / IP(src="192.168.1.20", dst="93.184.216.34", ttl=64)
        / TCP(sport=54321, dport=80, flags="S", seq=100, ack=0)
    )
    result = analyze_packet(pkt, interface="eth0")
    assert result["length"] == len(pkt)
    assert result["interface"] == "eth0"
    assert result["src_mac"] == "08:00:27:11:22:33"
    assert result["dst_mac"] == "52:54:00:aa:bb:cc"
    assert result["src_ip"] == "192.168.1.20"
    assert result["dst_ip"] == "93.184.216.34"
    assert result["src_port"] == 54321
    assert result["dst_port"] == 80
    assert result["ttl"] == 64
    assert result["tcp_flags"] == "S"
    assert result["details"]["layers"]["ethernet"]["ethertype"] == "0x0800"
    assert result["details"]["layers"]["transport"]["flag_names"] == ["SYN"]


def test_ipv6_packet_analysis():
    pkt = Ether() / IPv6(src="2001:db8::10", dst="2001:db8::20", hlim=55) / UDP(sport=12345, dport=5353) / Raw(load=b"mdns")
    result = analyze_packet(pkt, interface="wlan0")
    assert result["network_protocol"] == "IPv6"
    assert result["src_ip"] == "2001:db8::10"
    assert result["dst_ip"] == "2001:db8::20"
    assert result["ttl"] == 55
    assert result["length"] == len(pkt)


def test_dns_query_and_answer_analysis():
    pkt = (
        Ether()
        / IP(src="8.8.8.8", dst="192.168.1.15")
        / UDP(sport=53, dport=55555)
        / DNS(
            id=0x1234,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname="example.com", qtype="A"),
            an=DNSRR(rrname="example.com", type="A", ttl=300, rdata="93.184.216.34"),
        )
    )
    result = analyze_packet(pkt)
    assert result["protocol"] == "DNS"
    assert result["dns_query"] == "example.com"
    app = result["details"]["layers"]["application"]
    assert app["is_response"] is True
    assert app["queries"][0]["name"] == "example.com"
    assert app["answers"][0]["data"] == "93.184.216.34"


def test_http_sensitive_data_redaction():
    raw_http = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: lab.local\r\n"
        b"Authorization: Bearer super-secret-jwt-token\r\n"
        b"Cookie: sessionid=abc987654\r\n\r\n"
        b"username=student&password=MySecretPassword123"
    )
    pkt = Ether() / IP(src="10.0.0.5", dst="10.0.0.6") / TCP(sport=44444, dport=80, flags="PA") / Raw(load=raw_http)
    result = analyze_packet(pkt)
    payload = result["details"]["payload"]
    assert payload["redacted"] is True
    assert "super-secret-jwt-token" not in payload["ascii"]
    assert "abc987654" not in payload["ascii"]
    assert "MySecretPassword123" not in payload["ascii"]
    assert "[REDACTED]" in payload["ascii"]

    headers = result["details"]["layers"]["application"]["headers"]
    assert headers["Authorization"] == "[REDACTED]"
    assert headers["Cookie"] == "[REDACTED]"


def test_tls_encrypted_payload_not_exposed_as_plaintext():
    encrypted = b"\x17\x03\x03" + struct.pack("!H", 24) + bytes(range(24))
    pkt = Ether() / IP(src="93.184.216.34", dst="192.168.1.15") / TCP(sport=443, dport=51234, flags="PA") / Raw(load=encrypted)
    result = analyze_packet(pkt)
    assert result["protocol"] == "TLS"
    assert result["details"]["payload"]["encrypted"] is True
    assert "does not decrypt" in result["details"]["payload"]["ascii"].lower()


def test_hex_dump_and_text_redaction_helpers():
    rows = format_hex_dump(b"Hello NetScope!\x00\x01")
    assert len(rows) == 2
    assert rows[0]["offset"] == "0000"
    assert "48 65 6c 6c 6f" in rows[0]["hex"]
    assert rows[0]["ascii"].startswith("Hello NetScope!.")

    cleaned, changed = redact_text('{"api_key": "xyz123secret"}')
    assert changed is True
    assert "xyz123secret" not in cleaned
    assert "[REDACTED]" in cleaned
