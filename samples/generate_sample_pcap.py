"""Generate an offline sample PCAP file for safe NetScope testing and learning.

Creates synthetic Ethernet/IPv4/IPv6/TCP/UDP/ICMP/DNS/HTTP/TLS/ARP packets
without touching any live network interface.
"""

from __future__ import annotations

import struct
import time
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, IPv6, Ether, Raw, TCP, UDP, wrpcap
from scapy.layers.inet6 import ICMPv6EchoRequest


def _build_tls_client_hello(sni: str = "example.com") -> bytes:
    """Build a minimal syntactically valid TLS 1.2/1.3 ClientHello with SNI."""
    sni_bytes = sni.encode("ascii")
    # server_name extension (type 0x0000)
    sn_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sn_list = struct.pack("!H", len(sn_entry)) + sn_entry
    sn_ext = struct.pack("!HH", 0, len(sn_list)) + sn_list
    extensions = struct.pack("!H", len(sn_ext)) + sn_ext

    # ClientHello body: legacy_version(2) + random(32) + session_id_len(1) + ciphers + compression + exts
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", 4) + b"\x13\x01\xc0\x2f"
        + b"\x01\x00"
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _build_tls_app_data(size: int = 48) -> bytes:
    """Build a synthetic TLS Application Data record (opaque ciphertext)."""
    ciphertext = bytes((i * 37 + 13) % 256 for i in range(size))
    return b"\x17\x03\x03" + struct.pack("!H", len(ciphertext)) + ciphertext


def generate_sample_packets() -> list:
    """Build a diverse list of educational packets."""
    base_time = time.time() - 60
    packets = []

    def add(pkt, offset: float):
        pkt.time = base_time + offset
        packets.append(pkt)

    client_mac = "08:00:27:ab:cd:01"
    router_mac = "52:54:00:12:35:02"
    client_ip = "192.168.1.15"
    gateway_ip = "192.168.1.1"
    dns_ip = "8.8.8.8"
    web_ip = "93.184.216.34"
    api_ip = "10.0.0.25"

    # 1. ARP request & reply
    add(Ether(src=client_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=client_ip, hwsrc=client_mac, pdst=gateway_ip), 0.1)
    add(Ether(src=router_mac, dst=client_mac) / ARP(op=2, psrc=gateway_ip, hwsrc=router_mac, pdst=client_ip, hwdst=client_mac), 0.3)

    # 2. DNS queries & responses
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=dns_ip, ttl=64) / UDP(sport=54120, dport=53) / DNS(id=0x1A2B, rd=1, qd=DNSQR(qname="example.com", qtype="A")), 1.0)
    add(Ether(src=router_mac, dst=client_mac) / IP(src=dns_ip, dst=client_ip, ttl=57) / UDP(sport=53, dport=54120) / DNS(id=0x1A2B, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname="example.com", qtype="A"), an=DNSRR(rrname="example.com", type="A", ttl=300, rdata=web_ip)), 1.4)
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=dns_ip, ttl=64) / UDP(sport=54121, dport=53) / DNS(id=0x1A2C, rd=1, qd=DNSQR(qname="docs.python.org", qtype="AAAA")), 2.0)
    add(Ether(src=router_mac, dst=client_mac) / IP(src=dns_ip, dst=client_ip, ttl=57) / UDP(sport=53, dport=54121) / DNS(id=0x1A2C, qr=1, rd=1, ra=1, qd=DNSQR(qname="docs.python.org", qtype="AAAA"), an=DNSRR(rrname="docs.python.org", type="AAAA", ttl=600, rdata="2a04:4e42:200::223")), 2.3)

    # 3. ICMP ping/pong
    for seq in range(1, 4):
        add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=dns_ip, ttl=64) / ICMP(type=8, code=0, id=100, seq=seq) / Raw(load=b"netscope-ping-data"), 3.0 + seq)
        add(Ether(src=router_mac, dst=client_mac) / IP(src=dns_ip, dst=client_ip, ttl=115) / ICMP(type=0, code=0, id=100, seq=seq) / Raw(load=b"netscope-ping-data"), 3.2 + seq)

    # 4. TCP 3-way handshake to HTTP server
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=web_ip, ttl=64) / TCP(sport=49200, dport=80, flags="S", seq=1000), 8.0)
    add(Ether(src=router_mac, dst=client_mac) / IP(src=web_ip, dst=client_ip, ttl=54) / TCP(sport=80, dport=49200, flags="SA", seq=5000, ack=1001), 8.2)
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=web_ip, ttl=64) / TCP(sport=49200, dport=80, flags="A", seq=1001, ack=5001), 8.3)

    # 5. HTTP Request (includes fake header to demonstrate automatic redaction!)
    http_req = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: NetScope-Lab/1.0\r\n"
        b"Authorization: Bearer fake-demo-token-should-be-redacted\r\n"
        b"Cookie: sessionid=demo123456\r\n"
        b"Accept: text/html\r\n\r\n"
    )
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=web_ip, ttl=64) / TCP(sport=49200, dport=80, flags="PA", seq=1001, ack=5001) / Raw(load=http_req), 8.5)

    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html; charset=UTF-8\r\n"
        b"Content-Length: 42\r\n"
        b"Server: ECS\r\n\r\n"
        b"<html><body>Hello from Example</body></html>"
    )
    add(Ether(src=router_mac, dst=client_mac) / IP(src=web_ip, dst=client_ip, ttl=54) / TCP(sport=80, dport=49200, flags="PA", seq=5001, ack=1001 + len(http_req)) / Raw(load=http_resp), 8.9)

    # TCP FIN teardown
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=web_ip, ttl=64) / TCP(sport=49200, dport=80, flags="FA", seq=1001 + len(http_req), ack=5001 + len(http_resp)), 9.5)
    add(Ether(src=router_mac, dst=client_mac) / IP(src=web_ip, dst=client_ip, ttl=54) / TCP(sport=80, dport=49200, flags="FA", seq=5001 + len(http_resp), ack=1002 + len(http_req)), 9.7)

    # 6. TLS Handshake + Encrypted Application Data
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=web_ip, ttl=64) / TCP(sport=50122, dport=443, flags="S", seq=2000), 12.0)
    add(Ether(src=router_mac, dst=client_mac) / IP(src=web_ip, dst=client_ip, ttl=54) / TCP(sport=443, dport=50122, flags="SA", seq=7000, ack=2001), 12.2)
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=web_ip, ttl=64) / TCP(sport=50122, dport=443, flags="PA", seq=2001, ack=7001) / Raw(load=_build_tls_client_hello("secure.example.com")), 12.5)
    add(Ether(src=router_mac, dst=client_mac) / IP(src=web_ip, dst=client_ip, ttl=54) / TCP(sport=443, dport=50122, flags="PA", seq=7001, ack=2100) / Raw(load=_build_tls_app_data(64)), 12.9)
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=web_ip, ttl=64) / TCP(sport=50122, dport=443, flags="PA", seq=2100, ack=7070) / Raw(load=_build_tls_app_data(48)), 13.3)

    # 7. UDP NTP-like traffic & internal lab traffic
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst="129.6.15.28", ttl=64) / UDP(sport=44512, dport=123) / Raw(load=b"\x1b" + b"\x00" * 47), 16.0)
    add(Ether(src=router_mac, dst=client_mac) / IP(src="129.6.15.28", dst=client_ip, ttl=50) / UDP(sport=123, dport=44512) / Raw(load=b"\x1c" + b"\x00" * 47), 16.3)
    add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=api_ip, ttl=64) / UDP(sport=51000, dport=9000) / Raw(load=b"telemetry ping status=ok"), 18.0)

    # 8. IPv6 + ICMPv6 & IPv6 TCP
    add(Ether(src=client_mac, dst=router_mac) / IPv6(src="fe80::10", dst="ff02::1", hlim=64) / ICMPv6EchoRequest(id=1, seq=1), 20.0)
    add(Ether(src=client_mac, dst=router_mac) / IPv6(src="2001:db8::15", dst="2001:db8::100", hlim=64) / TCP(sport=52000, dport=22, flags="S", seq=3000), 21.0)
    add(Ether(src=router_mac, dst=client_mac) / IPv6(src="2001:db8::100", dst="2001:db8::15", hlim=58) / TCP(sport=22, dport=52000, flags="SA", seq=9000, ack=3001), 21.3)

    # 9. More DNS + TCP burst for nice charts
    domains = ["github.com", "parrotsec.org", "cloudflare.com", "debian.org"]
    for i, domain in enumerate(domains):
        t = 24.0 + i * 1.5
        add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=dns_ip, ttl=64) / UDP(sport=55000 + i, dport=53) / DNS(id=0x2000 + i, rd=1, qd=DNSQR(qname=domain, qtype="A")), t)
        add(Ether(src=router_mac, dst=client_mac) / IP(src=dns_ip, dst=client_ip, ttl=57) / UDP(sport=53, dport=55000 + i) / DNS(id=0x2000 + i, qr=1, rd=1, ra=1, qd=DNSQR(qname=domain, qtype="A"), an=DNSRR(rrname=domain, type="A", ttl=120, rdata=f"198.51.100.{10 + i}")), t + 0.3)
        add(Ether(src=client_mac, dst=router_mac) / IP(src=client_ip, dst=f"198.51.100.{10 + i}", ttl=64) / TCP(sport=56000 + i, dport=443, flags="PA", seq=100 + i, ack=200 + i) / Raw(load=_build_tls_client_hello(domain)), t + 0.6)

    return packets


def main() -> None:
    out_path = Path(__file__).resolve().parent / "sample_traffic.pcap"
    packets = generate_sample_packets()
    wrpcap(str(out_path), packets)
    print(f"Generated {len(packets)} synthetic packets at {out_path}")


if __name__ == "__main__":
    main()
