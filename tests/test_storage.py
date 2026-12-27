"""Unit tests for SQLite storage, packet filtering, exports, and Flask API."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from scapy.all import DNS, DNSQR, ICMP, IP, Ether, Raw, TCP, UDP

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from backend.packet_analyzer import analyze_packet
from backend.packet_export import (
    export_packets_to_csv,
    export_packets_to_json,
    export_packets_to_pcap,
)
from backend.packet_storage import PacketStorage
from config import TestingConfig


def _make_sample_analyzed() -> list[dict]:
    pkts = [
        Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50001, dport=80, flags="S"),
        Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(rd=1, qd=DNSQR(qname="test.org")),
        Ether() / IP(src="192.168.1.12", dst="8.8.8.8") / ICMP(type=8, code=0),
        Ether() / IP(src="10.0.0.5", dst="10.0.0.6") / UDP(sport=40000, dport=9000) / Raw(load=b"ping"),
    ]
    return [analyze_packet(p, interface="eth0") for p in pkts]


def test_storage_save_query_and_filtering():
    storage = PacketStorage(database_url="sqlite:///:memory:", max_packets=500)
    saved = storage.save_packets_batch(_make_sample_analyzed())
    assert len(saved) == 4
    assert storage.count_packets() == 4

    # Filter by protocol
    tcp_res = storage.get_packets(protocol="TCP")
    assert tcp_res["total"] == 1
    assert tcp_res["packets"][0]["dst_port"] == 80

    dns_res = storage.get_packets(protocol="DNS")
    assert dns_res["total"] == 1
    assert dns_res["packets"][0]["dns_query"] == "test.org"

    icmp_res = storage.get_packets(protocol="ICMP")
    assert icmp_res["total"] == 1

    # Filter by source IP & port
    ip_res = storage.get_packets(src_ip="192.168.1.10")
    assert ip_res["total"] == 2

    port_res = storage.get_packets(dst_port=53)
    assert port_res["total"] == 1

    # Search term
    search_res = storage.get_packets(search="test.org")
    assert search_res["total"] == 1

    # Fetch single packet details
    detail = storage.get_packet_by_id(saved[0]["id"])
    assert detail is not None
    assert "details" in detail
    assert detail["details"]["layers"]["network"]["type"] == "IPv4"


def test_storage_statistics_and_cleanup():
    storage = PacketStorage(database_url="sqlite:///:memory:", max_packets=150)
    storage.save_packets_batch(_make_sample_analyzed())
    stats = storage.get_statistics()
    assert stats["total_packets"] == 4
    assert stats["tcp_count"] == 1
    assert stats["udp_count"] == 2  # UDP + DNS
    assert stats["icmp_count"] == 1
    assert stats["total_bytes"] > 0

    analysis = storage.get_ip_analysis()
    assert len(analysis["conversations"]) >= 3

    # Test cleanup
    deleted = storage.cleanup_old_packets(max_rows=2)
    assert deleted == 2
    assert storage.count_packets() == 2

    cleared = storage.clear_all_packets()
    assert cleared == 2
    assert storage.count_packets() == 0


def test_exports_csv_json_pcap():
    storage = PacketStorage(database_url="sqlite:///:memory:")
    analyzed = _make_sample_analyzed()
    analyzed[0]["summary"] = "=SUM(A1:A2)"  # Formula injection attempt
    storage.save_packets_batch(analyzed)
    rows = storage.get_packets(include_details=True)["packets"]

    csv_text = export_packets_to_csv(rows)
    assert "src_ip,dst_ip,protocol" in csv_text
    assert "'=SUM(A1:A2)" in csv_text

    json_text = export_packets_to_json(rows, metadata={"source": "unit-test"})
    parsed = json.loads(json_text)
    assert parsed["packet_count"] == 4
    assert "not decrypted" in parsed["security_notice"].lower()

    raw_pkt = Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / ICMP()
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = Path(tmpdir) / "unit_test.pcap"
        saved_path = export_packets_to_pcap([raw_pkt], output_path=out_path)
        assert saved_path.exists()
        assert saved_path.stat().st_size > 24


def test_flask_api_and_offline_sample_load():
    app, _ = create_app(TestingConfig)
    client = app.test_client()

    # Health check & pages
    assert client.get("/api/health").status_code == 200
    for route in ("/", "/capture", "/analyzer", "/statistics", "/ip-analysis", "/export", "/learning", "/settings"):
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"

    # Load generated offline sample PCAP
    sample_resp = client.post("/api/capture/load-sample")
    assert sample_resp.status_code == 200
    body = sample_resp.get_json()
    assert body["ok"] is True
    assert body["loaded_count"] > 20

    # Packet filter validation (reject invalid IP/port/protocol)
    assert client.get("/api/packets?src_ip=not-an-ip").status_code == 400
    assert client.get("/api/packets?src_port=99999").status_code == 400
    assert client.get("/api/packets?protocol=INVALID").status_code == 400

    # Valid query & detail page
    pkts_resp = client.get("/api/packets?protocol=DNS")
    assert pkts_resp.status_code == 200
    dns_packets = pkts_resp.get_json()["packets"]
    assert len(dns_packets) >= 1
    first_id = dns_packets[0]["id"]
    assert client.get(f"/packets/{first_id}").status_code == 200

    # CSV & JSON exports
    assert client.get("/api/export/csv").status_code == 200
    assert client.get("/api/export/json").status_code == 200
    assert client.get("/api/export/pcap").status_code == 200
