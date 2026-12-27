"""SQLite persistence layer for NetScope using SQLAlchemy ORM."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    String,
    Text,
    create_engine,
    desc,
    func,
    or_,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from config import Config


class Base(DeclarativeBase):
    """SQLAlchemy declarative base."""


class PacketRecord(Base):
    """Database model storing captured packet metadata and safe details."""

    __tablename__ = "packets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True, index=True)
    protocol = Column(String(32), nullable=False, index=True)
    source_port = Column(Integer, nullable=True, index=True)
    destination_port = Column(Integer, nullable=True, index=True)
    packet_size = Column(Integer, nullable=False, default=0)
    interface = Column(String(64), nullable=False, default="offline")

    # Additional helpful inspection columns
    source_mac = Column(String(32), nullable=True)
    destination_mac = Column(String(32), nullable=True)
    ttl = Column(Integer, nullable=True)
    tcp_flags = Column(String(16), nullable=True)
    dns_query = Column(String(255), nullable=True)
    summary = Column(String(512), nullable=True)
    details_json = Column(Text, nullable=True)

    def to_dict(self, include_details: bool = False) -> dict[str, Any]:
        """Serialize record to a JSON-friendly dictionary."""
        ts = self.timestamp
        if ts is not None and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        data: dict[str, Any] = {
            "id": self.id,
            "timestamp": ts.isoformat() if ts else "",
            "src_ip": self.source_ip or "-",
            "dst_ip": self.destination_ip or "-",
            "protocol": self.protocol,
            "src_port": self.source_port,
            "dst_port": self.destination_port,
            "length": self.packet_size,
            "interface": self.interface,
            "src_mac": self.source_mac or "-",
            "dst_mac": self.destination_mac or "-",
            "ttl": self.ttl,
            "tcp_flags": self.tcp_flags or "",
            "dns_query": self.dns_query or "",
            "summary": self.summary or "",
        }
        if include_details:
            try:
                data["details"] = json.loads(self.details_json) if self.details_json else {}
            except json.JSONDecodeError:
                data["details"] = {}
        return data


def _parse_timestamp(value: Any) -> datetime:
    """Parse ISO string or datetime object into timezone-aware UTC datetime."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


class PacketStorage:
    """Thread-safe SQLite repository for captured network packets."""

    def __init__(self, database_url: str = Config.DATABASE_URL, max_packets: int = Config.MAX_DB_PACKETS) -> None:
        self.database_url = database_url
        self.max_packets = max(100, int(max_packets))
        self._lock = threading.RLock()

        engine_kwargs: dict[str, Any] = {"future": True}
        if database_url.startswith("sqlite"):
            engine_kwargs["connect_args"] = {"check_same_thread": False}
            if ":memory:" in database_url:
                engine_kwargs["poolclass"] = StaticPool

        self.engine = create_engine(database_url, **engine_kwargs)
        self.SessionFactory = sessionmaker(bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False)
        self.init_db()

    def init_db(self) -> None:
        """Create database tables if they do not exist."""
        Base.metadata.create_all(self.engine)

    def _get_session(self) -> Session:
        return self.SessionFactory()

    def save_packet(self, analyzed: dict[str, Any]) -> dict[str, Any]:
        """Insert a single analyzed packet dict and return the saved record dict."""
        record = PacketRecord(
            timestamp=_parse_timestamp(analyzed.get("timestamp")),
            source_ip=analyzed.get("src_ip"),
            destination_ip=analyzed.get("dst_ip"),
            protocol=str(analyzed.get("protocol") or "OTHER").upper(),
            source_port=analyzed.get("src_port"),
            destination_port=analyzed.get("dst_port"),
            packet_size=int(analyzed.get("length") or 0),
            interface=str(analyzed.get("interface") or "offline")[:64],
            source_mac=analyzed.get("src_mac"),
            destination_mac=analyzed.get("dst_mac"),
            ttl=analyzed.get("ttl"),
            tcp_flags=analyzed.get("tcp_flags"),
            dns_query=(analyzed.get("dns_query") or "")[:255] or None,
            summary=(analyzed.get("summary") or "")[:512],
            details_json=json.dumps(analyzed.get("details") or {}),
        )
        with self._lock:
            with self._get_session() as session:
                session.add(record)
                session.commit()
                session.refresh(record)
                # Periodic cleanup when packet count exceeds configured limit
                if record.id and record.id % 100 == 0:
                    self._cleanup_in_session(session, self.max_packets)
                return record.to_dict(include_details=False)

    def save_packets_batch(self, analyzed_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Insert multiple analyzed packets in a single transaction."""
        if not analyzed_list:
            return []
        records: list[PacketRecord] = []
        for analyzed in analyzed_list:
            records.append(
                PacketRecord(
                    timestamp=_parse_timestamp(analyzed.get("timestamp")),
                    source_ip=analyzed.get("src_ip"),
                    destination_ip=analyzed.get("dst_ip"),
                    protocol=str(analyzed.get("protocol") or "OTHER").upper(),
                    source_port=analyzed.get("src_port"),
                    destination_port=analyzed.get("dst_port"),
                    packet_size=int(analyzed.get("length") or 0),
                    interface=str(analyzed.get("interface") or "offline")[:64],
                    source_mac=analyzed.get("src_mac"),
                    destination_mac=analyzed.get("dst_mac"),
                    ttl=analyzed.get("ttl"),
                    tcp_flags=analyzed.get("tcp_flags"),
                    dns_query=(analyzed.get("dns_query") or "")[:255] or None,
                    summary=(analyzed.get("summary") or "")[:512],
                    details_json=json.dumps(analyzed.get("details") or {}),
                )
            )
        with self._lock:
            with self._get_session() as session:
                session.add_all(records)
                session.commit()
                for rec in records:
                    session.refresh(rec)
                self._cleanup_in_session(session, self.max_packets)
                return [rec.to_dict(include_details=False) for rec in records]

    def _cleanup_in_session(self, session: Session, max_rows: int) -> int:
        """Delete oldest rows beyond max_rows."""
        total = session.query(func.count(PacketRecord.id)).scalar() or 0
        excess = total - max_rows
        if excess <= 0:
            return 0
        oldest_ids = (
            select(PacketRecord.id)
            .order_by(PacketRecord.id.asc())
            .limit(excess)
        )
        deleted = session.query(PacketRecord).filter(PacketRecord.id.in_(oldest_ids)).delete(synchronize_session=False)
        session.commit()
        return deleted

    def cleanup_old_packets(self, max_rows: int | None = None) -> int:
        """Trim stored packets down to max_rows, keeping newest records."""
        limit = self.max_packets if max_rows is None else max(0, int(max_rows))
        with self._lock:
            with self._get_session() as session:
                return self._cleanup_in_session(session, limit)

    def clear_all_packets(self) -> int:
        """Remove all packet records from the database."""
        with self._lock:
            with self._get_session() as session:
                deleted = session.query(PacketRecord).delete()
                session.commit()
                return int(deleted or 0)

    def count_packets(self) -> int:
        """Return total number of stored packets."""
        with self._get_session() as session:
            return int(session.query(func.count(PacketRecord.id)).scalar() or 0)

    def get_packet_by_id(self, packet_id: int) -> dict[str, Any] | None:
        """Fetch full details for a single packet ID."""
        with self._get_session() as session:
            rec = session.query(PacketRecord).filter(PacketRecord.id == int(packet_id)).first()
            return rec.to_dict(include_details=True) if rec else None

    def get_packets(
        self,
        *,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
        src_port: int | None = None,
        dst_port: int | None = None,
        search: str | None = None,
        limit: int = 200,
        offset: int = 0,
        include_details: bool = False,
    ) -> dict[str, Any]:
        """Query stored packets with safe, parameterized filtering and pagination."""
        safe_limit = max(1, min(int(limit), 2000))
        safe_offset = max(0, int(offset))

        with self._get_session() as session:
            query = session.query(PacketRecord)

            if src_ip:
                query = query.filter(PacketRecord.source_ip == src_ip.strip())
            if dst_ip:
                query = query.filter(PacketRecord.destination_ip == dst_ip.strip())
            if protocol:
                proto_upper = protocol.strip().upper()
                if proto_upper == "OTHER":
                    query = query.filter(PacketRecord.protocol.notin_(["TCP", "UDP", "ICMP", "ICMPV6", "DNS", "HTTP", "TLS"]))
                else:
                    query = query.filter(PacketRecord.protocol == proto_upper)
            if src_port is not None:
                query = query.filter(PacketRecord.source_port == int(src_port))
            if dst_port is not None:
                query = query.filter(PacketRecord.destination_port == int(dst_port))
            if search:
                term = f"%{search.strip()}%"
                query = query.filter(
                    or_(
                        PacketRecord.source_ip.ilike(term),
                        PacketRecord.destination_ip.ilike(term),
                        PacketRecord.protocol.ilike(term),
                        PacketRecord.summary.ilike(term),
                        PacketRecord.dns_query.ilike(term),
                        PacketRecord.interface.ilike(term),
                    )
                )

            total = int(query.count())
            rows = (
                query.order_by(desc(PacketRecord.id))
                .offset(safe_offset)
                .limit(safe_limit)
                .all()
            )

            return {
                "total": total,
                "limit": safe_limit,
                "offset": safe_offset,
                "packets": [r.to_dict(include_details=include_details) for r in rows],
            }

    def get_statistics(self) -> dict[str, Any]:
        """Compute aggregate dashboard metrics, protocol breakdown, and top talkers."""
        with self._get_session() as session:
            total_packets = int(session.query(func.count(PacketRecord.id)).scalar() or 0)
            total_bytes = int(session.query(func.coalesce(func.sum(PacketRecord.packet_size), 0)).scalar() or 0)

            proto_rows = (
                session.query(PacketRecord.protocol, func.count(PacketRecord.id))
                .group_by(PacketRecord.protocol)
                .all()
            )
            protocol_counts: dict[str, int] = {str(p): int(c) for p, c in proto_rows}

            tcp_count = protocol_counts.get("TCP", 0) + protocol_counts.get("HTTP", 0) + protocol_counts.get("TLS", 0)
            udp_count = protocol_counts.get("UDP", 0) + protocol_counts.get("DNS", 0)
            icmp_count = protocol_counts.get("ICMP", 0) + protocol_counts.get("ICMPV6", 0)
            other_count = max(0, total_packets - (tcp_count + udp_count + icmp_count))

            top_src_rows = (
                session.query(
                    PacketRecord.source_ip,
                    func.count(PacketRecord.id).label("cnt"),
                    func.coalesce(func.sum(PacketRecord.packet_size), 0).label("bytes"),
                )
                .filter(PacketRecord.source_ip.isnot(None))
                .group_by(PacketRecord.source_ip)
                .order_by(desc("cnt"))
                .limit(8)
                .all()
            )
            top_dst_rows = (
                session.query(
                    PacketRecord.destination_ip,
                    func.count(PacketRecord.id).label("cnt"),
                    func.coalesce(func.sum(PacketRecord.packet_size), 0).label("bytes"),
                )
                .filter(PacketRecord.destination_ip.isnot(None))
                .group_by(PacketRecord.destination_ip)
                .order_by(desc("cnt"))
                .limit(8)
                .all()
            )

            # Build simple recent activity series (grouped into latest 20 buckets)
            recent_rows = (
                session.query(PacketRecord.timestamp)
                .order_by(desc(PacketRecord.id))
                .limit(300)
                .all()
            )
            buckets: dict[str, int] = {}
            for (ts,) in reversed(recent_rows):
                if ts is None:
                    continue
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                label = ts.strftime("%H:%M:%S")
                buckets[label] = buckets.get(label, 0) + 1
            activity_series = [
                {"time": k, "count": v}
                for k, v in list(buckets.items())[-20:]
            ]

            return {
                "total_packets": total_packets,
                "tcp_count": tcp_count,
                "udp_count": udp_count,
                "icmp_count": icmp_count,
                "dns_count": protocol_counts.get("DNS", 0),
                "http_count": protocol_counts.get("HTTP", 0),
                "tls_count": protocol_counts.get("TLS", 0),
                "other_count": other_count,
                "total_bytes": total_bytes,
                "protocol_distribution": protocol_counts,
                "top_sources": [
                    {"ip": ip, "count": int(cnt), "bytes": int(bts)}
                    for ip, cnt, bts in top_src_rows
                ],
                "top_destinations": [
                    {"ip": ip, "count": int(cnt), "bytes": int(bts)}
                    for ip, cnt, bts in top_dst_rows
                ],
                "activity_series": activity_series,
            }

    def get_ip_analysis(self, limit: int = 25) -> dict[str, Any]:
        """Compute detailed IP conversation pairs and host summaries."""
        safe_limit = max(1, min(int(limit), 100))
        with self._get_session() as session:
            pair_rows = (
                session.query(
                    PacketRecord.source_ip,
                    PacketRecord.destination_ip,
                    PacketRecord.protocol,
                    func.count(PacketRecord.id).label("cnt"),
                    func.coalesce(func.sum(PacketRecord.packet_size), 0).label("bytes"),
                )
                .filter(PacketRecord.source_ip.isnot(None), PacketRecord.destination_ip.isnot(None))
                .group_by(PacketRecord.source_ip, PacketRecord.destination_ip, PacketRecord.protocol)
                .order_by(desc("cnt"))
                .limit(safe_limit)
                .all()
            )
            src_rows = (
                session.query(
                    PacketRecord.source_ip,
                    func.count(PacketRecord.id).label("cnt"),
                    func.coalesce(func.sum(PacketRecord.packet_size), 0).label("bytes"),
                )
                .filter(PacketRecord.source_ip.isnot(None))
                .group_by(PacketRecord.source_ip)
                .order_by(desc("cnt"))
                .limit(safe_limit)
                .all()
            )
            dst_rows = (
                session.query(
                    PacketRecord.destination_ip,
                    func.count(PacketRecord.id).label("cnt"),
                    func.coalesce(func.sum(PacketRecord.packet_size), 0).label("bytes"),
                )
                .filter(PacketRecord.destination_ip.isnot(None))
                .group_by(PacketRecord.destination_ip)
                .order_by(desc("cnt"))
                .limit(safe_limit)
                .all()
            )

            return {
                "conversations": [
                    {
                        "src_ip": s,
                        "dst_ip": d,
                        "protocol": p,
                        "count": int(cnt),
                        "bytes": int(bts),
                    }
                    for s, d, p, cnt, bts in pair_rows
                ],
                "sources": [
                    {"ip": ip, "count": int(cnt), "bytes": int(bts)}
                    for ip, cnt, bts in src_rows
                ],
                "destinations": [
                    {"ip": ip, "count": int(cnt), "bytes": int(bts)}
                    for ip, cnt, bts in dst_rows
                ],
            }
