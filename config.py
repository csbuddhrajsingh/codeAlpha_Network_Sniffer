"""Configuration settings for NetScope Network Packet Analyzer."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
SAMPLES_DIR = BASE_DIR / "samples"
EXPORTS_DIR = BASE_DIR / "database" / "exports"

# Ensure runtime directories exist
DATABASE_DIR.mkdir(parents=True, exist_ok=True)
SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
EXPORTS_DIR.mkdir(parents=True, exist_ok=True)


def _env_bool(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable safely."""
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1, maximum: int = 1_000_000) -> int:
    """Parse a bounded integer environment variable safely."""
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        parsed = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(parsed, maximum))


class Config:
    """Application configuration with secure defaults."""

    APP_NAME = "NetScope"
    APP_VERSION = "1.0.0"

    # Flask secret key (ephemeral random key if not supplied via environment)
    SECRET_KEY = os.getenv("NETSCOPE_SECRET_KEY") or secrets.token_hex(32)

    # Network binding: bind to loopback by default so captured traffic is not exposed
    HOST = os.getenv("NETSCOPE_HOST", "127.0.0.1").strip()
    PORT = _env_int("NETSCOPE_PORT", 5000, minimum=1, maximum=65535)
    DEBUG = _env_bool("NETSCOPE_DEBUG", False)

    # Optional authentication gate (automatically required if binding outside loopback)
    ADMIN_USERNAME = os.getenv("NETSCOPE_ADMIN_USERNAME", "admin").strip()
    ADMIN_PASSWORD = os.getenv("NETSCOPE_ADMIN_PASSWORD", "")
    AUTH_REQUIRED = _env_bool("NETSCOPE_AUTH_REQUIRED", bool(ADMIN_PASSWORD))

    # Database settings
    DEFAULT_DB_PATH = DATABASE_DIR / "netscope.db"
    DATABASE_URL = os.getenv("NETSCOPE_DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}")

    # Sample PCAP file for offline educational testing
    SAMPLE_PCAP_PATH = SAMPLES_DIR / "sample_traffic.pcap"

    # Capture & storage safety limits
    MAX_DB_PACKETS = _env_int("NETSCOPE_MAX_DB_PACKETS", 10_000, minimum=100, maximum=200_000)
    MAX_PCAP_BUFFER_PACKETS = _env_int("NETSCOPE_MAX_PCAP_BUFFER", 2_000, minimum=50, maximum=50_000)
    MAX_PAYLOAD_DISPLAY_BYTES = _env_int("NETSCOPE_MAX_PAYLOAD_BYTES", 512, minimum=64, maximum=4096)
    MAX_CAPTURE_SECONDS = _env_int("NETSCOPE_MAX_CAPTURE_SECONDS", 0, minimum=0, maximum=86_400)
    MAX_UPLOAD_MB = _env_int("NETSCOPE_MAX_UPLOAD_MB", 10, minimum=1, maximum=100)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024

    # Default BPF filter (empty captures all permitted traffic on selected interface)
    DEFAULT_BPF_FILTER = os.getenv("NETSCOPE_DEFAULT_BPF_FILTER", "")

    # Session cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("NETSCOPE_SECURE_COOKIES", False)

    # Allowed protocol filter names
    ALLOWED_PROTOCOLS = frozenset({
        "ETHERNET", "ARP", "IPV4", "IPV6",
        "TCP", "UDP", "ICMP", "ICMPV6",
        "DNS", "HTTP", "TLS", "HTTPS", "OTHER",
    })

    # Protocol color palette (matches frontend dark cybersecurity theme)
    PROTOCOL_COLORS = {
        "TCP": "#38bdf8",      # Sky blue
        "UDP": "#a78bfa",      # Violet
        "ICMP": "#fbbf24",     # Amber
        "ICMPV6": "#f59e0b",   # Deep amber
        "DNS": "#34d399",      # Emerald
        "HTTP": "#22d3ee",     # Cyan
        "TLS": "#f472b6",      # Pink
        "HTTPS": "#f472b6",    # Pink
        "ARP": "#fb923c",      # Orange
        "IPV4": "#60a5fa",     # Blue
        "IPV6": "#818cf8",     # Indigo
        "ETHERNET": "#94a3b8", # Slate
        "OTHER": "#64748b",    # Muted slate
    }

    # Allowed PCAP upload extensions
    ALLOWED_PCAP_EXTENSIONS = frozenset({".pcap", ".pcapng", ".cap"})

    # Headers and keys whose values must be redacted from plaintext previews
    SENSITIVE_HTTP_HEADERS = frozenset({
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-access-token",
    })

    SENSITIVE_FIELD_NAMES = (
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "sessionid",
        "session",
        "csrf",
        "private_key",
        "credit_card",
        "card_number",
        "cvv",
        "ssn",
    )


class TestingConfig(Config):
    """Configuration overrides for automated tests."""

    TESTING = True
    AUTH_REQUIRED = False
    DATABASE_URL = "sqlite:///:memory:"
    MAX_DB_PACKETS = 500
    MAX_PCAP_BUFFER_PACKETS = 200
