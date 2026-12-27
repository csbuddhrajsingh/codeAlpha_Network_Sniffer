"""NetScope – Python-Based Network Packet Analyzer (Flask + Flask-SocketIO).

Run locally on loopback by default for security:
    python3 app.py

To enable login protection or customize limits, configure environment variables
such as NETSCOPE_AUTH_REQUIRED, NETSCOPE_ADMIN_PASSWORD, NETSCOPE_HOST, and
NETSCOPE_PORT.
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
import os
import secrets
import struct
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

try:
    from flask_socketio import SocketIO, emit
    SOCKETIO_AVAILABLE = True
except ImportError:
    SocketIO = None  # type: ignore[assignment]
    emit = None  # type: ignore[assignment]
    SOCKETIO_AVAILABLE = False

from backend.packet_capture import (
    PacketCaptureManager,
    list_network_interfaces,
    validate_bpf_filter,
)
from backend.packet_export import (
    export_packets_to_csv,
    export_packets_to_json,
    export_packets_to_pcap,
    generate_export_filename,
)
from backend.packet_storage import PacketStorage
from config import Config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("netscope")

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _validate_ip(value: str | None) -> str | None:
    """Validate optional IPv4 or IPv6 address filter."""
    if not value or not value.strip():
        return None
    cleaned = value.strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{cleaned}'") from exc


def _validate_port(value: str | None) -> int | None:
    """Validate optional TCP/UDP port number (0-65535)."""
    if value is None or str(value).strip() == "":
        return None
    try:
        port = int(str(value).strip())
    except ValueError as exc:
        raise ValueError(f"Invalid port number: '{value}'") from exc
    if not (0 <= port <= 65535):
        raise ValueError(f"Port out of range (0-65535): {port}")
    return port


def _validate_protocol(value: str | None) -> str | None:
    """Validate optional protocol filter."""
    if not value or not value.strip():
        return None
    proto = value.strip().upper()
    if proto == "ALL":
        return None
    if proto not in Config.ALLOWED_PROTOCOLS:
        raise ValueError(f"Unsupported protocol filter: '{value}'")
    return proto


def _validate_int(value: str | None, default: int, minimum: int, maximum: int) -> int:
    """Safely parse bounded integer query parameter."""
    if value is None or str(value).strip() == "":
        return default
    try:
        num = int(str(value).strip())
    except ValueError:
        return default
    return max(minimum, min(num, maximum))


def _ensure_csrf_token() -> str:
    """Return session CSRF token, creating one if absent."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _verify_csrf() -> bool:
    """Verify CSRF token for mutating API requests."""
    expected = session.get("csrf_token")
    if not expected:
        return False
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    return hmac.compare_digest(str(expected), str(provided))


def _parse_filter_params() -> dict[str, Any]:
    """Parse and validate packet filtering parameters from request args."""
    return {
        "src_ip": _validate_ip(request.args.get("src_ip")),
        "dst_ip": _validate_ip(request.args.get("dst_ip")),
        "protocol": _validate_protocol(request.args.get("protocol")),
        "src_port": _validate_port(request.args.get("src_port")),
        "dst_port": _validate_port(request.args.get("dst_port")),
        "search": (request.args.get("search") or "").strip()[:128] or None,
    }


def create_app(config_class: type[Config] = Config) -> tuple[Flask, Any]:
    """Application factory creating the Flask app and SocketIO instance."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Enforce authentication if user explicitly binds outside loopback without password
    if app.config["HOST"] not in LOOPBACK_HOSTS and not app.config["AUTH_REQUIRED"]:
        logger.warning(
            "Non-loopback HOST '%s' requested without authentication. "
            "Set NETSCOPE_AUTH_REQUIRED=1 and NETSCOPE_ADMIN_PASSWORD before exposing on a network.",
            app.config["HOST"],
        )

    socketio: Any = None
    if SOCKETIO_AVAILABLE:
        socketio = SocketIO(
            app,
            async_mode="threading",
            cors_allowed_origins=[],  # Restrict WebSocket origins to same-origin
            logger=False,
            engineio_logger=False,
        )

    storage = PacketStorage(
        database_url=app.config["DATABASE_URL"],
        max_packets=app.config["MAX_DB_PACKETS"],
    )

    # Track throttled stats emission to avoid flooding the browser during bursts
    stats_lock = threading.Lock()
    last_stats_emit = 0.0

    def emit_packet(packet_summary: dict[str, Any]) -> None:
        nonlocal last_stats_emit
        if socketio is None:
            return
        try:
            socketio.emit("new_packet", packet_summary)
            now = time.time()
            should_emit_stats = False
            with stats_lock:
                if now - last_stats_emit >= 1.0:
                    last_stats_emit = now
                    should_emit_stats = True
            if should_emit_stats:
                socketio.emit("stats_update", storage.get_statistics())
        except Exception as exc:
            logger.debug("SocketIO packet emit failed: %s", exc)

    def emit_status(status: dict[str, Any]) -> None:
        if socketio is None:
            return
        try:
            socketio.emit("capture_status", status)
            socketio.emit("stats_update", storage.get_statistics())
        except Exception as exc:
            logger.debug("SocketIO status emit failed: %s", exc)

    def emit_error(message: str) -> None:
        if socketio is None:
            return
        try:
            socketio.emit("capture_error", {"message": message})
        except Exception as exc:
            logger.debug("SocketIO error emit failed: %s", exc)

    capture_manager = PacketCaptureManager(
        storage=storage,
        on_packet=emit_packet,
        on_status=emit_status,
        on_error=emit_error,
        max_buffer=app.config["MAX_PCAP_BUFFER_PACKETS"],
    )

    # Store references on app for easy testing and introspection
    app.extensions["storage"] = storage
    app.extensions["capture_manager"] = capture_manager
    app.extensions["socketio"] = socketio

    # Mutable runtime preferences (safe subset adjustable via Settings UI)
    runtime_settings: dict[str, Any] = {
        "max_db_packets": int(app.config["MAX_DB_PACKETS"]),
        "max_payload_bytes": int(app.config["MAX_PAYLOAD_DISPLAY_BYTES"]),
        "default_bpf_filter": str(app.config["DEFAULT_BPF_FILTER"]),
        "auto_scroll": True,
    }

    # --- Security & Template Context Hooks ---

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com data:; "
            "img-src 'self' data:; "
            "connect-src 'self' ws: wss:;"
        )
        return response

    @app.before_request
    def enforce_auth_and_csrf():
        if request.endpoint in ("static", "login", "api_health"):
            return None

        # Optional login gate
        if app.config["AUTH_REQUIRED"] and not session.get("authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login", next=request.path))

        # CSRF check on mutating API endpoints (skip in automated unit tests unless enabled)
        if (
            request.path.startswith("/api/")
            and request.method in ("POST", "PUT", "PATCH", "DELETE")
            and not app.config.get("TESTING", False)
        ):
            if not _verify_csrf():
                return jsonify({"error": "Invalid or missing CSRF token. Refresh the page and retry."}), 403
        return None

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "app_version": app.config["APP_VERSION"],
            "csrf_token": _ensure_csrf_token(),
            "socketio_available": SOCKETIO_AVAILABLE,
            "protocol_colors": app.config["PROTOCOL_COLORS"],
            "auth_required": app.config["AUTH_REQUIRED"],
        }

    # --- Authentication Routes ---

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            expected_user = app.config["ADMIN_USERNAME"]
            expected_pass = app.config["ADMIN_PASSWORD"]
            if (
                expected_pass
                and hmac.compare_digest(username, expected_user)
                and hmac.compare_digest(password, expected_pass)
            ):
                session["authenticated"] = True
                session["username"] = username
                _ensure_csrf_token()
                next_url = request.args.get("next") or "/"
                if not next_url.startswith("/") or next_url.startswith("//"):
                    next_url = "/"
                return redirect(next_url)
            error = "Invalid username or password."
        return render_template("login.html", error=error, active_page="login")

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login") if app.config["AUTH_REQUIRED"] else url_for("dashboard"))

    # --- Page Routes ---

    @app.route("/")
    @app.route("/dashboard")
    def dashboard():
        return render_template(
            "dashboard.html",
            active_page="dashboard",
            stats=storage.get_statistics(),
            status=capture_manager.get_status(),
            interfaces=list_network_interfaces(),
        )

    @app.route("/capture")
    def capture():
        return render_template(
            "capture.html",
            active_page="capture",
            interfaces=list_network_interfaces(),
            status=capture_manager.get_status(),
            sample_available=Path(app.config["SAMPLE_PCAP_PATH"]).exists(),
            default_bpf=runtime_settings["default_bpf_filter"],
        )

    @app.route("/analyzer")
    def analyzer():
        return render_template(
            "analyzer.html",
            active_page="analyzer",
            protocols=sorted(Config.ALLOWED_PROTOCOLS),
        )

    @app.route("/packets/<int:packet_id>")
    def packet_details_page(packet_id: int):
        packet = storage.get_packet_by_id(packet_id)
        if not packet:
            abort(404)
        return render_template(
            "packet_details.html",
            active_page="analyzer",
            packet=packet,
        )

    @app.route("/statistics")
    def statistics_page():
        return render_template(
            "statistics.html",
            active_page="statistics",
            stats=storage.get_statistics(),
        )

    @app.route("/ip-analysis")
    def ip_analysis_page():
        return render_template(
            "ip_analysis.html",
            active_page="ip_analysis",
            analysis=storage.get_ip_analysis(),
        )

    @app.route("/export")
    def export_page():
        return render_template(
            "export.html",
            active_page="export",
            status=capture_manager.get_status(),
            protocols=sorted(Config.ALLOWED_PROTOCOLS),
        )

    @app.route("/learning")
    def learning():
        return render_template("learning.html", active_page="learning")

    @app.route("/settings")
    def settings_page():
        return render_template(
            "settings.html",
            active_page="settings",
            settings=runtime_settings,
            status=capture_manager.get_status(),
            host=app.config["HOST"],
            port=app.config["PORT"],
            db_path=app.config["DATABASE_URL"],
        )

    # --- REST API Endpoints ---

    @app.route("/api/health")
    def api_health():
        return jsonify({
            "status": "ok",
            "app": app.config["APP_NAME"],
            "version": app.config["APP_VERSION"],
            "socketio_available": SOCKETIO_AVAILABLE,
        })

    @app.route("/api/interfaces")
    def api_interfaces():
        return jsonify({"interfaces": list_network_interfaces()})

    @app.route("/api/capture/status")
    def api_capture_status():
        return jsonify(capture_manager.get_status())

    @app.route("/api/capture/start", methods=["POST"])
    def api_capture_start():
        data = request.get_json(silent=True) or {}
        interface = data.get("interface")
        bpf_filter = data.get("bpf_filter", runtime_settings["default_bpf_filter"])
        ok, message = capture_manager.start_capture(interface=interface, bpf_filter=bpf_filter)
        status_code = 200 if ok else 400
        return jsonify({"ok": ok, "message": message, "status": capture_manager.get_status()}), status_code

    @app.route("/api/capture/stop", methods=["POST"])
    def api_capture_stop():
        ok, message = capture_manager.stop_capture()
        return jsonify({"ok": ok, "message": message, "status": capture_manager.get_status()})

    @app.route("/api/capture/load-sample", methods=["POST"])
    def api_load_sample():
        sample_path = Path(app.config["SAMPLE_PCAP_PATH"])
        if not sample_path.exists():
            return jsonify({"ok": False, "error": "Sample PCAP file not found."}), 404
        try:
            result = capture_manager.load_pcap_file(sample_path, interface_label="sample-pcap")
            return jsonify({
                "ok": True,
                "message": f"Loaded {result['loaded_count']} sample packets from {result['file']}.",
                "loaded_count": result["loaded_count"],
                "stats": storage.get_statistics(),
                "status": capture_manager.get_status(),
            })
        except Exception as exc:
            logger.exception("Failed loading sample PCAP")
            return jsonify({"ok": False, "error": f"Failed to load sample PCAP: {exc}"}), 500

    @app.route("/api/capture/upload-pcap", methods=["POST"])
    def api_upload_pcap():
        if "file" not in request.files:
            return jsonify({"ok": False, "error": "No file part in request."}), 400
        uploaded = request.files["file"]
        if not uploaded or not uploaded.filename:
            return jsonify({"ok": False, "error": "No file selected."}), 400

        safe_name = secure_filename(uploaded.filename)
        ext = Path(safe_name).suffix.lower()
        if ext not in Config.ALLOWED_PCAP_EXTENSIONS:
            return jsonify({
                "ok": False,
                "error": "Invalid file type. Allowed extensions: .pcap, .pcapng, .cap",
            }), 400

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
                tmp_path = Path(tmp.name)
                uploaded.save(tmp.name)
            result = capture_manager.load_pcap_file(tmp_path, interface_label=safe_name)
            return jsonify({
                "ok": True,
                "message": f"Imported {result['loaded_count']} packets from {safe_name}.",
                "loaded_count": result["loaded_count"],
                "stats": storage.get_statistics(),
                "status": capture_manager.get_status(),
            })
        except Exception as exc:
            return jsonify({"ok": False, "error": f"Failed to parse PCAP file: {exc}"}), 400
        finally:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    @app.route("/api/packets")
    def api_packets():
        try:
            filters = _parse_filter_params()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        limit = _validate_int(request.args.get("limit"), default=200, minimum=1, maximum=1000)
        offset = _validate_int(request.args.get("offset"), default=0, minimum=0, maximum=1_000_000)
        data = storage.get_packets(limit=limit, offset=offset, **filters)
        return jsonify(data)

    @app.route("/api/packets/<int:packet_id>")
    def api_packet_detail(packet_id: int):
        packet = storage.get_packet_by_id(packet_id)
        if not packet:
            return jsonify({"error": "Packet not found."}), 404
        return jsonify(packet)

    @app.route("/api/packets", methods=["DELETE"])
    def api_clear_packets():
        deleted = storage.clear_all_packets()
        capture_manager.clear_raw_buffer()
        emit_status(capture_manager.get_status())
        return jsonify({"ok": True, "deleted": deleted, "status": capture_manager.get_status()})

    @app.route("/api/statistics")
    def api_statistics():
        return jsonify(storage.get_statistics())

    @app.route("/api/ip-analysis")
    def api_ip_analysis():
        limit = _validate_int(request.args.get("limit"), default=25, minimum=1, maximum=100)
        return jsonify(storage.get_ip_analysis(limit=limit))

    @app.route("/api/export/csv")
    def api_export_csv():
        try:
            filters = _parse_filter_params()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        result = storage.get_packets(limit=2000, offset=0, **filters)
        csv_data = export_packets_to_csv(result["packets"])
        filename = generate_export_filename("netscope_packets", "csv")
        return Response(
            csv_data,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.route("/api/export/json")
    def api_export_json():
        try:
            filters = _parse_filter_params()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        result = storage.get_packets(limit=2000, offset=0, include_details=True, **filters)
        json_data = export_packets_to_json(result["packets"], metadata={"filters": filters})
        filename = generate_export_filename("netscope_packets", "json")
        return Response(
            json_data,
            mimetype="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.route("/api/export/pcap")
    def api_export_pcap():
        raw_packets = capture_manager.get_raw_packets()
        if not raw_packets:
            return jsonify({
                "error": "No packets in the raw capture buffer. Start capture or load a PCAP first."
            }), 400
        try:
            out_path = export_packets_to_pcap(raw_packets)
            filename = out_path.name
            return send_file(
                out_path,
                as_attachment=True,
                download_name=filename,
                mimetype="application/vnd.tcpdump.pcap",
            )
        except Exception as exc:
            return jsonify({"error": f"Failed to generate PCAP export: {exc}"}), 500

    @app.route("/api/settings", methods=["GET", "POST"])
    def api_settings():
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            try:
                if "max_db_packets" in data:
                    val = int(data["max_db_packets"])
                    val = max(100, min(val, 200_000))
                    runtime_settings["max_db_packets"] = val
                    storage.max_packets = val
                    storage.cleanup_old_packets(val)
                if "max_payload_bytes" in data:
                    val = int(data["max_payload_bytes"])
                    runtime_settings["max_payload_bytes"] = max(64, min(val, 4096))
                if "default_bpf_filter" in data:
                    runtime_settings["default_bpf_filter"] = validate_bpf_filter(data["default_bpf_filter"])
                if "auto_scroll" in data:
                    runtime_settings["auto_scroll"] = bool(data["auto_scroll"])
            except ValueError as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400
            return jsonify({"ok": True, "settings": runtime_settings})
        return jsonify(runtime_settings)

    # --- SocketIO Event Handlers ---
    if socketio is not None:
        @socketio.on("connect")
        def on_connect():
            if app.config["AUTH_REQUIRED"] and not session.get("authenticated"):
                return False
            emit("capture_status", capture_manager.get_status())
            emit("stats_update", storage.get_statistics())

        @socketio.on("request_status")
        def on_request_status():
            emit("capture_status", capture_manager.get_status())
            emit("stats_update", storage.get_statistics())

    return app, socketio


app, socketio = create_app()


if __name__ == "__main__":
    host = app.config["HOST"]
    port = app.config["PORT"]
    debug = app.config["DEBUG"]

    if host not in LOOPBACK_HOSTS and not app.config["AUTH_REQUIRED"]:
        raise SystemExit(
            f"Refusing to bind NetScope to non-loopback host '{host}' without authentication.\n"
            "Set NETSCOPE_AUTH_REQUIRED=1 and NETSCOPE_ADMIN_PASSWORD=<strong-password> first."
        )

    print(f"\n  NetScope v{Config.APP_VERSION} starting at http://{host}:{port}")
    print("  Only capture traffic on networks and devices you own or are authorized to monitor.\n")

    if socketio is not None:
        socketio.run(app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=True)
    else:
        print("  [Note] Flask-SocketIO not installed; running in HTTP polling mode.")
        print("  Install dependencies with: pip install -r requirements.txt\n")
        app.run(host=host, port=port, debug=debug, threaded=True)
