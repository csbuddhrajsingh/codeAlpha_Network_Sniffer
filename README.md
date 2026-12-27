# NetScope – Python-Based Network Packet Analyzer

NetScope is a lightweight, beginner-friendly, web-based network packet analyzer built with **Python 3**, **Scapy**, **Flask**, **Flask-SocketIO**, **SQLAlchemy (SQLite)**, **Bootstrap 5**, and **Chart.js**.

It is designed for students, educators, and cybersecurity analysts who want to capture live traffic on **authorized networks**, inspect packet headers layer by layer, visualize traffic statistics, and learn how core networking protocols work.

> **Authorized Use Only:** Capture and inspect traffic only on networks, interfaces, and devices you own or have explicit written permission to monitor. NetScope does **not** perform ARP spoofing, packet injection, credential harvesting, or automatic HTTPS/TLS decryption.

---

## Features

- **Live Packet Capture:** Select a network interface, optionally apply a BPF filter, and start/stop background Scapy packet capture in real time via Flask-SocketIO.
- **Offline PCAP Lab:** Includes a built-in synthetic sample PCAP (`samples/sample_traffic.pcap`) and `.pcap`/`.pcapng` import so students can analyze packets without root permissions.
- **Protocol Analysis:** Detects **Ethernet**, **ARP**, **IPv4**, **IPv6**, **TCP** (with decoded flags), **UDP**, **ICMP**, **ICMPv6**, **DNS** (queries & answers), **HTTP** (redacted plaintext headers), and **TLS metadata** (record version, handshake type, ClientHello SNI — never decrypts encrypted payloads).
- **Packet Inspector:** Click any packet to view layer-by-layer headers, redacted ASCII payload, and a side-by-side hexadecimal + printable ASCII dump.
- **Real-Time Dashboard:** Total packets, TCP/UDP/ICMP/Other counts, total bytes transferred, top source/destination IPs, protocol distribution chart, and real-time packet activity graph.
- **Filtering & Search:** Filter by Source IP, Destination IP, Protocol, Source Port, Destination Port, quick protocol chips, and free-text search.
- **Safe Exports:** Export metadata as formula-injection-safe **CSV**, full details as **JSON**, or buffered authorized frames as **PCAP**.
- **Educational Mode:** Interactive guide covering packets, IP/MAC addresses, ports, TCP 3-way handshake, UDP, DNS, ICMP, the 7-layer OSI model, and how data travels across networks.
- **Security Controls:** Binds to `127.0.0.1` by default, applies CSRF protection and security headers, validates API inputs, enforces optional login authentication (`NETSCOPE_AUTH_REQUIRED=1`), redacts sensitive headers/fields, and limits payload/database storage.

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| Backend | Python 3, Scapy, Flask, Flask-SocketIO |
| Database | SQLite, SQLAlchemy ORM |
| Frontend | HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js |
| Testing | pytest |

---

## Project Structure

```text
netscope/
├── app.py                     # Flask app, REST API, SocketIO events, security middleware
├── config.py                  # Configuration defaults, limits, redaction rules
├── requirements.txt           # Python dependencies
├── README.md                  # Documentation & setup guide
├── backend/
│   ├── __init__.py
│   ├── packet_capture.py      # Threaded Scapy live capture & offline PCAP loader
│   ├── packet_analyzer.py     # Layer parsing, redaction, hex/ASCII dump formatting
│   ├── protocol_detector.py   # Ethernet/IPv4/IPv6/TCP/UDP/ICMP/DNS/HTTP/TLS detection
│   ├── packet_storage.py      # SQLAlchemy SQLite storage, filtering, statistics, cleanup
│   └── packet_export.py       # CSV, JSON, and PCAP export helpers
├── templates/
│   ├── index.html             # Base sidebar & topbar layout
│   ├── dashboard.html         # Main KPI & charts dashboard
│   ├── capture.html           # Live capture & offline PCAP loader
│   ├── packet_details.html    # Layer-by-layer packet inspector & hex dump
│   ├── analyzer.html          # Full filtering & searchable packet table
│   ├── statistics.html        # Protocol distribution charts & table
│   ├── ip_analysis.html       # Top hosts & active IP conversations
│   ├── export.html            # CSV / JSON / PCAP report exporter
│   ├── learning.html          # Networking fundamentals & diagrams
│   ├── settings.html          # Storage limits, security posture, cleanup
│   └── login.html             # Optional authentication screen
├── static/
│   ├── css/style.css          # Dark cybersecurity UI theme
│   └── js/
│       ├── charts.js          # Chart.js doughnut, bar, and line chart helpers
│       ├── dashboard.js       # API helper, SocketIO client, dashboard controller
│       └── capture.js         # Live capture controls & real-time table updates
├── samples/
│   ├── generate_sample_pcap.py
│   └── sample_traffic.pcap    # 42 synthetic packets for offline testing
├── database/
│   └── .gitkeep               # SQLite DB & temporary exports stored here
└── tests/
    ├── test_analyzer.py
    ├── test_protocols.py
    └── test_storage.py
```

---

## Installation

### 1. Debian / Ubuntu / General Linux

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip libpcap-dev tcpdump
cd /home/buddhraj/Desktop/Network-sniffer/netscope
```

### 2. Parrot OS

Parrot OS ships with Python 3 and many networking utilities preinstalled. Ensure `python3-venv` and `libpcap-dev` are available:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip libpcap-dev
cd /home/buddhraj/Desktop/Network-sniffer/netscope
```

### 3. Virtual Environment Setup & Dependencies

```bash
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

---

## Permission Requirements for Live Capture

Reading raw packets from a network interface on Linux requires either root privileges or Linux capabilities:

**Option A — Grant capabilities to your venv Python binary (recommended over running Flask as root):**

```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f venv/bin/python3)
```

**Option B — Run temporarily with sudo:**

```bash
sudo venv/bin/python3 app.py
```

**Option C — Offline mode (no special permissions needed):**

Start `python3 app.py` normally, open **Live Capture**, and click **Load Sample PCAP** (or import your own authorized `.pcap` file).

---

## Running the Application

```bash
source venv/bin/activate
python3 app.py
```

Open your browser at:

```text
http://127.0.0.1:5000
```

### Optional Security Configuration (Environment Variables)

```bash
export NETSCOPE_HOST="127.0.0.1"
export NETSCOPE_PORT="5000"
export NETSCOPE_AUTH_REQUIRED="1"
export NETSCOPE_ADMIN_USERNAME="admin"
export NETSCOPE_ADMIN_PASSWORD="ChangeMeToAStrongPassword!"
export NETSCOPE_MAX_DB_PACKETS="10000"
export NETSCOPE_MAX_PAYLOAD_BYTES="512"
python3 app.py
```

> NetScope refuses to bind to a non-loopback address (such as `0.0.0.0`) unless authentication is enabled via `NETSCOPE_AUTH_REQUIRED=1` and `NETSCOPE_ADMIN_PASSWORD`.

---

## How to Use

### Selecting a Network Interface
1. Open **Live Capture** in the sidebar.
2. Choose an active interface (e.g., `eth0`, `wlan0`, `ens33`, or `lo`) from the **Network Interface** dropdown.
3. Click the refresh icon if you connected a new adapter after startup.

### Starting and Stopping Packet Capture
1. (Optional) Enter a BPF filter such as `tcp port 80`, `udp port 53`, or `icmp`.
2. Click **Start Capture** to begin background sniffing on the selected interface.
3. Watch packets appear in real time; click any row to inspect full headers, redacted ASCII payload, and hex dump.
4. Click **Stop Capture** to stop the background capture thread cleanly.

### Regenerating the Offline Sample PCAP
```bash
python3 samples/generate_sample_pcap.py
```

---

## Running Tests

```bash
pytest -v
```

Tests verify IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, DNS, HTTP, TLS metadata/SNI detection, packet size calculation, sensitive data redaction, SQLite storage/filtering/cleanup, CSV/JSON/PCAP exports, and Flask REST API endpoints.

---

## Troubleshooting

| Issue | Solution |
| --- | --- |
| `Permission denied` on Start Capture | Grant `cap_net_raw,cap_net_admin` via `setcap`, run with `sudo`, or use **Load Sample PCAP**. |
| `Flask-SocketIO not installed` / Polling Mode badge | Run `pip install -r requirements.txt` inside your active virtual environment. |
| Interface dropdown is empty or invalid | Click the refresh button or check interfaces using `ip link show`. |
| `CSRF token` error after restart | Refresh the browser page (`Ctrl+R`) so a fresh session token is issued. |
| `Refusing to bind to non-loopback host` | Set `NETSCOPE_AUTH_REQUIRED=1` and `NETSCOPE_ADMIN_PASSWORD` before changing `NETSCOPE_HOST`. |
| Charts do not render offline | Bootstrap/Chart.js/Socket.IO load from CDN by default; ensure internet access or host them locally under `static/vendor/`. |

---

## Screenshots

> Add your own screenshots after launching NetScope locally:

- `docs/screenshots/dashboard.png` — Security & Traffic Dashboard
- `docs/screenshots/live_capture.png` — Live Packet Capture Stream
- `docs/screenshots/packet_details.png` — Layer-by-Layer Packet Inspector & Hex Dump
- `docs/screenshots/learning.png` — Educational Networking Mode

---

## Security & Privacy Notes

- Plaintext HTTP headers such as `Authorization`, `Cookie`, `Set-Cookie`, and form/JSON fields like `password`, `token`, and `api_key` are automatically redacted before storage and display.
- Encrypted HTTPS/TLS traffic is **not** decrypted; only unencrypted TLS record headers and ClientHello SNI (when present) are displayed.
- Packet storage (`MAX_DB_PACKETS`), raw PCAP buffer (`MAX_PCAP_BUFFER_PACKETS`), and payload previews (`MAX_PAYLOAD_DISPLAY_BYTES`) are bounded to prevent runaway memory or disk usage.
# codeAlpha_Network_Sniffer
