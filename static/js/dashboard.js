/* =====================================================================
   NetScope – Shared Helpers & Dashboard Controller
   ===================================================================== */

window.NetScope = (function () {
    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute("content") : "";
    }

    function escapeHtml(value) {
        if (value === null || value === undefined) return "";
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function formatBytes(bytes) {
        const n = Number(bytes) || 0;
        if (n < 1024) return n + " B";
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
        if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + " MB";
        return (n / (1024 * 1024 * 1024)).toFixed(2) + " GB";
    }

    function formatTime(iso) {
        if (!iso) return "-";
        try {
            const d = new Date(iso);
            return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
        } catch {
            return iso;
        }
    }

    function protoBadge(proto) {
        const p = (proto || "OTHER").toUpperCase();
        return `<span class="ns-proto ns-proto-${escapeHtml(p)}">${escapeHtml(p)}</span>`;
    }

    function showToast(message, variant = "info") {
        const container = document.getElementById("ns-toast-container");
        if (!container) return;
        const colors = {
            success: "border-success text-success",
            danger: "border-danger text-danger",
            warning: "border-warning text-warning",
            info: "border-info text-info",
        };
        const div = document.createElement("div");
        div.className = `alert bg-dark ${colors[variant] || colors.info} py-2 px-3 shadow mb-2 small`;
        div.style.borderWidth = "1px";
        div.textContent = message;
        container.appendChild(div);
        setTimeout(() => div.remove(), 4500);
    }

    async function apiFetch(url, options = {}) {
        const opts = { ...options };
        opts.headers = { ...(options.headers || {}) };
        if (opts.method && ["POST", "PUT", "PATCH", "DELETE"].includes(opts.method.toUpperCase())) {
            opts.headers["X-CSRF-Token"] = getCsrfToken();
        }
        const resp = await fetch(url, opts);
        const contentType = resp.headers.get("content-type") || "";
        const data = contentType.includes("application/json") ? await resp.json() : await resp.text();
        if (!resp.ok) {
            const errMsg = (data && (data.error || data.message)) || `Request failed (${resp.status})`;
            throw new Error(errMsg);
        }
        return data;
    }

    function updateTopStatus(status) {
        const pill = document.getElementById("ns-global-status");
        const text = document.getElementById("ns-global-status-text");
        if (!pill || !text || !status) return;
        if (status.running) {
            pill.classList.add("live");
            text.textContent = `LIVE • ${status.interface || ""} (${status.packets_per_sec || 0} pps)`;
        } else {
            pill.classList.remove("live");
            text.textContent = `IDLE • ${status.total_stored || 0} pkts`;
        }
    }

    function connectSocket(handlers = {}) {
        if (typeof io === "undefined") {
            return null;
        }
        try {
            const socket = io({ transports: ["websocket", "polling"] });
            socket.on("capture_status", (status) => {
                updateTopStatus(status);
                if (handlers.onStatus) handlers.onStatus(status);
            });
            socket.on("stats_update", (stats) => {
                if (handlers.onStats) handlers.onStats(stats);
            });
            socket.on("new_packet", (pkt) => {
                if (handlers.onPacket) handlers.onPacket(pkt);
            });
            socket.on("capture_error", (payload) => {
                showToast(payload.message || "Capture error occurred", "danger");
                if (handlers.onError) handlers.onError(payload);
            });
            return socket;
        } catch {
            return null;
        }
    }

    async function loadSamplePcap(buttonEl) {
        const original = buttonEl ? buttonEl.innerHTML : "";
        if (buttonEl) {
            buttonEl.disabled = true;
            buttonEl.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Loading...';
        }
        try {
            const res = await apiFetch("/api/capture/load-sample", { method: "POST" });
            showToast(res.message || "Sample PCAP loaded.", "success");
            return res;
        } catch (err) {
            showToast(err.message, "danger");
            throw err;
        } finally {
            if (buttonEl) {
                buttonEl.disabled = false;
                buttonEl.innerHTML = original;
            }
        }
    }

    function initDashboard() {
        if (!document.getElementById("ns-dashboard-page")) return;

        function renderStats(stats) {
            if (!stats) return;
            const setText = (id, val) => {
                const el = document.getElementById(id);
                if (el) el.textContent = val;
            };
            setText("stat-total-packets", (stats.total_packets || 0).toLocaleString());
            setText("stat-tcp-count", (stats.tcp_count || 0).toLocaleString());
            setText("stat-udp-count", (stats.udp_count || 0).toLocaleString());
            setText("stat-icmp-count", (stats.icmp_count || 0).toLocaleString());
            setText("stat-other-count", (stats.other_count || 0).toLocaleString());
            setText("stat-total-bytes", formatBytes(stats.total_bytes || 0));

            NetScopeCharts.createProtocolDoughnut("chart-protocol-dist", stats.protocol_distribution || {});
            NetScopeCharts.createActivityLine("chart-activity", stats.activity_series || []);

            renderIpList("top-sources-body", stats.top_sources || [], "No source IPs yet.");
            renderIpList("top-dests-body", stats.top_destinations || [], "No destination IPs yet.");
        }

        function renderIpList(tbodyId, rows, emptyMsg) {
            const tbody = document.getElementById(tbodyId);
            if (!tbody) return;
            if (!rows.length) {
                tbody.innerHTML = `<tr><td colspan="3" class="text-center text-secondary py-3">${escapeHtml(emptyMsg)}</td></tr>`;
                return;
            }
            const maxCnt = Math.max(...rows.map((r) => r.count), 1);
            tbody.innerHTML = rows.map((r) => {
                const pct = Math.round((r.count / maxCnt) * 100);
                return `
                    <tr>
                        <td class="mono">${escapeHtml(r.ip)}</td>
                        <td class="text-end mono">${r.count}</td>
                        <td style="width:36%">
                            <div class="d-flex align-items-center gap-2">
                                <div class="progress flex-grow-1" style="height:6px;background:#1e293b;">
                                    <div class="progress-bar" style="width:${pct}%;background:#38bdf8;"></div>
                                </div>
                                <span class="text-secondary small mono">${formatBytes(r.bytes)}</span>
                            </div>
                        </td>
                    </tr>`;
            }).join("");
        }

        function renderRecentPackets(packets) {
            const tbody = document.getElementById("recent-packets-body");
            if (!tbody) return;
            if (!packets || !packets.length) {
                tbody.innerHTML = `<tr><td colspan="6" class="text-center text-secondary py-4">No packets captured yet. Start a live capture or click <strong>Load Sample PCAP</strong> above.</td></tr>`;
                return;
            }
            tbody.innerHTML = packets.map((p) => `
                <tr onclick="window.location='/packets/${p.id}'">
                    <td class="mono text-secondary">#${p.id}</td>
                    <td class="mono">${formatTime(p.timestamp)}</td>
                    <td class="mono">${escapeHtml(p.src_ip)}${p.src_port !== null ? ':' + p.src_port : ''}</td>
                    <td class="mono">${escapeHtml(p.dst_ip)}${p.dst_port !== null ? ':' + p.dst_port : ''}</td>
                    <td>${protoBadge(p.protocol)}</td>
                    <td class="summary-cell text-secondary">${escapeHtml(p.summary)}</td>
                </tr>
            `).join("");
        }

        async function refreshAll() {
            try {
                const [stats, pktRes, status] = await Promise.all([
                    apiFetch("/api/statistics"),
                    apiFetch("/api/packets?limit=12"),
                    apiFetch("/api/capture/status"),
                ]);
                renderStats(stats);
                renderRecentPackets(pktRes.packets || []);
                updateTopStatus(status);
            } catch (err) {
                console.error("Dashboard refresh failed:", err);
            }
        }

        if (window.__INITIAL_STATS__) {
            renderStats(window.__INITIAL_STATS__);
        }
        refreshAll();

        const btnSample = document.getElementById("btn-dashboard-sample");
        if (btnSample) {
            btnSample.addEventListener("click", async () => {
                await loadSamplePcap(btnSample);
                await refreshAll();
            });
        }

        const socket = connectSocket({
            onStats: renderStats,
            onPacket: () => refreshAll(),
        });

        // Gentle polling fallback when SocketIO is unavailable
        if (!socket) {
            setInterval(refreshAll, 3000);
        }
    }

    // Global mobile sidebar toggle
    document.addEventListener("DOMContentLoaded", () => {
        const toggle = document.getElementById("ns-sidebar-toggle");
        const sidebar = document.querySelector(".ns-sidebar");
        if (toggle && sidebar) {
            toggle.addEventListener("click", () => sidebar.classList.toggle("open"));
        }
        initDashboard();
    });

    return {
        escapeHtml,
        formatBytes,
        formatTime,
        protoBadge,
        showToast,
        apiFetch,
        updateTopStatus,
        connectSocket,
        loadSamplePcap,
    };
})();
