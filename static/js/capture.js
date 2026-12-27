/* =====================================================================
   NetScope – Live Capture & Packet Table Controller
   ===================================================================== */

document.addEventListener("DOMContentLoaded", () => {
    const capturePage = document.getElementById("ns-capture-page");
    if (!capturePage) return;

    const btnStart = document.getElementById("btn-start-capture");
    const btnStop = document.getElementById("btn-stop-capture");
    const btnSample = document.getElementById("btn-load-sample");
    const btnClear = document.getElementById("btn-clear-packets");
    const btnRefreshIfaces = document.getElementById("btn-refresh-ifaces");
    const ifaceSelect = document.getElementById("iface-select");
    const bpfInput = document.getElementById("bpf-filter");
    const uploadForm = document.getElementById("pcap-upload-form");
    const searchInput = document.getElementById("live-search");
    const tbody = document.getElementById("live-packets-body");
    const errorBox = document.getElementById("capture-error-box");

    let activeProtocol = "";
    let allPackets = [];
    const MAX_LIVE_ROWS = 250;

    function showCaptureError(msg) {
        if (!errorBox) return;
        if (!msg) {
            errorBox.classList.add("d-none");
            errorBox.textContent = "";
            return;
        }
        errorBox.textContent = msg;
        errorBox.classList.remove("d-none");
    }

    function updateStatusUI(status) {
        if (!status) return;
        NetScope.updateTopStatus(status);
        const stateBadge = document.getElementById("cap-state");
        const countEl = document.getElementById("cap-packet-count");
        const ppsEl = document.getElementById("cap-pps");
        const storedEl = document.getElementById("cap-stored-count");

        if (stateBadge) {
            stateBadge.textContent = status.running ? `Capturing on ${status.interface}` : "Stopped";
            stateBadge.className = status.running
                ? "badge bg-success-subtle text-success border border-success-subtle px-2 py-1"
                : "badge bg-secondary-subtle text-secondary border border-secondary-subtle px-2 py-1";
        }
        if (countEl) countEl.textContent = (status.session_packets || 0).toLocaleString();
        if (ppsEl) ppsEl.textContent = `${status.packets_per_sec || 0} pkt/s`;
        if (storedEl) storedEl.textContent = (status.total_stored || 0).toLocaleString();

        if (btnStart) btnStart.disabled = !!status.running;
        if (btnStop) btnStop.disabled = !status.running;

        if (status.last_error) {
            showCaptureError(status.last_error);
        }
    }

    function matchesFilters(pkt) {
        if (activeProtocol && (pkt.protocol || "").toUpperCase() !== activeProtocol) {
            return false;
        }
        const term = (searchInput ? searchInput.value : "").trim().toLowerCase();
        if (!term) return true;
        return [pkt.src_ip, pkt.dst_ip, pkt.protocol, pkt.summary, pkt.dns_query, pkt.src_port, pkt.dst_port]
            .some((field) => String(field || "").toLowerCase().includes(term));
    }

    function rowHtml(pkt) {
        const flags = pkt.tcp_flags ? `<span class="badge bg-dark border border-secondary text-info ms-1">${NetScope.escapeHtml(pkt.tcp_flags)}</span>` : "";
        return `
            <tr onclick="window.location='/packets/${pkt.id}'">
                <td class="mono text-secondary">#${pkt.id}</td>
                <td class="mono">${NetScope.formatTime(pkt.timestamp)}</td>
                <td class="mono">${NetScope.escapeHtml(pkt.src_ip)}</td>
                <td class="mono">${pkt.src_port !== null && pkt.src_port !== undefined ? pkt.src_port : "-"}</td>
                <td class="mono">${NetScope.escapeHtml(pkt.dst_ip)}</td>
                <td class="mono">${pkt.dst_port !== null && pkt.dst_port !== undefined ? pkt.dst_port : "-"}</td>
                <td>${NetScope.protoBadge(pkt.protocol)}</td>
                <td class="mono">${pkt.length} B</td>
                <td class="summary-cell">${NetScope.escapeHtml(pkt.summary)}${flags}</td>
            </tr>
        `;
    }

    function renderTable() {
        if (!tbody) return;
        const filtered = allPackets.filter(matchesFilters);
        if (!filtered.length) {
            tbody.innerHTML = `<tr><td colspan="9" class="text-center text-secondary py-4">No matching packets to display. Start live capture or load the sample PCAP.</td></tr>`;
            return;
        }
        tbody.innerHTML = filtered.map(rowHtml).join("");
    }

    async function loadInitialPackets() {
        try {
            const [res, status] = await Promise.all([
                NetScope.apiFetch("/api/packets?limit=150"),
                NetScope.apiFetch("/api/capture/status"),
            ]);
            allPackets = res.packets || [];
            renderTable();
            updateStatusUI(status);
        } catch (err) {
            NetScope.showToast(err.message, "danger");
        }
    }

    if (btnStart) {
        btnStart.addEventListener("click", async () => {
            showCaptureError("");
            const iface = ifaceSelect ? ifaceSelect.value : "";
            const bpf = bpfInput ? bpfInput.value.trim() : "";
            try {
                const res = await NetScope.apiFetch("/api/capture/start", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ interface: iface, bpf_filter: bpf }),
                });
                NetScope.showToast(res.message, "success");
                updateStatusUI(res.status);
            } catch (err) {
                showCaptureError(err.message);
                NetScope.showToast(err.message, "danger");
            }
        });
    }

    if (btnStop) {
        btnStop.addEventListener("click", async () => {
            try {
                const res = await NetScope.apiFetch("/api/capture/stop", { method: "POST" });
                NetScope.showToast(res.message, "info");
                updateStatusUI(res.status);
            } catch (err) {
                NetScope.showToast(err.message, "danger");
            }
        });
    }

    if (btnSample) {
        btnSample.addEventListener("click", async () => {
            showCaptureError("");
            try {
                await NetScope.loadSamplePcap(btnSample);
                await loadInitialPackets();
            } catch (err) {
                showCaptureError(err.message);
            }
        });
    }

    if (btnClear) {
        btnClear.addEventListener("click", async () => {
            if (!confirm("Clear all captured packets from the database and memory buffer?")) return;
            try {
                const res = await NetScope.apiFetch("/api/packets", { method: "DELETE" });
                allPackets = [];
                renderTable();
                updateStatusUI(res.status);
                NetScope.showToast(`Cleared ${res.deleted} packets.`, "info");
            } catch (err) {
                NetScope.showToast(err.message, "danger");
            }
        });
    }

    if (btnRefreshIfaces) {
        btnRefreshIfaces.addEventListener("click", async () => {
            try {
                const res = await NetScope.apiFetch("/api/interfaces");
                ifaceSelect.innerHTML = (res.interfaces || []).map(
                    (i) => `<option value="${NetScope.escapeHtml(i.name)}">${NetScope.escapeHtml(i.label)} [${NetScope.escapeHtml(i.state)}]</option>`
                ).join("");
                NetScope.showToast("Interface list refreshed.", "info");
            } catch (err) {
                NetScope.showToast(err.message, "danger");
            }
        });
    }

    if (uploadForm) {
        uploadForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const fileInput = document.getElementById("pcap-file-input");
            if (!fileInput || !fileInput.files.length) {
                NetScope.showToast("Please choose a .pcap or .pcapng file.", "warning");
                return;
            }
            const formData = new FormData();
            formData.append("file", fileInput.files[0]);
            try {
                const res = await NetScope.apiFetch("/api/capture/upload-pcap", {
                    method: "POST",
                    body: formData,
                });
                NetScope.showToast(res.message, "success");
                fileInput.value = "";
                await loadInitialPackets();
            } catch (err) {
                showCaptureError(err.message);
                NetScope.showToast(err.message, "danger");
            }
        });
    }

    document.querySelectorAll("[data-proto-chip]").forEach((chip) => {
        chip.addEventListener("click", () => {
            document.querySelectorAll("[data-proto-chip]").forEach((c) => c.classList.remove("active"));
            chip.classList.add("active");
            activeProtocol = chip.getAttribute("data-proto-chip") || "";
            renderTable();
        });
    });

    if (searchInput) {
        searchInput.addEventListener("input", renderTable);
    }

    loadInitialPackets();

    const socket = NetScope.connectSocket({
        onStatus: updateStatusUI,
        onPacket: (pkt) => {
            allPackets.unshift(pkt);
            if (allPackets.length > MAX_LIVE_ROWS) {
                allPackets.pop();
            }
            renderTable();
        },
        onError: (payload) => showCaptureError(payload.message),
    });

    if (!socket) {
        setInterval(loadInitialPackets, 2500);
    }
});
