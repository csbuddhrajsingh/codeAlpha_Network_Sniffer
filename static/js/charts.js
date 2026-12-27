/* =====================================================================
   NetScope – Chart.js Helpers (Protocol Distribution & Activity Graphs)
   ===================================================================== */

window.NetScopeCharts = (function () {
    const PROTOCOL_COLORS = {
        TCP: "#38bdf8",
        UDP: "#a78bfa",
        ICMP: "#fbbf24",
        ICMPV6: "#f59e0b",
        DNS: "#34d399",
        HTTP: "#22d3ee",
        TLS: "#f472b6",
        HTTPS: "#f472b6",
        ARP: "#fb923c",
        IPV4: "#60a5fa",
        IPV6: "#818cf8",
        ETHERNET: "#94a3b8",
        OTHER: "#64748b",
    };

    const instances = {};

    function getColor(proto) {
        return PROTOCOL_COLORS[(proto || "OTHER").toUpperCase()] || "#64748b";
    }

    function createProtocolDoughnut(canvasId, distribution) {
        const el = document.getElementById(canvasId);
        if (!el || typeof Chart === "undefined") return null;

        const labels = Object.keys(distribution || {});
        const data = labels.map((k) => distribution[k]);
        const colors = labels.map(getColor);

        if (instances[canvasId]) {
            instances[canvasId].data.labels = labels.length ? labels : ["No Traffic"];
            instances[canvasId].data.datasets[0].data = data.length ? data : [1];
            instances[canvasId].data.datasets[0].backgroundColor = colors.length ? colors : ["#1e293b"];
            instances[canvasId].update("none");
            return instances[canvasId];
        }

        instances[canvasId] = new Chart(el, {
            type: "doughnut",
            data: {
                labels: labels.length ? labels : ["No Traffic"],
                datasets: [{
                    data: data.length ? data : [1],
                    backgroundColor: colors.length ? colors : ["#1e293b"],
                    borderColor: "#0f172a",
                    borderWidth: 2,
                    hoverOffset: 6,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "64%",
                plugins: {
                    legend: {
                        position: "right",
                        labels: {
                            color: "#cbd5e1",
                            padding: 12,
                            usePointStyle: true,
                            pointStyle: "circle",
                            font: { size: 12 },
                        },
                    },
                    tooltip: {
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        borderWidth: 1,
                        titleColor: "#f8fafc",
                        bodyColor: "#cbd5e1",
                    },
                },
            },
        });
        return instances[canvasId];
    }

    function createProtocolBar(canvasId, distribution) {
        const el = document.getElementById(canvasId);
        if (!el || typeof Chart === "undefined") return null;

        const entries = Object.entries(distribution || {}).sort((a, b) => b[1] - a[1]);
        const labels = entries.map(([k]) => k);
        const data = entries.map(([, v]) => v);
        const colors = labels.map(getColor);

        if (instances[canvasId]) {
            instances[canvasId].data.labels = labels;
            instances[canvasId].data.datasets[0].data = data;
            instances[canvasId].data.datasets[0].backgroundColor = colors;
            instances[canvasId].update("none");
            return instances[canvasId];
        }

        instances[canvasId] = new Chart(el, {
            type: "bar",
            data: {
                labels,
                datasets: [{
                    label: "Packets",
                    data,
                    backgroundColor: colors,
                    borderRadius: 6,
                    maxBarThickness: 46,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        borderWidth: 1,
                    },
                },
                scales: {
                    x: {
                        ticks: { color: "#94a3b8" },
                        grid: { color: "rgba(30,41,59,0.5)" },
                    },
                    y: {
                        beginAtZero: true,
                        ticks: { color: "#94a3b8", precision: 0 },
                        grid: { color: "rgba(30,41,59,0.5)" },
                    },
                },
            },
        });
        return instances[canvasId];
    }

    function createActivityLine(canvasId, series) {
        const el = document.getElementById(canvasId);
        if (!el || typeof Chart === "undefined") return null;

        const labels = (series || []).map((p) => p.time);
        const data = (series || []).map((p) => p.count);

        if (instances[canvasId]) {
            instances[canvasId].data.labels = labels.length ? labels : ["Waiting..."];
            instances[canvasId].data.datasets[0].data = data.length ? data : [0];
            instances[canvasId].update("none");
            return instances[canvasId];
        }

        const ctx = el.getContext("2d");
        const gradient = ctx.createLinearGradient(0, 0, 0, 260);
        gradient.addColorStop(0, "rgba(56, 189, 248, 0.35)");
        gradient.addColorStop(1, "rgba(56, 189, 248, 0.0)");

        instances[canvasId] = new Chart(el, {
            type: "line",
            data: {
                labels: labels.length ? labels : ["Waiting..."],
                datasets: [{
                    label: "Packets",
                    data: data.length ? data : [0],
                    borderColor: "#38bdf8",
                    backgroundColor: gradient,
                    fill: true,
                    tension: 0.35,
                    borderWidth: 2,
                    pointRadius: 3,
                    pointBackgroundColor: "#38bdf8",
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        borderWidth: 1,
                    },
                },
                scales: {
                    x: {
                        ticks: { color: "#94a3b8", maxRotation: 0, autoSkip: true, maxTicksLimit: 8 },
                        grid: { display: false },
                    },
                    y: {
                        beginAtZero: true,
                        ticks: { color: "#94a3b8", precision: 0 },
                        grid: { color: "rgba(30,41,59,0.5)" },
                    },
                },
            },
        });
        return instances[canvasId];
    }

    return {
        getColor,
        createProtocolDoughnut,
        createProtocolBar,
        createActivityLine,
    };
})();
