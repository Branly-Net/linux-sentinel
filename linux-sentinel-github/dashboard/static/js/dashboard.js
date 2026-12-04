let eventChart;

function fmtBytes(value) {
  if (value === null || value === undefined) return "--";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let n = Number(value), i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}
function fmtDuration(seconds) {
  const d = Math.floor(seconds / 86400), h = Math.floor(seconds % 86400 / 3600), m = Math.floor(seconds % 3600 / 60);
  return `${d}d ${h}h ${m}m`;
}
function setMeter(id, value) {
  const el = document.getElementById(id);
  el.style.width = `${Math.max(0, Math.min(100, value || 0))}%`;
}
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
async function getJSON(path) {
  const response = await fetch(path, {credentials:"same-origin", cache:"no-store"});
  if (response.status === 401) { window.location.href = "/login"; throw new Error("Login required"); }
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}
async function loadOverview() {
  const data = await getJSON("/api/overview"), s = data.system;
  document.getElementById("cpu").textContent = `${s.cpu_percent.toFixed(1)}%`;
  document.getElementById("memory").textContent = `${s.memory_percent.toFixed(1)}%`;
  document.getElementById("disk").textContent = `${s.disk_percent.toFixed(1)}%`;
  setMeter("cpu-meter", s.cpu_percent); setMeter("memory-meter", s.memory_percent); setMeter("disk-meter", s.disk_percent);
  document.getElementById("memory-detail").textContent = `${fmtBytes(s.memory_used)} / ${fmtBytes(s.memory_total)}`;
  document.getElementById("disk-detail").textContent = `${fmtBytes(s.disk_used)} / ${fmtBytes(s.disk_total)}`;
  document.getElementById("process-count").textContent = data.process_count;
  document.getElementById("hostname").textContent = `Host: ${s.hostname}`;
  document.getElementById("host-info").textContent = s.hostname;
  document.getElementById("uptime").textContent = fmtDuration(s.uptime_seconds);
  document.getElementById("net-sent").textContent = fmtBytes(s.network_sent);
  document.getElementById("net-recv").textContent = fmtBytes(s.network_recv);
  document.getElementById("log-status").textContent = data.log_error || `${data.recent_event_count} recent events`;
  document.getElementById("footer-time").textContent = s.time;

  // Update Live Monitoring page
  document.getElementById("monitor-cpu").textContent = `${s.cpu_percent.toFixed(1)}%`;
  document.getElementById("monitor-memory").textContent = `${s.memory_percent.toFixed(1)}%`;
  document.getElementById("monitor-disk").textContent = `${s.disk_percent.toFixed(1)}%`;

  setMeter("monitor-cpu-meter", s.cpu_percent);
  setMeter("monitor-memory-meter", s.memory_percent);
  setMeter("monitor-disk-meter", s.disk_percent);

  document.getElementById("monitor-memory-detail").textContent =
    `${fmtBytes(s.memory_used)} / ${fmtBytes(s.memory_total)}`;

  document.getElementById("monitor-disk-detail").textContent =
    `${fmtBytes(s.disk_used)} / ${fmtBytes(s.disk_total)}`;

  document.getElementById("monitor-uptime").textContent =
    fmtDuration(s.uptime_seconds);

  document.getElementById("monitor-net-sent").textContent =
    fmtBytes(s.network_sent);

  document.getElementById("monitor-net-recv").textContent =
    fmtBytes(s.network_recv);

  updateChart(data.event_levels || {});
}
function updateChart(levels) {
  const canvas = document.getElementById("event-chart");
  const labels = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
  const values = labels.map(k => levels[k] || 0);
  if (eventChart) {
    eventChart.data.datasets[0].data = values; eventChart.update(); return;
  }
  if (typeof Chart === "undefined") return;
  eventChart = new Chart(canvas, {type:"bar", data:{labels, datasets:[{label:"Events",data:values,borderWidth:1,borderRadius:5}]},
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:"#91a0bb"},grid:{display:false}},y:{beginAtZero:true,ticks:{color:"#91a0bb",precision:0},grid:{color:"#26334d"}}}}});
}

async function loadEvents() {
  const data = await getJSON("/api/events?limit=100");
  const events = Array.isArray(data.events) ? data.events : [];

  const renderRows = (items) => {
    if (data.error) {
      return `<tr><td colspan="4">${esc(data.error)}</td></tr>`;
    }

    if (!items.length) {
      return `<tr><td colspan="4">Belum ada event.</td></tr>`;
    }

    return items.map(e => `
      <tr>
        <td>${esc(e.timestamp || "-")}</td>
        <td><strong>${esc(e.event_type || "-")}</strong></td>
        <td><span class="level ${esc(e.level || "INFO")}">${esc(e.level || "INFO")}</span></td>
        <td class="details">${esc(JSON.stringify(e.data || {}))}</td>
      </tr>
    `).join("");
  };

  // Tabel halaman Security Events
  const body = document.getElementById("events-body");
  if (body) body.innerHTML = renderRows(events);

  // Tabel Recent Security Activity di Overview
  const overviewBody = document.getElementById("overview-events-body");
  if (overviewBody) overviewBody.innerHTML = renderRows(events.slice(0, 5));

  // Riwayat rekomendasi respons Phase 6
  const responseEvents = events.filter(e =>
    /RESPONSE|CONTAIN|QUARANTINE|BLOCK|ISOLAT/i.test(e.event_type || "")
  );

  const target = document.getElementById("response-list");

  if (target) {
    target.innerHTML = responseEvents.length
      ? responseEvents.map(e => `
          <article class="response-item">
            <strong>${esc(e.event_type)}</strong>
            <div class="muted">${esc(e.timestamp || "-")}</div>
            <div class="details">${esc(JSON.stringify(e.data || {}))}</div>
          </article>
        `).join("")
      : `<p class="muted">Belum ada event respons Phase 6 yang tercatat.</p>`;
  }
}


async function loadProcesses() {
  const data = await getJSON("/api/processes");
  const body = document.getElementById("processes-body");

  if (!body) return;

  body.innerHTML = data.processes.map(p => `
    <tr>
      <td>${esc(p.pid)}</td>
      <td>${esc(p.name)}</td>
      <td>${esc(p.user)}</td>
      <td>${Number(p.cpu_percent).toFixed(1)}%</td>
      <td>${Number(p.memory_percent).toFixed(1)}%</td>
      <td>${esc(p.status)}</td>
      <td>
        <button
          class="kill-button"
          onclick="killProcess(${Number(p.pid)}, ${Number(p.create_time)})"
          ${p.user !== "sentinelweb" || p.pid === 0 ? "disabled" : ""}
        >KILL</button>
      </td>
    </tr>
  `).join("") || `
    <tr><td colspan="7">Tidak ada data proses.</td></tr>
  `;
}

async function killProcess(pid, createTime) {
  if (!confirm(`Yakin ingin menghentikan proses PID ${pid}?`)) return;

  try {
    const response = await fetch("/api/processes/kill", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": document.body.dataset.csrf
      },
      body: JSON.stringify({
        pid: pid,
        create_time: createTime
      })
    });

    const result = await response.json();

    if (!response.ok) {
      alert(result.error || "Gagal menghentikan proses.");
      return;
    }

    alert(result.message);
    await loadProcesses();

  } catch (error) {
    console.error(error);
    alert("Terjadi kesalahan saat mengirim perintah KILL.");
  }
}

async function loadThreats() {
  const data = await getJSON("/api/threats");

  document.getElementById("threat-high-count").textContent =
    data.high_critical_count;

  document.getElementById("threat-medium-count").textContent =
    data.medium_count;

  document.getElementById("threat-detection-count").textContent =
    data.total_detections;

  const tbody = document.getElementById("threats-body");

  if (!tbody) return;

  if (!data.detections || data.detections.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="4">No threat detections recorded.</td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = data.detections.map(event => {
    const details = JSON.stringify(event.data || {});

    return `
      <tr>
        <td>${esc(event.timestamp)}</td>
        <td>${esc(event.event_type)}</td>
        <td>${esc(event.level || "INFO")}</td>
        <td>${esc(details)}</td>
      </tr>
    `;
  }).join("");
}

async function loadIncidents() {
  const data = await getJSON("/api/incidents");
  const tbody = document.getElementById("incidents-body");

  if (!tbody) return;

  if (data.error) {
    tbody.innerHTML = `
      <tr><td colspan="4">${esc(data.error)}</td></tr>
    `;
    return;
  }

  if (!data.incidents || data.incidents.length === 0) {
    tbody.innerHTML = `
      <tr><td colspan="4">No high or critical incidents found.</td></tr>
    `;
    return;
  }

  tbody.innerHTML = data.incidents.map(event => {
    const details = JSON.stringify(event.data || {});

    return `
      <tr>
        <td>${esc(event.timestamp || "-")}</td>
        <td>${esc(event.event_type || "-")}</td>
        <td>${esc(event.level || "-")}</td>
        <td class="details">${esc(details)}</td>
      </tr>
    `;
  }).join("");
}

async function loadMalware() {
  const data = await getJSON("/api/malware");

  const yaraCount = document.getElementById("yara-count");
  const clamavCount = document.getElementById("clamav-count");
  const scanCount = document.getElementById("scan-count");
  const tbody = document.getElementById("malware-body");

  if (yaraCount) yaraCount.textContent = data.yara_count ?? 0;
  if (clamavCount) clamavCount.textContent = data.clamav_count ?? 0;
  if (scanCount) scanCount.textContent = data.scan_count ?? 0;

  if (!tbody) return;

  if (data.error) {
    tbody.innerHTML = `<tr><td colspan="4">${esc(data.error)}</td></tr>`;
    return;
  }

  if (!data.events || data.events.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4">Belum ada aktivitas malware scan.</td></tr>`;
    return;
  }

  tbody.innerHTML = data.events.map(event => {
    const details = event.data || {};
    const engine = details.engine || "-";
    const result = details.error || details.status || event.level || "-";

    return `
      <tr>
        <td>${esc(event.timestamp || "-")}</td>
        <td>${esc(event.event_type || "-")}</td>
        <td>${esc(engine)}</td>
        <td class="details">${esc(result)} — ${esc(JSON.stringify(details))}</td>
      </tr>
    `;
  }).join("");
}

async function refreshAll() {
  try {
    await Promise.all([
      loadOverview(),
      loadEvents(),
      loadProcesses(),
      loadThreats(),
      loadMalware(),
      loadIncidents()
    ]);
  } catch (error) {
    console.error(error);
  }
}
function initNavigation() {
  const links = document.querySelectorAll(".nav-link[data-section]");
  const sections = document.querySelectorAll(".page-section");
  const currentPage = document.getElementById("current-page");

  function activateSection(sectionId) {
    const target = document.getElementById(sectionId);

    if (!target || !target.classList.contains("page-section")) {
      return;
    }

    sections.forEach(section => {
      section.classList.toggle("active", section.id === sectionId);
    });

    links.forEach(link => {
      link.classList.toggle(
        "active",
        link.dataset.section === sectionId
      );
    });

    const activeLink = document.querySelector(
      `.nav-link[data-section="${sectionId}"]`
    );

    if (currentPage && activeLink) {
      currentPage.textContent = activeLink.textContent.trim();
    }

    history.replaceState(null, "", `#${sectionId}`);
  }

  links.forEach(link => {
    link.addEventListener("click", event => {
      event.preventDefault();
      activateSection(link.dataset.section);
    });
  });

  const initialSection = location.hash.substring(1);
  activateSection(
    initialSection || "overview"
  );
}

document.addEventListener("DOMContentLoaded", () => {
  initNavigation();

  const refreshButton = document.getElementById("refresh");

  if (refreshButton) {
    refreshButton.addEventListener("click", refreshAll);
  }

  refreshAll();
  setInterval(refreshAll, 5000);
});
