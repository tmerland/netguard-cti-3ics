(function () {
  "use strict";

  const state = {
    analysis: null,
    apiOnline: false,
    topoZoom: 1,
    selectedHostIp: null,
    activeView: "cockpit",
  };

  const VIEW_TITLES = {
    cockpit: "Cockpit SOC",
    topology: "Topologie Réseau & Exposition",
    explorer: "Explorateur CVE / CWE / CPE",
    scanner: "Scan Réseau & Import Nmap XML",
    reports: "Rapports & Organisation Équipe 3ICS",
  };

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function setStatus(online, text) {
    state.apiOnline = online;
    const pill = document.getElementById("api-status-pill");
    const label = document.getElementById("api-status-text");
    pill.classList.toggle("offline", !online);
    label.textContent = text;
  }

  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === `view-${viewName}`);
    });
    document.getElementById("page-title").textContent = VIEW_TITLES[viewName] || "NetGuard CTI";
    document.getElementById("sidebar").classList.remove("open");
  }

  async function loadInitialData() {
    if (window.location.protocol !== "file:") {
      try {
        const healthResp = await fetch("/api/health");
        if (healthResp.ok) {
          const health = await healthResp.json();
          const nmapBadge = document.getElementById("nmap-avail-badge");
          nmapBadge.textContent = health.nmap_available ? "Nmap : Disponible" : "Nmap : Absent (TCP Fallback)";
          setStatus(true, "API Python connectée");

          const demoResp = await fetch("/api/analysis/demo");
          if (demoResp.ok) {
            const data = await demoResp.json();
            applyAnalysis(data);
            return;
          }
        }
      } catch (_err) {
        // Fallback statique ci-dessous
      }
    }

    setStatus(false, "Mode aperçu statique");
    document.getElementById("nmap-avail-badge").textContent = "Serveur arrêté (lancer server.py)";
    if (window.NETGUARD_DEMO_FALLBACK) {
      applyAnalysis(window.NETGUARD_DEMO_FALLBACK);
    }
  }

  function applyAnalysis(data) {
    state.analysis = data;
    const meta = data.scan_meta || {};
    const summary = data.summary || {};

    document.getElementById("scan-meta-line").textContent =
      `Cible : ${meta.target || "—"} · Scanner : ${meta.scanner || "—"} · Horodatage : ${(meta.timestamp || "").slice(0, 19).replace("T", " ")}`;
    document.getElementById("nav-cve-count").textContent = summary.total_findings ?? 0;

    const ctiStatus = data.cti_status || {};
    document.getElementById("chip-cti-mode").textContent =
      `CTI : NVD(${ctiStatus.nvd || "local"}) · KEV(${ctiStatus.kev || "local"})`;

    renderCockpit(data);
    populateExplorerFilters(data);
    renderExplorerTable();
    renderTopology();
    renderReportsPreview(data);
  }

  function renderCockpit(data) {
    const s = data.summary || {};
    const score = Number(s.posture_score || 0);
    const arc = document.getElementById("gauge-arc");
    const totalLen = 251.2;
    arc.style.strokeDashoffset = String(totalLen - (totalLen * Math.max(0, Math.min(100, score))) / 100);
    arc.style.stroke = score >= 75 ? "var(--low)" : score >= 50 ? "var(--med)" : "var(--crit)";

    document.getElementById("posture-score-val").textContent = score.toFixed(1);
    document.getElementById("posture-grade-badge").textContent = `Grade ${s.posture_grade || "—"}`;
    document.getElementById("posture-comment").textContent =
      score < 50
        ? "Exposition critique : plusieurs CVE activement exploitées (CISA KEV) requièrent un correctif immédiat."
        : score < 75
          ? "Surface d'attaque modérée : priorisez les vulnérabilités P0/P1 et isolez la DMZ."
          : "Posture globalement maîtrisée : maintenez la veille CTI continue.";

    document.getElementById("kpi-hosts").textContent = s.total_hosts ?? 0;
    document.getElementById("kpi-ports").textContent = s.total_ports ?? 0;
    document.getElementById("kpi-cves").textContent = s.total_findings ?? 0;
    document.getElementById("kpi-kev").textContent = s.kev_findings ?? 0;
    document.getElementById("kpi-urgent").textContent = `${s.p0_findings ?? 0} / ${s.p1_findings ?? 0}`;

    // Severity bars
    const sevDist = s.severity_distribution || {};
    const total = Math.max(1, s.total_findings || 1);
    const sevDefs = [
      ["CRITICAL", "var(--crit)"],
      ["HIGH", "var(--high)"],
      ["MEDIUM", "var(--med)"],
      ["LOW", "var(--low)"],
    ];
    document.getElementById("severity-chart").innerHTML = sevDefs
      .map(([name, color]) => {
        const count = sevDist[name] || 0;
        const pct = Math.round((count / total) * 100);
        return `<div class="bar-row">
          <span>${name}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color}"></div></div>
          <span class="mono">${count}</span>
        </div>`;
      })
      .join("");

    // Priorities
    const pDist = s.priority_distribution || {};
    document.getElementById("priority-pills").innerHTML = ["P0", "P1", "P2", "P3", "P4"]
      .map((p) => `<span class="prio-badge prio-${p}">${p} : ${pDist[p] || 0}</span>`)
      .join("");

    // Top CWEs
    const cwes = s.top_cwes || [];
    document.getElementById("cwe-chart").innerHTML = cwes.length
      ? cwes
          .map(
            (c) => `<div class="cwe-row">
              <span><strong class="mono">${esc(c.cwe_id)}</strong> — ${esc(c.cwe_name)}</span>
              <span class="badge badge-info">${c.count}</span>
            </div>`
          )
          .join("")
      : `<p class="muted-note">Aucune faiblesse CWE détectée.</p>`;

    // Hosts table
    const hosts = data.hosts || [];
    document.getElementById("cockpit-hosts-tbody").innerHTML = hosts
      .map((h) => {
        const svcs = (h.ports || []).map((p) => `${p.port}/${p.service}`).join(", ") || "Aucun";
        const lvl = (h.risk_level || "SAFE").toLowerCase();
        return `<tr data-host-ip="${esc(h.ip)}">
          <td><strong>${esc(h.hostname)}</strong><br><span class="mono muted-tag">${esc(h.ip)}</span></td>
          <td>${esc(h.zone)}</td>
          <td>${esc(h.os)}</td>
          <td class="mono">${esc(svcs)}</td>
          <td>${h.vuln_count || 0} ${h.kev_count ? `<span class="badge-kev">${h.kev_count} KEV</span>` : ""}</td>
          <td><span class="badge badge-${lvl}">${h.host_risk_score} / 100</span></td>
          <td><button class="btn btn-ghost btn-sm" data-inspect-ip="${esc(h.ip)}">Inspecter</button></td>
        </tr>`;
      })
      .join("");

    document.querySelectorAll("[data-inspect-ip]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        state.selectedHostIp = btn.dataset.inspectIp;
        switchView("topology");
        renderTopology();
      });
    });
  }

  function renderTopology() {
    if (!state.analysis) return;
    const svg = document.getElementById("topo-svg");
    const zoneFilter = document.getElementById("topo-zone-filter").value;
    const kevOnly = document.getElementById("topo-kev-only").checked;

    const allHosts = state.analysis.hosts || [];
    const hosts = allHosts.filter((h) => {
      if (zoneFilter !== "ALL" && h.zone !== zoneFilter) return false;
      if (kevOnly && !(h.kev_count > 0 || h.risk_level === "CRITICAL")) return false;
      return true;
    });

    const W = 880;
    const H = 500;
    const zones = Array.from(new Set(hosts.map((h) => h.zone || "LAN")));
    const hub = { x: W / 2, y: 74 };

    // Position nodes grouped by zone columns
    const positions = new Map();
    const colCount = Math.max(1, zones.length);
    zones.forEach((z, zIdx) => {
      const zHosts = hosts.filter((h) => (h.zone || "LAN") === z);
      const colX = ((zIdx + 0.5) / colCount) * (W - 80) + 40;
      zHosts.forEach((h, hIdx) => {
        const offsetX = zHosts.length > 1 ? ((hIdx % 2 === 0 ? -1 : 1) * 58) : 0;
        const rowY = 185 + Math.floor(hIdx / 1) * (zHosts.length > 2 ? 95 : 130);
        positions.set(h.ip, {
          x: Math.max(85, Math.min(W - 85, colX + offsetX)),
          y: Math.min(H - 60, rowY),
        });
      });
    });

    const colorForHost = (h) => {
      if (h.kev_count > 0 || h.risk_level === "CRITICAL") return "var(--crit)";
      if (h.risk_level === "HIGH") return "var(--high)";
      if (h.risk_level === "MEDIUM") return "var(--med)";
      return "var(--low)";
    };

    let markup = `<g transform="translate(${(W * (1 - state.topoZoom)) / 2}, ${(H * (1 - state.topoZoom)) / 2}) scale(${state.topoZoom})">`;
    // Hub
    markup += `<g>
      <circle cx="${hub.x}" cy="${hub.y}" r="26" fill="rgba(56,189,248,0.14)" stroke="var(--accent)" stroke-width="2"/>
      <text x="${hub.x}" y="${hub.y + 4}" text-anchor="middle" fill="var(--text)" font-size="11" font-weight="700">CORE / GW</text>
    </g>`;

    // Links
    hosts.forEach((h) => {
      const pos = positions.get(h.ip);
      if (!pos) return;
      const stroke = h.kev_count > 0 ? "rgba(239,68,68,0.55)" : "rgba(148,163,184,0.3)";
      markup += `<line x1="${hub.x}" y1="${hub.y + 26}" x2="${pos.x}" y2="${pos.y - 28}" stroke="${stroke}" stroke-width="1.6" stroke-dasharray="${h.kev_count > 0 ? "0" : "4 4"}" />`;
    });

    // Nodes
    hosts.forEach((h) => {
      const pos = positions.get(h.ip);
      if (!pos) return;
      const col = colorForHost(h);
      const isSelected = state.selectedHostIp === h.ip;
      const pulse = h.kev_count > 0 ? `<rect x="${pos.x - 74}" y="${pos.y - 30}" width="148" height="62" rx="12" fill="none" stroke="var(--crit)" class="pulse-ring"/>` : "";
      markup += `<g class="topo-node" data-node-ip="${esc(h.ip)}">
        ${pulse}
        <rect class="node-box" x="${pos.x - 70}" y="${pos.y - 26}" width="140" height="54" rx="10"
              fill="var(--card-solid)" stroke="${isSelected ? "var(--accent)" : col}" stroke-width="${isSelected ? 2.5 : 1.6}" />
        <circle cx="${pos.x - 54}" cy="${pos.y - 8}" r="5" fill="${col}" />
        <text x="${pos.x - 42}" y="${pos.y - 4}" fill="var(--text)" font-size="11.5" font-weight="700">${esc(h.hostname.split(".")[0])}</text>
        <text x="${pos.x - 58}" y="${pos.y + 13}" fill="var(--muted)" font-size="10.5" font-family="monospace">${esc(h.ip)} · ${h.vuln_count} CVE</text>
      </g>`;
    });

    markup += "</g>";
    svg.innerHTML = markup;

    svg.querySelectorAll("[data-node-ip]").forEach((node) => {
      node.addEventListener("click", () => {
        state.selectedHostIp = node.dataset.nodeIp;
        renderTopology();
        renderHostInspector(state.selectedHostIp);
      });
    });

    if (state.selectedHostIp) {
      renderHostInspector(state.selectedHostIp);
    }
  }

  function renderHostInspector(ip) {
    const panel = document.getElementById("topo-inspector");
    const host = (state.analysis?.hosts || []).find((h) => h.ip === ip);
    if (!host) {
      panel.innerHTML = `<div class="inspector-empty"><p>Sélectionnez un nœud sur le graphe.</p></div>`;
      return;
    }

    const hostFindings = (state.analysis?.findings || []).filter((f) => f.host_ip === ip);
    const portsHtml = (host.ports || [])
      .map(
        (p) => `<div class="modal-box">
          <strong class="mono">${p.port}/${esc(p.protocol)} (${esc(p.service)})</strong><br>
          <span>${esc(p.product || "—")} ${esc(p.version || "")}</span><br>
          <span class="mono muted-tag">${esc(p.cpe || "Pas de CPE natif")}</span>
        </div>`
      )
      .join("");

    const vulnsHtml = hostFindings.length
      ? hostFindings
          .map(
            (f) => `<div class="rem-item" data-open-finding="${esc(f.finding_id)}" style="cursor:pointer;">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
                <span class="prio-badge prio-${f.priority}">${f.priority}</span>
                <strong class="mono">${esc(f.cve_id)}</strong>
                <span>${f.risk_score}/100</span>
              </div>
              <div class="muted-tag" style="margin-top:4px;">${esc(f.detected_product)} ${esc(f.detected_version)} · ${f.in_kev ? "CISA KEV" : `CVSS ${f.cvss_v3}`}</div>
            </div>`
          )
          .join("")
      : `<p class="muted-note">Aucune CVE connue corrélée sur cet hôte.</p>`;

    panel.innerHTML = `
      <div class="card-header" style="margin-bottom:4px;">
        <h2>${esc(host.hostname)}</h2>
        <span class="badge badge-${(host.risk_level || "safe").toLowerCase()}">${host.host_risk_score}/100</span>
      </div>
      <div class="mono muted-tag">${esc(host.ip)} · Zone ${esc(host.zone)} · Criticité ${esc(host.criticality)}</div>
      <div class="muted-tag">OS : ${esc(host.os)}</div>
      <h3 class="subhead">Ports &amp; Services (${(host.ports || []).length})</h3>
      <div style="display:flex;flex-direction:column;gap:8px;">${portsHtml || "<p class='muted-note'>Aucun port ouvert.</p>"}</div>
      <h3 class="subhead">Vulnérabilités (${hostFindings.length})</h3>
      <div style="display:flex;flex-direction:column;gap:8px;">${vulnsHtml}</div>
    `;

    panel.querySelectorAll("[data-open-finding]").forEach((el) => {
      el.addEventListener("click", () => openFindingModal(el.dataset.openFinding));
    });
  }

  function populateExplorerFilters(data) {
    const hostSelect = document.getElementById("exp-host");
    const current = hostSelect.value;
    const opts = ['<option value="ALL">Machine : Toutes</option>'].concat(
      (data.hosts || []).map((h) => `<option value="${esc(h.ip)}">${esc(h.hostname)} (${esc(h.ip)})</option>`)
    );
    hostSelect.innerHTML = opts.join("");
    if (Array.from(hostSelect.options).some((o) => o.value === current)) {
      hostSelect.value = current;
    }
  }

  function renderExplorerTable() {
    if (!state.analysis) return;
    const q = document.getElementById("exp-search").value.trim().toLowerCase();
    const sev = document.getElementById("exp-severity").value;
    const prio = document.getElementById("exp-priority").value;
    const hostIp = document.getElementById("exp-host").value;
    const matchLvl = document.getElementById("exp-match").value;
    const kevOnly = document.getElementById("exp-kev-only").checked;
    const sortMode = document.getElementById("exp-sort").value;

    let list = (state.analysis.findings || []).filter((f) => {
      if (sev !== "ALL" && f.severity !== sev) return false;
      if (prio !== "ALL" && f.priority !== prio) return false;
      if (hostIp !== "ALL" && f.host_ip !== hostIp) return false;
      if (matchLvl !== "ALL" && f.match_level !== matchLvl) return false;
      if (kevOnly && !f.in_kev) return false;
      if (q) {
        const hay = `${f.cve_id} ${f.cwe_id} ${f.cwe_name} ${f.hostname} ${f.host_ip} ${f.detected_product} ${f.cpe}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list = list.slice().sort((a, b) => {
      if (sortMode === "cvss_desc") return b.cvss_v3 - a.cvss_v3;
      if (sortMode === "epss_desc") return b.epss - a.epss;
      if (sortMode === "cve_asc") return a.cve_id.localeCompare(b.cve_id);
      return b.risk_score - a.risk_score;
    });

    document.getElementById("exp-count").textContent = list.length;
    const tbody = document.getElementById("exp-tbody");
    tbody.innerHTML = list.length
      ? list
          .map(
            (f) => `<tr data-finding-id="${esc(f.finding_id)}">
              <td><span class="prio-badge prio-${f.priority}">${f.priority}</span></td>
              <td>
                <strong class="mono">${esc(f.cve_id)}</strong><br>
                <span class="muted-tag">${esc(f.cwe_id)}</span>
              </td>
              <td><strong>${esc(f.hostname.split(".")[0])}</strong><br><span class="mono muted-tag">${esc(f.host_ip)}:${f.port}</span></td>
              <td>${esc(f.detected_product)} <code>${esc(f.detected_version)}</code></td>
              <td><span class="badge badge-${f.severity.toLowerCase()}">${f.cvss_v3} ${f.severity}</span></td>
              <td>
                <div class="epss-mini">
                  <div class="epss-bar"><i style="width:${Math.round(f.epss * 100)}%"></i></div>
                  <span class="mono">${(f.epss * 100).toFixed(1)}%</span>
                </div>
              </td>
              <td>${f.in_kev ? '<span class="badge-kev">KEV</span>' : '<span class="muted-tag">Non</span>'}</td>
              <td class="mono">${esc(f.match_level)} (${Math.round(f.match_confidence * 100)}%)</td>
              <td><strong>${f.risk_score}</strong>/100</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="9" style="text-align:center;color:var(--muted);padding:24px;">Aucune vulnérabilité ne correspond aux filtres actifs.</td></tr>`;

    tbody.querySelectorAll("[data-finding-id]").forEach((row) => {
      row.addEventListener("click", () => openFindingModal(row.dataset.findingId));
    });
  }

  function openFindingModal(findingId) {
    const f = (state.analysis?.findings || []).find((x) => x.finding_id === findingId);
    if (!f) return;

    const prioEl = document.getElementById("modal-prio");
    prioEl.className = `prio-badge prio-${f.priority}`;
    prioEl.textContent = `${f.priority} · Score ${f.risk_score}/100`;
    document.getElementById("modal-cve-title").textContent = `${f.cve_id} (${f.severity})`;

    const bd = f.score_breakdown || {};
    document.getElementById("modal-body").innerHTML = `
      <p>${esc(f.summary)}</p>
      <div class="modal-grid">
        <div class="modal-box"><strong>Actif concerné</strong><br>${esc(f.hostname)} (<span class="mono">${esc(f.host_ip)}:${f.port}</span>)<br>Zone : ${esc(f.zone)} (${esc(f.host_criticality)})</div>
        <div class="modal-box"><strong>Score &amp; CISA KEV</strong><br>CVSS : ${f.cvss_v3} · EPSS : ${(f.epss * 100).toFixed(1)}%<br>CISA KEV : ${f.in_kev ? "OUI (Exploitation active)" : "Non"}</div>
        <div class="modal-box"><strong>Preuve de Matching (${esc(f.match_level)})</strong><br>Confiance : ${Math.round(f.match_confidence * 100)}%<br><span class="mono">${esc(f.cpe || "—")}</span></div>
        <div class="modal-box"><strong>Décomposition du score</strong><br>CVSS: +${bd.cvss_pts || 0} · EPSS: +${bd.epss_pts || 0}<br>KEV: +${bd.kev_pts || 0} · Actif: +${bd.exposure_pts || 0}</div>
      </div>
      <div class="modal-box" style="margin-bottom:10px;">
        <strong>CWE associée :</strong> <span class="mono">${esc(f.cwe_id)}</span> — ${esc(f.cwe_name)}<br>
        <strong>Raison du matching :</strong> ${esc(f.match_reason)}
      </div>
      <div class="modal-box" style="border-color:rgba(56,189,248,0.4);">
        <strong>Remédiation recommandée :</strong><br>${esc(f.remediation)}
      </div>
    `;

    document.getElementById("cve-modal").classList.remove("hidden");
  }

  function renderReportsPreview(data) {
    const rem = data.remediation_plan || [];
    document.getElementById("remediation-preview").innerHTML = rem.length
      ? rem
          .map(
            (r) => `<div class="rem-item">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <span><span class="prio-badge prio-${r.priority}">${r.priority}</span> <strong class="mono">${esc(r.cve_id)}</strong> ${r.in_kev ? '<span class="badge-kev">KEV</span>' : ""}</span>
                <span class="mono">${r.risk_score}/100</span>
              </div>
              <div style="margin-top:4px;"><strong>${esc(r.product)}</strong> sur ${esc((r.affected_hosts || []).join(", "))}</div>
              <div class="muted-tag" style="margin-top:2px;">${esc(r.action)}</div>
            </div>`
          )
          .join("")
      : `<p class="muted-note">Aucune action corrective en attente.</p>`;
  }

  async function triggerExport(fmt) {
    if (!state.analysis) return;
    if (state.apiOnline) {
      try {
        const resp = await fetch("/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ format: fmt, analysis: state.analysis }),
        });
        if (resp.ok) {
          const blob = await resp.blob();
          downloadBlob(blob, `rapport-cti-netguard.${fmt === "markdown" ? "md" : fmt}`);
          return;
        }
      } catch (_err) {
        // Fallback client ci-dessous
      }
    }
    // Fallback client-side JSON si serveur absent
    const jsonBlob = new Blob([JSON.stringify(state.analysis, null, 2)], { type: "application/json" });
    downloadBlob(jsonBlob, "rapport-cti-netguard.json");
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function handleScanSubmit(e) {
    e.preventDefault();
    const feedback = document.getElementById("scan-feedback");
    if (!state.apiOnline) {
      feedback.textContent = "Serveur Python requis : exécutez `python3 server.py` dans cti-vuln-scanner/ pour lancer un scan actif.";
      return;
    }

    const target = document.getElementById("scan-target").value.trim();
    const mode = document.getElementById("scan-mode").value;
    const liveCti = document.getElementById("scan-live-cti").checked;
    feedback.textContent = `Scan de ${target} en cours...`;

    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, mode, live_cti: liveCti }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        feedback.textContent = `Erreur : ${data.error || "échec du scan"}`;
        return;
      }
      feedback.textContent = `Analyse terminée : ${data.summary.total_hosts} hôte(s), ${data.summary.total_findings} CVE détectée(s).`;
      applyAnalysis(data);
      switchView("cockpit");
    } catch (err) {
      feedback.textContent = `Erreur réseau : ${err.message}`;
    }
  }

  async function handleXmlImport() {
    const xml = document.getElementById("xml-textarea").value.trim();
    const feedback = document.getElementById("scan-feedback");
    if (!xml) {
      feedback.textContent = "Collez ou déposez d'abord un fichier XML Nmap.";
      return;
    }
    if (!state.apiOnline) {
      feedback.textContent = "Serveur Python requis (`python3 server.py`) pour parser et analyser le XML Nmap.";
      return;
    }
    const liveCti = document.getElementById("xml-live-cti").checked;
    feedback.textContent = "Parsing XML Nmap et corrélation CTI en cours...";

    try {
      const resp = await fetch("/api/import/nmap-xml", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ xml, live_cti: liveCti }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        feedback.textContent = `Erreur XML : ${data.error || "invalide"}`;
        return;
      }
      feedback.textContent = `XML importé : ${data.summary.total_hosts} hôtes, ${data.summary.total_findings} CVE.`;
      applyAnalysis(data);
      switchView("cockpit");
    } catch (err) {
      feedback.textContent = `Erreur : ${err.message}`;
    }
  }

  function wireEvents() {
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.addEventListener("click", () => switchView(b.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((b) => {
      b.addEventListener("click", () => switchView(b.dataset.jump));
    });

    document.getElementById("btn-mobile-menu").addEventListener("click", () => {
      document.getElementById("sidebar").classList.toggle("open");
    });

    document.getElementById("btn-theme-toggle").addEventListener("click", () => {
      const html = document.documentElement;
      html.dataset.theme = html.dataset.theme === "dark" ? "light" : "dark";
    });

    document.getElementById("btn-reload-demo").addEventListener("click", async () => {
      if (state.apiOnline) {
        const resp = await fetch("/api/analysis/demo");
        if (resp.ok) applyAnalysis(await resp.json());
      } else if (window.NETGUARD_DEMO_FALLBACK) {
        applyAnalysis(window.NETGUARD_DEMO_FALLBACK);
      }
    });

    document.getElementById("btn-quick-export").addEventListener("click", () => triggerExport("html"));
    document.querySelectorAll("[data-export]").forEach((btn) => {
      btn.addEventListener("click", () => triggerExport(btn.dataset.export));
    });

    // Topology controls
    document.getElementById("topo-zone-filter").addEventListener("change", renderTopology);
    document.getElementById("topo-kev-only").addEventListener("change", renderTopology);
    document.getElementById("topo-zoom-in").addEventListener("click", () => {
      state.topoZoom = Math.min(1.6, +(state.topoZoom + 0.15).toFixed(2));
      document.getElementById("topo-zoom-label").textContent = `${Math.round(state.topoZoom * 100)}%`;
      renderTopology();
    });
    document.getElementById("topo-zoom-out").addEventListener("click", () => {
      state.topoZoom = Math.max(0.7, +(state.topoZoom - 0.15).toFixed(2));
      document.getElementById("topo-zoom-label").textContent = `${Math.round(state.topoZoom * 100)}%`;
      renderTopology();
    });
    document.getElementById("topo-zoom-reset").addEventListener("click", () => {
      state.topoZoom = 1;
      document.getElementById("topo-zoom-label").textContent = "100%";
      renderTopology();
    });

    // Explorer filters
    ["exp-search", "exp-severity", "exp-priority", "exp-host", "exp-match", "exp-kev-only", "exp-sort"].forEach((id) => {
      const el = document.getElementById(id);
      el.addEventListener(id === "exp-search" ? "input" : "change", renderExplorerTable);
    });

    // Modal CVE & Guide Prof
    document.getElementById("modal-close").addEventListener("click", () => {
      document.getElementById("cve-modal").classList.add("hidden");
    });
    document.getElementById("cve-modal").addEventListener("click", (e) => {
      if (e.target.id === "cve-modal") e.target.classList.add("hidden");
    });
    document.getElementById("btn-prof-guide").addEventListener("click", () => {
      document.getElementById("guide-modal").classList.remove("hidden");
    });
    document.getElementById("guide-modal-close").addEventListener("click", () => {
      document.getElementById("guide-modal").classList.add("hidden");
    });
    document.getElementById("guide-modal").addEventListener("click", (e) => {
      if (e.target.id === "guide-modal") e.target.classList.add("hidden");
    });

    // Scan & XML
    document.getElementById("scan-form").addEventListener("submit", handleScanSubmit);
    document.getElementById("btn-import-xml").addEventListener("click", handleXmlImport);
    document.getElementById("btn-load-sample-xml").addEventListener("click", async () => {
      if (state.apiOnline) {
        const resp = await fetch("/api/sample-nmap-xml");
        if (resp.ok) {
          const data = await resp.json();
          document.getElementById("xml-textarea").value = data.xml;
          return;
        }
      }
      document.getElementById("xml-textarea").value =
        '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.10.20.10" addrtype="ipv4"/><hostnames><hostname name="web-dmz-01.lab.3ics"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service></port></ports></host></nmaprun>';
    });

    const dz = document.getElementById("xml-dropzone");
    const fileInput = document.getElementById("xml-file-input");
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      const file = e.dataTransfer.files[0];
      if (file) file.text().then((txt) => (document.getElementById("xml-textarea").value = txt));
    });
    fileInput.addEventListener("change", (e) => {
      const file = e.target.files[0];
      if (file) file.text().then((txt) => (document.getElementById("xml-textarea").value = txt));
    });
  }

  wireEvents();
  loadInitialData();
})();
