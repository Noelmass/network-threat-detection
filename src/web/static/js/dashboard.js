(function () {
  "use strict";

  const pcapSelect = document.getElementById("pcapSelect");
  const paceSelect = document.getElementById("paceSelect");
  const startBtn = document.getElementById("startBtn");
  const stopBtn = document.getElementById("stopBtn");
  const statusBadge = document.getElementById("statusBadge");
  const selectedPcapLabel = document.getElementById("selectedPcapLabel");
  const progressText = document.getElementById("progressText");
  const progressBar = document.getElementById("progressBar");
  const progressFill = document.getElementById("progressFill");
  const statusDetails = document.getElementById("statusDetails");
  const errorBanner = document.getElementById("errorBanner");
  const notesBanner = document.getElementById("notesBanner");

  const kpiProcessed = document.getElementById("kpiProcessed");
  const kpiBreakdown = document.getElementById("kpiBreakdown");
  const kpiAlerts = document.getElementById("kpiAlerts");
  const kpiHigh = document.getElementById("kpiHigh");
  const kpiMedium = document.getElementById("kpiMedium");
  const kpiLow = document.getElementById("kpiLow");
  const kpiThroughput = document.getElementById("kpiThroughput");
  const kpiElapsed = document.getElementById("kpiElapsed");

  const categoryFilter = document.getElementById("categoryFilter");
  const severityFilter = document.getElementById("severityFilter");
  const alertsBody = document.getElementById("alertsBody");
  const detailAlertId = document.getElementById("detailAlertId");
  const detailsContent = document.getElementById("detailsContent");

  let selectedAlertId = null;
  let pollTimer = null;
  let lastAlerts = [];
  let isActive = false;

  function formatNumber(val) {
    return Number(val || 0).toLocaleString();
  }

  function escapeText(value) {
    const div = document.createElement("div");
    div.textContent = value == null ? "" : String(value);
    return div.innerHTML;
  }

  function formatTimestamp(isoStr) {
    if (!isoStr) return "—";
    return isoStr.replace("T", " ").replace("+00:00", " UTC").slice(0, 23);
  }

  async function loadPcaps() {
    try {
      const resp = await fetch("/api/pcaps");
      const data = await resp.json();
      const pcaps = data.pcaps || [];
      pcapSelect.innerHTML = "";
      if (pcaps.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No PCAP files found in data/raw/";
        pcapSelect.appendChild(opt);
        startBtn.disabled = true;
        return;
      }

      // Prefer a small cached dataset as default so first demo click is instant.
      let defaultId = pcaps[0].pcap_id;
      for (const item of pcaps) {
        if (item.relative_path.includes("ctu_botnet42")) {
          defaultId = item.pcap_id;
          break;
        }
      }

      for (const item of pcaps) {
        const opt = document.createElement("option");
        opt.value = item.pcap_id;
        const cachedTag = item.has_cached_zeek_logs ? " [cached Zeek logs]" : "";
        opt.textContent = `${item.display_name} (${item.size_mb} MB)${cachedTag}`;
        if (item.pcap_id === defaultId) {
          opt.selected = true;
        }
        pcapSelect.appendChild(opt);
      }
      selectedPcapLabel.textContent = pcapSelect.options[pcapSelect.selectedIndex].textContent;
    } catch (err) {
      pcapSelect.innerHTML = `<option value="">Failed to load datasets</option>`;
      showError(`Could not load available PCAPs: ${err.message}`);
    }
  }

  function showError(msg) {
    if (!msg) {
      errorBanner.classList.add("hidden");
      errorBanner.textContent = "";
      return;
    }
    errorBanner.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  function showNotes(notes) {
    if (!notes || notes.length === 0) {
      notesBanner.classList.add("hidden");
      notesBanner.textContent = "";
      return;
    }
    notesBanner.textContent = notes.join(" · ");
    notesBanner.classList.remove("hidden");
  }

  function updateBars(containerId, attrName, counts, total) {
    const rows = document.querySelectorAll(`#${containerId} .bar-row`);
    const denom = Math.max(total, 1);
    rows.forEach((row) => {
      const key = row.getAttribute(attrName);
      const count = counts[key] || 0;
      const pct = total > 0 ? Math.min(100, (count / denom) * 100) : 0;
      row.querySelector(".bar-fill").style.width = `${pct.toFixed(1)}%`;
      row.querySelector(".bar-count").textContent = formatNumber(count);
    });
  }

  function renderStatus(status) {
    const st = status.status || "idle";
    statusBadge.textContent = st.toUpperCase();
    statusBadge.className = "pill pill-status";
    if (st === "extracting" || st === "replaying" || st === "stopping") {
      statusBadge.classList.add("running");
    } else if (st === "completed") {
      statusBadge.classList.add("completed");
    } else if (st === "error") {
      statusBadge.classList.add("error");
    } else if (st === "stopped") {
      statusBadge.classList.add("stopped");
    }

    isActive = st === "extracting" || st === "replaying" || st === "stopping";
    startBtn.disabled = isActive || !pcapSelect.value;
    stopBtn.disabled = !isActive;

    if (status.selected_display_name) {
      selectedPcapLabel.textContent = status.selected_display_name;
    }

    const pct = Number(status.progress_pct || 0);
    progressFill.style.width = `${pct}%`;
    progressBar.setAttribute("aria-valuenow", String(pct));
    progressText.textContent = `${formatNumber(status.processed_events)} / ${formatNumber(status.total_events)} events (${pct.toFixed(1)}%)`;

    if (st === "extracting") {
      statusDetails.textContent = "Running offline Zeek extraction (conn/dns/ssl/quic) before incremental replay…";
    } else if (st === "replaying") {
      statusDetails.textContent = `Replaying events incrementally (${status.extraction_mode === "cached_zeek_logs" ? "cached Zeek logs" : "fresh Zeek extraction"}) · ${formatNumber(status.events_per_second)} events/sec`;
    } else if (st === "completed") {
      const capNote = status.alerts_dropped > 0 ? ` · ${formatNumber(status.alerts_dropped)} additional alerts capped` : "";
      statusDetails.textContent = `Replay completed · ${formatNumber(status.processed_events)} events processed in ${Number(status.processing_seconds || 0).toFixed(2)}s active time (${formatNumber(status.events_per_second)} events/sec)${capNote}.`;
    } else if (st === "stopped") {
      statusDetails.textContent = `Replay stopped at ${formatNumber(status.processed_events)} events.`;
    } else if (st === "error") {
      statusDetails.textContent = "Replay stopped due to an error.";
    } else {
      statusDetails.textContent = "Ready. Select a PCAP and click Start Replay.";
    }

    showError(status.error);
    showNotes(status.notes);

    kpiProcessed.textContent = formatNumber(status.processed_events);
    kpiBreakdown.textContent = `${formatNumber(status.conn_events)} conn · ${formatNumber(status.dns_events)} dns · ${formatNumber(status.ssl_events)} ssl · ${formatNumber(status.quic_events)} quic`;
    kpiAlerts.textContent = formatNumber(status.total_alerts);

    const sev = status.severity_counts || {};
    kpiHigh.textContent = formatNumber(sev.HIGH);
    kpiMedium.textContent = formatNumber(sev.MEDIUM);
    kpiLow.textContent = formatNumber(sev.LOW);

    kpiThroughput.textContent = formatNumber(status.events_per_second);
    kpiElapsed.textContent = `events/sec · ${Number(status.processing_seconds || 0).toFixed(2)}s active`;

    updateBars("categorySummary", "data-category", status.category_counts || {}, status.total_alerts || 0);
    updateBars("severitySummary", "data-severity", sev, status.total_alerts || 0);
  }

  function renderAlertDetails(alert) {
    if (!alert) {
      detailAlertId.textContent = "Select an alert";
      detailsContent.className = "details-empty";
      detailsContent.textContent = "Click any alert row to inspect its description, rule identifier, supporting evidence, and flow metadata.";
      return;
    }

    selectedAlertId = alert.alert_id;
    detailAlertId.textContent = `ID: ${alert.alert_id}`;
    detailsContent.className = "";

    const evidenceItems = (alert.evidence || [])
      .map((item) => `<li>${escapeText(item)}</li>`)
      .join("");

    const metaRows = Object.entries(alert.metadata || {})
      .map(([k, v]) => {
        const displayVal = typeof v === "object" ? JSON.stringify(v) : String(v);
        return `<tr><td>${escapeText(k)}</td><td>${escapeText(displayVal)}</td></tr>`;
      })
      .join("");

    const meta = alert.metadata || {};
    let categoryHighlight = "";
    if (alert.threat_class === "Encrypted Session Anomaly") {
      const fpText = meta.fingerprints_available
        ? ["ja3", "ja3s", "ja4", "ja4s"].filter((k) => meta[k]).map((k) => `${k}: ${meta[k]}`).join(" · ")
        : "Not emitted by current Zeek installation";
      categoryHighlight = `
      <div class="detail-section">
        <div class="detail-label">Encrypted Session Metadata (No Payload Decryption)</div>
        <div class="detail-grid">
          <div>
            <div class="detail-label">Protocol / Version</div>
            <div class="detail-mono">${escapeText(meta.protocol || "—")} / ${escapeText(meta.version || "—")}</div>
          </div>
          <div>
            <div class="detail-label">Cipher / ALPN</div>
            <div class="detail-mono">${escapeText(meta.cipher || meta.client_protocol || "—")}</div>
          </div>
          <div>
            <div class="detail-label">SNI (server_name)</div>
            <div class="detail-mono">${escapeText(meta.server_name || "absent (not flagged alone)")}</div>
          </div>
          <div>
            <div class="detail-label">Curve / History</div>
            <div class="detail-mono">${escapeText(meta.curve || meta.ssl_history || meta.history || "—")}</div>
          </div>
          <div style="grid-column: span 2;">
            <div class="detail-label">Fingerprints (JA3 / JA3S / JA4 / JA4S)</div>
            <div class="detail-mono">${escapeText(fpText)}</div>
          </div>
        </div>
        <div class="meta-note" style="margin-top: 0.35rem;">Indicator only — does not confirm malware.</div>
      </div>`;
    } else if (alert.threat_class === "Data Exfiltration Anomaly") {
      const origDisp = meta.orig_bytes_observed != null ? `${formatNumber(meta.orig_bytes_observed)} bytes` : "unknown";
      const respDisp = meta.resp_bytes_observed != null ? `${formatNumber(meta.resp_bytes_observed)} bytes` : "unknown";
      const ratioDisp = meta.byte_ratio != null ? `${meta.byte_ratio}:1` : `unknown (${meta.ratio_status || "unobservable"})`;
      categoryHighlight = `
      <div class="detail-section">
        <div class="detail-label">Transfer Volume &amp; Direction Summary</div>
        <div class="detail-grid">
          <div>
            <div class="detail-label">Observed Orig Bytes</div>
            <div class="detail-mono">${escapeText(origDisp)}</div>
          </div>
          <div>
            <div class="detail-label">Observed Resp Bytes</div>
            <div class="detail-mono">${escapeText(respDisp)}</div>
          </div>
          <div>
            <div class="detail-label">Byte Ratio (orig/resp)</div>
            <div class="detail-mono">${escapeText(ratioDisp)}</div>
          </div>
          <div>
            <div class="detail-label">Direction Classification</div>
            <div class="detail-mono">${escapeText(meta.direction_classification || "unknown")} (${escapeText(meta.direction_basis || "none")})</div>
          </div>
          <div>
            <div class="detail-label">Window</div>
            <div class="detail-mono">${escapeText(meta.window_seconds || "—")}s</div>
          </div>
          <div>
            <div class="detail-label">Flows in Window</div>
            <div class="detail-mono">${escapeText(formatNumber(meta.flow_count))} (${escapeText(formatNumber(meta.high_volume_flow_count))} high-vol)</div>
          </div>
        </div>
      </div>`;
    }

    const sevClass = `sev-${String(alert.severity || "low").toLowerCase()}`;
    detailsContent.innerHTML = `
      <div class="detail-section">
        <div class="detail-label">Threat &amp; Severity</div>
        <div>
          <strong>${escapeText(alert.threat_class)}</strong>
          &nbsp;<span class="sev-badge ${sevClass}">${escapeText(alert.severity)}</span>
          &nbsp;<span class="meta-note">Heuristic Score: <strong>${escapeText(alert.confidence_score)}/100</strong></span>
        </div>
      </div>
      <div class="detail-section">
        <div class="detail-label">Description</div>
        <div>${escapeText(alert.description)}</div>
      </div>
      ${categoryHighlight}
      <div class="detail-section detail-grid">
        <div>
          <div class="detail-label">Source IP</div>
          <div class="detail-mono">${escapeText(alert.source_ip)}</div>
        </div>
        <div>
          <div class="detail-label">Destination IP</div>
          <div class="detail-mono">${escapeText(alert.destination_ip)}</div>
        </div>
        <div>
          <div class="detail-label">Timestamp (UTC)</div>
          <div class="detail-mono">${escapeText(alert.timestamp)}</div>
        </div>
        <div>
          <div class="detail-label">Flow ID</div>
          <div class="detail-mono">${escapeText(alert.flow_id)}</div>
        </div>
        <div style="grid-column: span 2;">
          <div class="detail-label">Triggered Rule</div>
          <div class="detail-mono">${escapeText(alert.rule_name)}</div>
        </div>
      </div>
      <div class="detail-section">
        <div class="detail-label">Supporting Evidence</div>
        <ul class="evidence-list">${evidenceItems || "<li>No additional evidence items.</li>"}</ul>
      </div>
      <div class="detail-section">
        <div class="detail-label">Connection / DNS Metadata</div>
        <table class="meta-table">${metaRows || "<tr><td>—</td><td>No metadata</td></tr>"}</table>
      </div>
    `;
  }

  function renderAlerts(alerts) {
    lastAlerts = alerts || [];
    alertsBody.innerHTML = "";
    if (lastAlerts.length === 0) {
      const tr = document.createElement("tr");
      tr.className = "empty-row";
      const td = document.createElement("td");
      td.colSpan = 7;
      td.textContent = "No alerts match the current filter.";
      tr.appendChild(td);
      alertsBody.appendChild(tr);
      return;
    }

    // Show newest alerts first so analysts see live streaming detections immediately.
    const ordered = [...lastAlerts].reverse();
    for (const alert of ordered) {
      const tr = document.createElement("tr");
      if (alert.alert_id === selectedAlertId) {
        tr.classList.add("selected");
      }
      const sevClass = `sev-${String(alert.severity || "low").toLowerCase()}`;
      tr.innerHTML = `
        <td class="mono">${escapeText(formatTimestamp(alert.timestamp))}</td>
        <td>${escapeText(alert.threat_class)}</td>
        <td><span class="sev-badge ${sevClass}">${escapeText(alert.severity)}</span></td>
        <td class="mono">${escapeText(alert.confidence_score)}</td>
        <td class="mono">${escapeText(alert.source_ip)}</td>
        <td class="mono">${escapeText(alert.destination_ip)}</td>
        <td>${escapeText(alert.description)}</td>
      `;
      tr.addEventListener("click", () => {
        alertsBody.querySelectorAll("tr.selected").forEach((el) => el.classList.remove("selected"));
        tr.classList.add("selected");
        renderAlertDetails(alert);
      });
      alertsBody.appendChild(tr);
    }

    if (selectedAlertId) {
      const match = lastAlerts.find((a) => a.alert_id === selectedAlertId);
      if (!match) {
        selectedAlertId = null;
        renderAlertDetails(null);
      }
    }
  }

  async function pollOnce() {
    try {
      const cat = encodeURIComponent(categoryFilter.value);
      const sev = encodeURIComponent(severityFilter.value);
      const [statusResp, alertsResp] = await Promise.all([
        fetch("/api/status"),
        fetch(`/api/alerts?threat_class=${cat}&severity=${sev}`),
      ]);
      const status = await statusResp.json();
      const alertsData = await alertsResp.json();
      renderStatus(status);
      renderAlerts(alertsData.alerts || []);
    } catch (err) {
      showError(`Dashboard polling error: ${err.message}`);
    } finally {
      scheduleNextPoll();
    }
  }

  function scheduleNextPoll() {
    if (pollTimer) clearTimeout(pollTimer);
    const delay = isActive ? 350 : 1800;
    pollTimer = setTimeout(pollOnce, delay);
  }

  startBtn.addEventListener("click", async () => {
    const pcapId = pcapSelect.value;
    if (!pcapId) return;
    showError("");
    selectedAlertId = null;
    renderAlertDetails(null);
    startBtn.disabled = true;

    try {
      const resp = await fetch("/api/replay/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pcap_id: pcapId,
          pace_ms: Number(paceSelect.value || 0),
          reuse_cached: true,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showError(data.error || "Failed to start replay.");
        startBtn.disabled = false;
        return;
      }
      renderStatus(data);
      isActive = true;
      pollOnce();
    } catch (err) {
      showError(`Failed to start replay: ${err.message}`);
      startBtn.disabled = false;
    }
  });

  stopBtn.addEventListener("click", async () => {
    stopBtn.disabled = true;
    try {
      const resp = await fetch("/api/replay/stop", { method: "POST" });
      const data = await resp.json();
      renderStatus(data);
      pollOnce();
    } catch (err) {
      showError(`Failed to stop replay: ${err.message}`);
    }
  });

  pcapSelect.addEventListener("change", () => {
    if (!isActive && pcapSelect.selectedIndex >= 0) {
      selectedPcapLabel.textContent = pcapSelect.options[pcapSelect.selectedIndex].textContent;
      startBtn.disabled = !pcapSelect.value;
    }
  });

  categoryFilter.addEventListener("change", pollOnce);
  severityFilter.addEventListener("change", pollOnce);

  loadPcaps().then(() => pollOnce());
})();
