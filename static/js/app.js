/* ==========================================================================
   Personal Digital Safety and Scam Detection System — Client Script
   Offline-ready: Canvas charts, progressive API scanning, modal & quiz
   ========================================================================== */

(function () {
  "use strict";

  function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = value == null ? "" : String(value);
    return div.innerHTML;
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  /* ------------------------------------------------------------------------
     Dark / Light Theme Toggle (Persisted in localStorage)
     ------------------------------------------------------------------------ */
  const themeToggle = document.getElementById("themeToggle");
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    if (themeToggle) {
      themeToggle.textContent = theme === "dark" ? "Light Mode" : "Dark Mode";
    }
  }
  const savedTheme = localStorage.getItem("shieldguard_theme") || "light";
  applyTheme(savedTheme);
  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      localStorage.setItem("shieldguard_theme", next);
      applyTheme(next);
      window.dispatchEvent(new Event("resize"));
    });
  }

  /* ------------------------------------------------------------------------
     Mobile Sidebar Toggle & Alert Dismiss
     ------------------------------------------------------------------------ */
  const menuBtn = document.getElementById("menuToggle");
  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebarBackdrop");

  function toggleSidebar(forceClose) {
    if (!sidebar) return;
    const isOpen = forceClose ? false : !sidebar.classList.contains("open");
    sidebar.classList.toggle("open", isOpen);
    if (backdrop) backdrop.classList.toggle("open", isOpen);
  }

  if (menuBtn) menuBtn.addEventListener("click", () => toggleSidebar(false));
  if (backdrop) backdrop.addEventListener("click", () => toggleSidebar(true));

  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (form && form.matches && form.matches("form[data-confirm]")) {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        e.preventDefault();
      }
    }
  });

  document.addEventListener("click", (e) => {
    const closeBtn = e.target.closest(".alert-close");
    if (closeBtn) {
      const alertEl = closeBtn.closest(".alert");
      if (alertEl) alertEl.remove();
    }

    const copyBtn = e.target.closest("[data-copy-text]");
    if (copyBtn && navigator.clipboard) {
      navigator.clipboard.writeText(copyBtn.getAttribute("data-copy-text") || "").then(() => {
        const orig = copyBtn.textContent;
        copyBtn.textContent = "Copied!";
        setTimeout(() => { copyBtn.textContent = orig; }, 1600);
      });
    }

    const pwdToggle = e.target.closest(".password-toggle");
    if (pwdToggle) {
      const targetId = pwdToggle.getAttribute("data-target");
      const input = document.getElementById(targetId);
      if (input) {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        pwdToggle.textContent = show ? "Hide" : "Show";
      }
    }
  });

  /* ------------------------------------------------------------------------
     KPI Counter Animation
     ------------------------------------------------------------------------ */
  document.querySelectorAll("[data-count]").forEach((el) => {
    const raw = el.getAttribute("data-count");
    const target = Number(raw);
    if (!Number.isFinite(target) || target <= 0) {
      el.textContent = raw;
      return;
    }
    const isFloat = raw.includes(".");
    const duration = 550;
    const start = performance.now();
    function step(now) {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = target * eased;
      el.textContent = isFloat ? current.toFixed(1) : Math.round(current).toString();
      if (progress < 1) requestAnimationFrame(step);
      else el.textContent = raw;
    }
    requestAnimationFrame(step);
  });

  /* ------------------------------------------------------------------------
     Offline Canvas Charts for Dashboard
     ------------------------------------------------------------------------ */
  function setupHiDPICanvas(canvas) {
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const width = Math.max(200, Math.floor(rect.width));
    const height = Math.max(160, Math.floor(rect.height));
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    return { ctx, width, height };
  }

  function drawDonutChart(canvas, labels, values, colors) {
    const { ctx, width, height } = setupHiDPICanvas(canvas);
    ctx.clearRect(0, 0, width, height);
    const total = values.reduce((a, b) => a + b, 0);
    const cx = width / 2;
    const cy = height / 2;
    const radius = Math.min(width, height) * 0.38;
    const thickness = Math.max(18, radius * 0.38);

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.strokeStyle = "#e2e8f0";
      ctx.lineWidth = thickness;
      ctx.stroke();
      ctx.fillStyle = "#64748b";
      ctx.font = "600 13px -apple-system, Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No scans yet", cx, cy);
      return;
    }

    let angle = -Math.PI / 2;
    values.forEach((v, i) => {
      if (v <= 0) return;
      const slice = (v / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, angle, angle + slice);
      ctx.strokeStyle = colors[i];
      ctx.lineWidth = thickness;
      ctx.stroke();
      angle += slice;
    });

    ctx.fillStyle = "#0f172a";
    ctx.font = "800 22px -apple-system, Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(String(total), cx, cy - 7);
    ctx.fillStyle = "#64748b";
    ctx.font = "600 11px -apple-system, Segoe UI, sans-serif";
    ctx.fillText("TOTAL", cx, cy + 13);
  }

  function drawBarChart(canvas, labels, values, colors) {
    const { ctx, width, height } = setupHiDPICanvas(canvas);
    ctx.clearRect(0, 0, width, height);
    const pad = { top: 20, right: 16, bottom: 32, left: 32 };
    const innerW = width - pad.left - pad.right;
    const innerH = height - pad.top - pad.bottom;
    const maxVal = Math.max(4, ...values);

    // Gridlines
    ctx.strokeStyle = "#e2e8f0";
    ctx.fillStyle = "#64748b";
    ctx.font = "500 11px -apple-system, Segoe UI, sans-serif";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + innerH - (innerH * i) / 4;
      const val = Math.round((maxVal * i) / 4);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();
      ctx.fillText(String(val), pad.left - 8, y);
    }

    const slotW = innerW / labels.length;
    const barW = Math.min(48, slotW * 0.56);
    values.forEach((v, i) => {
      const h = (v / maxVal) * innerH;
      const x = pad.left + i * slotW + (slotW - barW) / 2;
      const y = pad.top + innerH - h;
      ctx.fillStyle = colors[i % colors.length];
      ctx.beginPath();
      const r = Math.min(6, barW / 2, h / 2);
      if (h > 0) {
        ctx.roundRect(x, y, barW, h, [r, r, 0, 0]);
        ctx.fill();
      }
      ctx.fillStyle = "#0f172a";
      ctx.font = "700 11px -apple-system, Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(String(v), x + barW / 2, y - 9);
      ctx.fillStyle = "#475569";
      ctx.font = "600 11px -apple-system, Segoe UI, sans-serif";
      ctx.fillText(labels[i], x + barW / 2, pad.top + innerH + 16);
    });
  }

  function drawTrendChart(canvas, labels, totalArr, highArr) {
    const { ctx, width, height } = setupHiDPICanvas(canvas);
    ctx.clearRect(0, 0, width, height);
    const pad = { top: 20, right: 16, bottom: 32, left: 32 };
    const innerW = width - pad.left - pad.right;
    const innerH = height - pad.top - pad.bottom;
    const maxVal = Math.max(4, ...totalArr, ...highArr);

    ctx.strokeStyle = "#e2e8f0";
    ctx.fillStyle = "#64748b";
    ctx.font = "500 11px -apple-system, Segoe UI, sans-serif";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + innerH - (innerH * i) / 4;
      const val = Math.round((maxVal * i) / 4);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();
      ctx.fillText(String(val), pad.left - 8, y);
    }

    const stepX = labels.length > 1 ? innerW / (labels.length - 1) : innerW;
    function plotLine(arr, color, fillAlpha) {
      const pts = arr.map((v, i) => ({
        x: pad.left + i * stepX,
        y: pad.top + innerH - (v / maxVal) * innerH,
      }));
      if (fillAlpha) {
        ctx.beginPath();
        pts.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
        ctx.lineTo(pts[pts.length - 1].x, pad.top + innerH);
        ctx.lineTo(pts[0].x, pad.top + innerH);
        ctx.closePath();
        ctx.fillStyle = fillAlpha;
        ctx.fill();
      }
      ctx.beginPath();
      pts.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
      ctx.strokeStyle = color;
      ctx.lineWidth = 2.5;
      ctx.stroke();
      pts.forEach((p) => {
        ctx.beginPath();
        ctx.arc(p.x, p.y, 3.8, 0, Math.PI * 2);
        ctx.fillStyle = "#fff";
        ctx.fill();
        ctx.strokeStyle = color;
        ctx.lineWidth = 2;
        ctx.stroke();
      });
    }

    plotLine(totalArr, "#2563eb", "rgba(37, 99, 235, 0.09)");
    plotLine(highArr, "#dc2626", null);

    ctx.fillStyle = "#64748b";
    ctx.font = "600 10px -apple-system, Segoe UI, sans-serif";
    ctx.textAlign = "center";
    labels.forEach((lbl, i) => {
      ctx.fillText(lbl, pad.left + i * stepX, pad.top + innerH + 16);
    });
  }

  const chartDataEl = document.getElementById("dashboardChartData");
  if (chartDataEl) {
    let chartData = null;
    try {
      chartData = JSON.parse(chartDataEl.textContent);
    } catch (_) {
      chartData = null;
    }
    const renderAllCharts = () => {
      if (!chartData) return;
      const trendCanvas = document.getElementById("trendChart");
      const riskCanvas = document.getElementById("riskChart");
      const typeCanvas = document.getElementById("typeChart");
      if (trendCanvas) {
        drawTrendChart(trendCanvas, chartData.trend.labels, chartData.trend.total, chartData.trend.high_risk);
      }
      if (riskCanvas) {
        drawDonutChart(riskCanvas, chartData.risk_distribution.labels, chartData.risk_distribution.values, ["#059669", "#d97706", "#dc2626"]);
      }
      if (typeCanvas) {
        drawBarChart(typeCanvas, chartData.by_type.labels, chartData.by_type.values, ["#2563eb", "#0ea5e9", "#6366f1", "#0d9488", "#ec4899"]);
      }
    };
    renderAllCharts();
    window.addEventListener("resize", renderAllCharts);
  }

  /* ------------------------------------------------------------------------
     Result Renderer (Shared by Live Scanners & History Modal)
     ------------------------------------------------------------------------ */
  function renderScanResultHTML(res) {
    const colorClass = res.risk_color || (res.risk_score <= 29 ? "safe" : res.risk_score <= 64 ? "suspicious" : "high-risk");
    const verdictCopy =
      res.risk_level === "Safe"
        ? "No strong scam or phishing indicators were detected. Still practice normal caution."
        : res.risk_level === "Suspicious"
          ? "Several caution flags were found. Verify independently before clicking or replying."
          : "Strong scam/phishing signals detected. Do NOT share credentials, pay money, or click links.";

    let html = `
      <div class="result-panel">
        <div class="result-banner status-${escapeHtml(colorClass)}">
          <div class="result-verdict">
            <span class="badge badge-${escapeHtml(colorClass)}" style="margin-bottom:8px;">${escapeHtml(res.scan_type || "Scan")} Analysis</span>
            <h3>${escapeHtml(res.risk_level)}</h3>
            <p>${escapeHtml(verdictCopy)}</p>
          </div>
          <div class="score-gauge">
            <div class="score-circle">
              <strong>${escapeHtml(res.risk_score)}</strong>
              <span>/ 100</span>
            </div>
          </div>
        </div>
        <div class="result-body">
          <div class="meter-bar">
            <div class="meter-fill ${escapeHtml(colorClass)}" style="width:${Math.max(4, Number(res.risk_score) || 0)}%"></div>
          </div>`;

    if (Array.isArray(res.reasons)) {
      // handled below
    }

    if (res.scan_id) {
      html += `<div style="margin-bottom:14px;"><a href="/history/${encodeURIComponent(res.scan_id)}/pdf" class="btn btn-secondary btn-sm">Download PDF Safety Report</a></div>`;
    }

    if (res.ml_analysis && res.ml_analysis.available) {
      html += `<div style="margin-bottom:14px;padding:11px 14px;border-radius:8px;background:#f0f9ff;border:1px solid #bae6fd;font-size:0.85rem;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;">
        <div><strong>Hybrid ML:</strong> ${escapeHtml(res.ml_analysis.model_name)} predicts <strong>${escapeHtml(res.ml_analysis.scam_probability_pct)}%</strong> scam probability (${escapeHtml(res.ml_analysis.prediction)}).</div>
        <span class="badge badge-type">Rule: ${escapeHtml(res.rule_score)} &rarr; Blended: ${escapeHtml(res.risk_score)}</span>
      </div>`;
    }

    if (res.expansion && res.expansion.expanded && res.expanded_url_analysis) {
      const ex = res.expanded_url_analysis;
      html += `<div style="margin-bottom:14px;padding:11px 14px;border-radius:8px;background:#fffbeb;border:1px solid #fde68a;font-size:0.85rem;">
        <strong>Expanded Redirect Destination (${escapeHtml(res.expansion.hops)} hop(s)):</strong>
        <div class="mono" style="word-break:break-all;margin-top:4px;">${escapeHtml(ex.final_url)}</div>
        <div style="margin-top:4px;">Destination Score: <strong>${escapeHtml(ex.risk_score)}/100 (${escapeHtml(ex.risk_level)})</strong></div>
      </div>`;
    }

    if (res.threat_intel) {
      const ti = res.threat_intel;
      html += `<div style="margin-bottom:14px;padding:10px 14px;border-radius:8px;background:${ti.flagged ? "#fef2f2" : "#f8fafc"};border:1px solid ${ti.flagged ? "#fecaca" : "#e2e8f0"};font-size:0.84rem;">
        <strong>Threat Intel (${escapeHtml(ti.provider)}):</strong> ${escapeHtml(ti.detail)}
      </div>`;
    }

    if (res.parsed) {
      const p = res.parsed;
      const entries = Object.entries(p);
      html += `<div class="result-section-title">Parsed Metadata</div>
        <div class="parsed-grid">
          ${entries.map(([k, v]) => `<div class="parsed-cell"><label>${escapeHtml(k.replace(/_/g, " "))}</label><span>${escapeHtml(v)}</span></div>`).join("")}
        </div>`;
    }

    if (Array.isArray(res.matched_keywords) && res.matched_keywords.length) {
      html += `<div class="result-section-title">Matched Scam Indicators</div>
        <div class="chip-list">${res.matched_keywords.map((k) => `<span class="chip">${escapeHtml(k)}</span>`).join("")}</div>`;
    }

    if (Array.isArray(res.sensitive_requests) && res.sensitive_requests.length) {
      html += `<div class="result-section-title">Sensitive Information Requested</div>
        <div class="chip-list">${res.sensitive_requests.map((k) => `<span class="chip">${escapeHtml(k)}</span>`).join("")}</div>`;
    }

    if (Array.isArray(res.reasons) && res.reasons.length) {
      html += `<div class="result-section-title">Detected Risk Factors (${res.reasons.length})</div><ul class="reason-list">`;
      res.reasons.forEach((r) => {
        const sev = r.severity === "danger" ? "sev-danger" : "sev-warning";
        html += `<li class="reason-item ${sev}">
          <div><strong>${escapeHtml(r.category)}</strong><div style="color:#475569;font-size:0.84rem;margin-top:2px;">${escapeHtml(r.detail)}</div></div>
          <span class="reason-pts">+${escapeHtml(r.points)}</span>
        </li>`;
      });
      html += `</ul>`;
    } else {
      html += `<div class="result-section-title">Detected Risk Factors</div>
        <div class="reason-item sev-pass"><div><strong>No Major Red Flags</strong><div style="color:#475569;font-size:0.84rem;margin-top:2px;">The heuristic rules did not detect high-risk patterns.</div></div></div>`;
    }

    if (Array.isArray(res.checks) && res.checks.length) {
      html += `<div class="result-section-title">Technical Check Matrix</div>
        <div class="table-wrap"><table><thead><tr><th>Check</th><th>Status</th><th>Value</th><th>Notes</th></tr></thead><tbody>`;
      res.checks.forEach((c) => {
        html += `<tr>
          <td><strong>${escapeHtml(c.check)}</strong></td>
          <td><span class="badge badge-${escapeHtml(c.status)}">${escapeHtml(c.status.toUpperCase())}</span></td>
          <td class="mono">${escapeHtml(c.value)}</td>
          <td style="color:#475569;">${escapeHtml(c.note)}</td>
        </tr>`;
      });
      html += `</tbody></table></div>`;
    }

    if (Array.isArray(res.indicators) && res.indicators.length) {
      html += `<div class="result-section-title">Email Security Indicators</div>
        <div class="table-wrap"><table><thead><tr><th>Area</th><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>`;
      res.indicators.forEach((ind) => {
        html += `<tr>
          <td>${escapeHtml(ind.group)}</td>
          <td><strong>${escapeHtml(ind.title)}</strong></td>
          <td><span class="badge badge-${escapeHtml(ind.status)}">${escapeHtml(ind.status.toUpperCase())}</span></td>
          <td style="color:#475569;">${escapeHtml(ind.detail)}</td>
        </tr>`;
      });
      html += `</tbody></table></div>`;
    }

    if (Array.isArray(res.urls_analyzed) && res.urls_analyzed.length) {
      html += `<div class="result-section-title">Embedded URLs Analyzed (${res.urls_analyzed.length})</div>
        <div class="table-wrap"><table><thead><tr><th>URL</th><th>Score</th><th>Level</th><th>Flags</th></tr></thead><tbody>`;
      res.urls_analyzed.forEach((u) => {
        const cls = u.risk_level === "Safe" ? "safe" : u.risk_level === "Suspicious" ? "suspicious" : "high-risk";
        html += `<tr>
          <td class="mono" style="word-break:break-all;max-width:260px;">${escapeHtml(u.url)}</td>
          <td><strong>${escapeHtml(u.risk_score)}/100</strong></td>
          <td><span class="badge badge-${cls}">${escapeHtml(u.risk_level)}</span></td>
          <td style="color:#475569;font-size:0.82rem;">${escapeHtml((u.flags || []).join(", ") || "None")}</td>
        </tr>`;
      });
      html += `</tbody></table></div>`;
    }

    if (Array.isArray(res.recommendations) && res.recommendations.length) {
      html += `<div class="result-section-title">Safety Recommendations</div>
        <ul class="rec-list">${res.recommendations.map((rec) => `<li>${escapeHtml(rec)}</li>`).join("")}</ul>`;
    }

    if (res.risk_level === "High Risk") {
      const evSummary = [
        "=== ShieldGuard Incident Summary (1930 / cybercrime.gov.in) ===",
        `Type: ${res.scan_type || "Scan"}`,
        `Risk Score: ${res.risk_score}/100 (${res.risk_level})`,
        `Top Flags: ${(res.flags || []).slice(0, 5).join(", ") || "N/A"}`,
        `Details: ${(res.phone_number || res.url || res.subject || (res.message || "").slice(0, 120) || res.payload || "")}`,
      ].join("\n");
      html += `<div class="evidence-box">
        <strong style="font-size:0.84rem;">1930 / cybercrime.gov.in Quick Report Summary</strong>
        <pre>${escapeHtml(evSummary)}</pre>
        <button type="button" class="btn btn-danger-outline btn-sm" data-copy-text="${escapeHtml(evSummary)}">Copy Report Summary</button>
      </div>`;
    }

    html += `<div class="disclaimer-box">${escapeHtml(res.disclaimer || "")}</div></div></div>`;
    return html;
  }

  /* ------------------------------------------------------------------------
     Sample Loader Buttons & Progressive AJAX Scan Forms
     ------------------------------------------------------------------------ */
  document.querySelectorAll("[data-sample-fill]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-sample-fill");
      if (target === "message") {
        const ch = document.getElementById("channel");
        const msg = document.getElementById("message");
        if (ch) ch.value = btn.getAttribute("data-channel") || "SMS";
        if (msg) msg.value = btn.getAttribute("data-text") || "";
      } else if (target === "url") {
        const urlEl = document.getElementById("url");
        if (urlEl) urlEl.value = btn.getAttribute("data-url") || "";
      } else if (target === "qr") {
        const pEl = document.getElementById("payload");
        if (pEl) pEl.value = btn.getAttribute("data-payload") || "";
      } else if (target === "call") {
        const ph = document.getElementById("phone_number");
        const cl = document.getElementById("caller_claim");
        const tr = document.getElementById("transcript");
        if (ph) ph.value = btn.getAttribute("data-phone") || "";
        if (cl) cl.value = btn.getAttribute("data-claim") || "";
        if (tr) tr.value = btn.getAttribute("data-transcript") || "";
      } else if (target === "email") {
        ["sender", "reply_to", "subject", "body"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.value = btn.getAttribute("data-" + id.replace("_", "-")) || "";
        });
      }
    });
  });

  document.querySelectorAll("form[data-api-endpoint]").forEach((form) => {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const endpoint = form.getAttribute("data-api-endpoint");
      const output = document.getElementById("scanResultContainer");
      const submitBtn = form.querySelector('button[type="submit"]');
      const errBox = document.getElementById("scanErrorBox");
      if (errBox) errBox.style.display = "none";

      const payload = {};
      new FormData(form).forEach((v, k) => {
        if (k !== "csrf_token") payload[k] = v;
      });
      if (form.querySelector('input[name="check_online"]')) {
        payload.check_online = Boolean(form.querySelector('input[name="check_online"]').checked);
      }

      const originalBtnHTML = submitBtn ? submitBtn.innerHTML : "";
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner"></span> Analyzing...';
      }

      try {
        const resp = await fetch(endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || "Unable to analyze input.");
        }
        if (output) {
          output.innerHTML = renderScanResultHTML(data);
          output.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      } catch (err) {
        if (errBox) {
          errBox.textContent = err.message || "Request failed. Please try again.";
          errBox.style.display = "block";
        }
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = originalBtnHTML;
        }
      }
    });
  });

  /* ------------------------------------------------------------------------
     Password Strength Checker & Generator (Crypto Random, 100% Local)
     ------------------------------------------------------------------------ */
  const genPhraseBtn = document.getElementById("genPassphraseBtn");
  const genRandomBtn = document.getElementById("genRandomBtn");
  const copyPwBtn = document.getElementById("copyPwBtn");
  const genOut = document.getElementById("generatedPw");
  const copyStatus = document.getElementById("copyPwStatus");

  function randInt(max) {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] % max;
  }

  if (genPhraseBtn && genOut) {
    const words = ["Mango", "River", "Shield", "Lotus", "Cloud", "Tiger", "Spark", "Cedar", "Orbit", "Prism", "Coral", "Valor", "Pulse", "Maple", "Atlas", "Frost"];
    const syms = ["!", "@", "#", "$", "%", "&", "*"];
    genPhraseBtn.addEventListener("click", () => {
      const picked = [];
      for (let i = 0; i < 4; i++) picked.push(words[randInt(words.length)]);
      genOut.textContent = picked.join("-") + "-" + (10 + randInt(90)) + syms[randInt(syms.length)];
    });
  }

  if (genRandomBtn && genOut) {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*_-+=";
    genRandomBtn.addEventListener("click", () => {
      let s = "";
      for (let i = 0; i < 18; i++) s += chars[randInt(chars.length)];
      genOut.textContent = s;
    });
  }

  if (copyPwBtn && genOut && navigator.clipboard) {
    copyPwBtn.addEventListener("click", () => {
      const txt = genOut.textContent || "";
      if (!txt || txt.includes("Click Generate")) return;
      navigator.clipboard.writeText(txt).then(() => {
        if (copyStatus) copyStatus.textContent = "Copied generated password to clipboard!";
      });
    });
  }

  /* ------------------------------------------------------------------------
     History Detail Modal
     ------------------------------------------------------------------------ */
  const modalBackdrop = document.getElementById("detailModal");
  const modalBody = document.getElementById("detailModalBody");
  const modalTitle = document.getElementById("detailModalTitle");
  const modalCloseBtn = document.getElementById("detailModalClose");

  function closeModal() {
    if (modalBackdrop) modalBackdrop.classList.remove("open");
  }

  if (modalCloseBtn) modalCloseBtn.addEventListener("click", closeModal);
  if (modalBackdrop) {
    modalBackdrop.addEventListener("click", (e) => {
      if (e.target === modalBackdrop) closeModal();
    });
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });

  document.querySelectorAll("[data-view-scan]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scanId = btn.getAttribute("data-view-scan");
      if (!modalBackdrop || !modalBody) return;
      modalTitle.textContent = `Scan Record #${scanId}`;
      modalBody.innerHTML = '<p style="color:#64748b;">Loading detailed analysis...</p>';
      modalBackdrop.classList.add("open");
      try {
        const resp = await fetch(`/history/${encodeURIComponent(scanId)}`);
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Could not load record.");
        modalTitle.textContent = `Scan #${data.id} — ${data.scan_type} (${data.created_at})`;
        modalBody.innerHTML =
          `<div style="margin-bottom:14px;padding:12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;font-size:0.86rem;">
             <strong>Submitted Preview:</strong> <span class="mono" style="word-break:break-word;">${escapeHtml(data.input_preview)}</span>
           </div>` + renderScanResultHTML(data.result);
      } catch (err) {
        modalBody.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
      }
    });
  });

  /* ------------------------------------------------------------------------
     Interactive Digital Safety Awareness Quiz
     ------------------------------------------------------------------------ */
  const quizContainer = document.getElementById("quizContainer");
  if (quizContainer) {
    const questions = [
      {
        q: "You receive an SMS saying your SBI account will be blocked in 24 hours unless you update KYC via a bit.ly link. What should you do?",
        options: [
          "Click the link quickly and enter your OTP",
          "Ignore the link and check directly inside the official bank app or visit the branch",
          "Forward the link to friends to see if it opens for them",
          "Call the phone number written inside the SMS",
        ],
        answer: 1,
        explanation: "Banks never send urgent KYC suspension threats via shortened links. Always verify directly through official apps or websites.",
      },
      {
        q: "A buyer on an online marketplace sends a QR code and asks you to scan it and enter your UPI PIN to receive money. Is this safe?",
        options: [
          "Yes, scanning QR codes is required to receive funds",
          "Only safe for amounts under Rs. 5,000",
          "No! Entering your UPI PIN always DEDUCTS money, never receives it",
          "Yes, if the buyer shares a fake screenshot first",
        ],
        answer: 2,
        explanation: "You NEVER need to enter your UPI PIN or scan a QR code to receive money. That is a classic UPI collect scam.",
      },
      {
        q: "Which URL is MOST likely a phishing attempt impersonating PayPal?",
        options: [
          "https://www.paypal.com/in/signin",
          "https://paypa1-secure.com/login",
          "https://paypal.com/help",
          "https://www.paypal.com/security",
        ],
        answer: 1,
        explanation: "'paypa1-secure.com' uses the digit '1' instead of 'l' (typosquatting) on an unrelated domain.",
      },
      {
        q: "Someone claims to be from CBI/Customs on WhatsApp, says your parcel contains illegal items, and threatens 'Digital Arrest' unless you pay a fine. What is this?",
        options: [
          "A genuine online court procedure",
          "A high-risk intimidation scam — police never conduct 'digital arrests' over WhatsApp/video call",
          "A routine courier tracking call",
          "A valid Income Tax requirement",
        ],
        answer: 1,
        explanation: "'Digital Arrest' is a well-known extortion scam. Disconnect immediately and report it to 1930 or cybercrime.gov.in.",
      },
      {
        q: "An email has Display Name 'HDFC Security Alert' but the actual sender address is 'hdfc.alert@gmail.com' and Reply-To is 'help@verify-now.xyz'. What does that indicate?",
        options: [
          "An official bank security notice",
          "A safe automated email",
          "A strong phishing/spoofing indicator due to free webmail and Reply-To mismatch",
          "A normal customer service migration",
        ],
        answer: 2,
        explanation: "Major banks use their own official domains, not free providers like Gmail, and do not redirect replies to unrelated .xyz domains.",
      },
      {
        q: "If you accidentally lose money to an online scam in India, what is the official National Cyber Crime Helpline number?",
        options: ["108", "1930", "139", "198"],
        answer: 1,
        explanation: "Call 1930 immediately (the golden hour matters!) and file a complaint at cybercrime.gov.in.",
      },
    ];

    let current = 0;
    let score = 0;

    function renderQuiz() {
      if (current >= questions.length) {
        const pct = Math.round((score / questions.length) * 100);
        const grade = pct >= 80 ? "Cyber Safe Champion!" : pct >= 50 ? "Good Awareness — Keep Practicing!" : "Stay Alert — Review the Tips Above!";
        quizContainer.innerHTML = `
          <div style="text-align:center;padding:24px 12px;">
            <div class="badge ${pct >= 80 ? "badge-safe" : pct >= 50 ? "badge-suspicious" : "badge-high-risk"}" style="font-size:0.88rem;padding:6px 14px;margin-bottom:12px;">Quiz Complete</div>
            <h3 style="margin:0 0 6px;font-size:1.5rem;">You scored ${score} / ${questions.length} (${pct}%)</h3>
            <p style="color:#475569;margin:0 0 20px;">${escapeHtml(grade)}</p>
            <button type="button" class="btn btn-primary" id="quizRestartBtn">Retake Quiz</button>
          </div>`;
        document.getElementById("quizRestartBtn").addEventListener("click", () => {
          current = 0;
          score = 0;
          renderQuiz();
        });
        return;
      }

      const item = questions[current];
      quizContainer.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
          <span class="badge badge-type">Question ${current + 1} of ${questions.length}</span>
          <span style="font-size:0.84rem;color:#475569;font-weight:600;">Score: ${score}</span>
        </div>
        <h4 style="margin:0 0 14px;font-size:1.02rem;line-height:1.45;">${escapeHtml(item.q)}</h4>
        <div id="quizOptions">
          ${item.options.map((opt, idx) => `<button type="button" class="quiz-option" data-idx="${idx}">${escapeHtml(opt)}</button>`).join("")}
        </div>
        <div id="quizFeedback"></div>
      `;

      quizContainer.querySelectorAll(".quiz-option").forEach((btn) => {
        btn.addEventListener("click", () => {
          const picked = Number(btn.getAttribute("data-idx"));
          const allBtns = quizContainer.querySelectorAll(".quiz-option");
          allBtns.forEach((b, i) => {
            b.disabled = true;
            if (i === item.answer) b.classList.add("correct");
            else if (i === picked && picked !== item.answer) b.classList.add("wrong");
          });
          const isCorrect = picked === item.answer;
          if (isCorrect) score++;
          const fb = document.getElementById("quizFeedback");
          fb.innerHTML = `
            <div class="quiz-feedback ${isCorrect ? "alert-success" : "alert-danger"}">
              <strong>${isCorrect ? "Correct!" : "Not quite."}</strong> ${escapeHtml(item.explanation)}
            </div>
            <div style="margin-top:12px;">
              <button type="button" class="btn btn-primary btn-sm" id="quizNextBtn">${current + 1 < questions.length ? "Next Question" : "See Final Score"}</button>
            </div>`;
          document.getElementById("quizNextBtn").addEventListener("click", () => {
            current++;
            renderQuiz();
          });
        });
      });
    }

    renderQuiz();
  }
})();
