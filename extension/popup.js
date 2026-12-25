const API_URL = "http://127.0.0.1:5000/api/extension/check-url";
let activeUrl = "";

function esc(str) {
  const div = document.createElement("div");
  div.textContent = str == null ? "" : String(str);
  return div.innerHTML;
}

document.addEventListener("DOMContentLoaded", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs && tabs[0];
    activeUrl = (tab && tab.url) || "";
    document.getElementById("currentUrl").textContent = activeUrl || "No active URL detected.";
  });

  document.getElementById("checkBtn").addEventListener("click", async () => {
    const status = document.getElementById("status");
    const resultBox = document.getElementById("result");
    resultBox.innerHTML = "";
    if (!activeUrl || !/^https?:/i.test(activeUrl)) {
      status.textContent = "Open an http:// or https:// website tab to check.";
      return;
    }
    status.textContent = "Scanning with ShieldGuard...";
    try {
      const resp = await fetch(API_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: activeUrl }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Scan failed.");
      status.textContent = "Scan complete.";
      const cls = data.risk_color || "safe";
      const list = (data.flags || []).slice(0, 4).map((f) => `<li>${esc(f)}</li>`).join("");
      resultBox.innerHTML = `
        <div class="card ${esc(cls)}">
          <div class="score">${esc(data.risk_level)} — ${esc(data.risk_score)}/100</div>
          ${list ? `<ul class="reasons">${list}</ul>` : `<div style="font-size:11px;color:#059669;">No phishing indicators detected.</div>`}
        </div>`;
    } catch (err) {
      status.textContent = "Could not reach ShieldGuard backend. Is 'python app.py' running?";
    }
  });
});
