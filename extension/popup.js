document.addEventListener("DOMContentLoaded", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const cfg = await chrome.storage.local.get({
    autoReject: true,
    blockTrackers: true,
    backendUrl: "http://127.0.0.1:8000"
  });

  document.getElementById("autoRejectToggle").checked = cfg.autoReject;
  document.getElementById("blockTrackersToggle").checked = cfg.blockTrackers;

  try {
    document.getElementById("siteHost").textContent = tab?.url ? new URL(tab.url).hostname : "No active website";
  } catch {
    document.getElementById("siteHost").textContent = "Browser page";
  }

  function render(data) {
    if (!data) return;
    document.getElementById("keptCount").textContent = data.keptCount ?? 0;
    document.getElementById("blockedCount").textContent = data.blockedCount ?? 0;
    document.getElementById("alertCount").textContent = data.alertCount ?? 0;

    document.getElementById("verdictText").textContent =
      data.alertCount > 0
        ? `⚠ ${data.alertCount} suspicious cookie flag(s) spotted`
        : data.blockedCount > 0
        ? `🛡 Blocked ${data.blockedCount} tracking cookie(s)`
        : "✓ Site looks clean";

    document.getElementById("bannerStatus").textContent = data.autoRejectedLabel
      ? `Auto-rejected consent popup via "${data.autoRejectedLabel}".`
      : "Non-essential tracking cookies are blocked from being saved.";

    const area = document.getElementById("alertsArea");
    const alerts = data.alerts || [];
    area.innerHTML = alerts.length
      ? alerts.map((a) => `<div class="alert-item"><strong>${a.name}</strong>: ${a.issues.join("; ")}</div>`).join("")
      : "";
  }

  if (tab?.id) {
    chrome.runtime.sendMessage({ type: "GET_TAB_STATUS", tabId: tab.id }, render);
  }

  document.getElementById("autoRejectToggle").addEventListener("change", (e) => {
    chrome.storage.local.set({ autoReject: e.target.checked });
  });
  document.getElementById("blockTrackersToggle").addEventListener("change", (e) => {
    chrome.storage.local.set({ blockTrackers: e.target.checked });
  });
  document.getElementById("rescanBtn").addEventListener("click", () => {
    if (!tab?.id || !tab?.url) return;
    chrome.runtime.sendMessage({ type: "RESCAN_TAB", tabId: tab.id, url: tab.url }, render);
  });
  document.getElementById("openStudioBtn").addEventListener("click", () => {
    chrome.tabs.create({ url: cfg.backendUrl || "http://127.0.0.1:8000" });
  });
});
