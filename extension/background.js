/* CookiePulse Shield — Background Service Worker: Real-time Cookie Security Scan, Blocker & Knowledge Sync */

const TRACKER_RE = /^(_ga|_gid|_gat|_fbp|_fbc|fr$|_gcl_|ide$|dsid$|muid$|_uetsid|_uetvid|_ttp|_hj|_clck|_clsk|hubspot|__hstc|__hssc|tapad|krtbcookie|cmid$|cmpro$|cmps$|pugt$|uuid2$|anj$|analyticssynchistory)/i;
const ESSENTIAL_RE = /(session|sess|csrf|xsrf|auth|token|__cf_bm|cf_clearance|_cfuvid|optanon|cookieconsent|euconsent|cmplz|cookieyes|didomi|__host-|__secure-)/i;

const tabState = {};

function classifyExtensionCookie(cookie) {
  const name = cookie.name || "";
  const issues = [];
  if (!cookie.secure) issues.push("Missing Secure flag (HTTP interception risk)");
  if (ESSENTIAL_RE.test(name) && /sess|auth|token|sid/i.test(name) && !cookie.httpOnly) {
    issues.push("Missing HttpOnly flag (XSS session theft risk)");
  }
  if ((cookie.sameSite || "").toLowerCase() === "no_restriction" && !cookie.secure) {
    issues.push("SameSite=None without Secure");
  }

  const isTracker = TRACKER_RE.test(name) || /doubleclick|facebook|pubmatic|casalemedia|tapad|adnxs/i.test(cookie.domain || "");
  const isRequired = !isTracker && ESSENTIAL_RE.test(name);
  const suspicious = isTracker || issues.length >= 2;

  return {
    name,
    domain: cookie.domain,
    path: cookie.path || "/",
    secure: Boolean(cookie.secure),
    httpOnly: Boolean(cookie.httpOnly),
    sameSite: cookie.sameSite || "unspecified",
    isTracker,
    isRequired,
    suspicious,
    issues
  };
}

async function scanAndProtectTab(tabId, url) {
  if (!url || !url.startsWith("http")) return;
  const cfg = await chrome.storage.local.get({
    blockTrackers: true,
    backendUrl: "http://127.0.0.1:8000"
  });

  let cookies = [];
  try {
    cookies = await chrome.cookies.getAll({ url });
  } catch {
    return;
  }

  const analyzed = cookies.map(classifyExtensionCookie);
  const blocked = [];
  const kept = [];
  const alerts = [];

  for (let i = 0; i < cookies.length; i++) {
    const raw = cookies[i];
    const info = analyzed[i];

    if (info.issues.length) {
      alerts.push({ name: info.name, domain: info.domain, issues: info.issues });
    }

    if (cfg.blockTrackers && info.isTracker) {
      const protocol = raw.secure ? "https:" : "http:";
      const cleanDom = (raw.domain || "").replace(/^\./, "");
      const removeUrl = `${protocol}//${cleanDom}${raw.path || "/"}`;
      try {
        await chrome.cookies.remove({ url: removeUrl, name: raw.name, storeId: raw.storeId });
        blocked.push(info);
      } catch {
        kept.push(info);
      }
    } else {
      kept.push(info);
    }
  }

  const prev = tabState[tabId] || {};
  tabState[tabId] = {
    ...prev,
    url,
    scannedAt: new Date().toISOString(),
    keptCount: kept.length,
    blockedCount: (prev.blockedCount || 0) + blocked.length,
    alertCount: alerts.length,
    alerts: alerts.slice(0, 10),
    blocked: blocked.slice(0, 15),
    kept: kept.slice(0, 15)
  };

  // Update badge
  const totalFlags = tabState[tabId].blockedCount + alerts.length;
  chrome.action.setBadgeText({ tabId, text: totalFlags > 0 ? String(totalFlags) : "OK" });
  chrome.action.setBadgeBackgroundColor({
    tabId,
    color: alerts.length > 0 ? "#f43f5e" : blocked.length > 0 ? "#f59e0b" : "#10b981"
  });

  // Sync discovered cookies to CookiePulse Knowledge Base backend
  if (cfg.backendUrl && cookies.length) {
    fetch(`${cfg.backendUrl.replace(/\/$/, "")}/api/knowledge/learn`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        website: url,
        cookies: analyzed.map((c) => ({
          name: c.name,
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          httpOnly: c.httpOnly,
          sameSite: c.sameSite
        }))
      })
    }).catch(() => {});
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    scanAndProtectTab(tabId, tab.url);
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "BANNER_AUTO_REJECTED" && sender.tab?.id) {
    const id = sender.tab.id;
    tabState[id] = { ...(tabState[id] || {}), autoRejectedLabel: msg.label };
    setTimeout(() => scanAndProtectTab(id, msg.url), 1200);
  } else if (msg.type === "GET_TAB_STATUS") {
    sendResponse(tabState[msg.tabId] || null);
  } else if (msg.type === "RESCAN_TAB") {
    scanAndProtectTab(msg.tabId, msg.url).then(() => sendResponse(tabState[msg.tabId] || null));
    return true;
  }
});
