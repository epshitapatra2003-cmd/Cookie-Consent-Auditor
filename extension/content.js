/* CookiePulse Shield — Content Script: Auto-detects cookie banners & selects Necessary Only / Reject All */
(function () {
  const REJECT_SELECTORS = [
    "#onetrust-reject-all-handler",
    "#CybotCookiebotDialogBodyButtonDecline",
    "button[data-cky-tag='reject-button']",
    "button[data-testid='uc-deny-all-button']",
    "button.cmplz-deny",
    ".didomi-components-button--color"
  ];

  const REJECT_TEXT_RE = /^(reject( all)?|decline( all)?|deny( all)?|refuse( all)?|use necessary cookies only|necessary only|essential( cookies)? only|only essential|continue without accepting|opt out)$/i;

  let handledBanner = false;

  function isVisible(el) {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    return style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0;
  }

  function tryAutoReject() {
    if (handledBanner) return;

    for (const sel of REJECT_SELECTORS) {
      const btn = document.querySelector(sel);
      if (isVisible(btn)) {
        const label = (btn.innerText || sel).trim();
        btn.click();
        handledBanner = true;
        chrome.runtime.sendMessage({ type: "BANNER_AUTO_REJECTED", url: location.href, label });
        return;
      }
    }

    const candidates = document.querySelectorAll("button, a, [role='button'], input[type='button'], input[type='submit']");
    for (const el of candidates) {
      if (!isVisible(el)) continue;
      const label = (el.innerText || el.getAttribute("aria-label") || el.value || "").replace(/\s+/g, " ").trim();
      if (label && REJECT_TEXT_RE.test(label)) {
        el.click();
        handledBanner = true;
        chrome.runtime.sendMessage({ type: "BANNER_AUTO_REJECTED", url: location.href, label });
        return;
      }
    }
  }

  chrome.storage.local.get({ autoReject: true }, (cfg) => {
    if (!cfg.autoReject) return;
    setTimeout(tryAutoReject, 900);
    const observer = new MutationObserver(() => {
      if (!handledBanner) tryAutoReject();
    });
    observer.observe(document.documentElement || document.body, { childList: true, subtree: true });
    setTimeout(() => observer.disconnect(), 15000);
  });
})();
