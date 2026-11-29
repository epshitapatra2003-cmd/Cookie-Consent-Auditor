"""Smart Privacy Guardian: auto-rejects non-essential banners, blocks threatened cookies, and updates Knowledge Base."""

from datetime import datetime
import re
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

from compliance_analyzer import analyze_compliance
from cookie_classifier import inspect_cookie_details
from cookie_database import learn_cookies


REJECT_SELECTORS = [
    "#onetrust-reject-all-handler",
    "#CybotCookiebotDialogBodyButtonDecline",
    "button[data-cky-tag='reject-button']",
    "button[data-testid='uc-deny-all-button']",
    ".didomi-components-button--color",
    "button.cmplz-deny",
]

REJECT_TEXT_PATTERN = re.compile(
    r"^(reject( all)?|decline( all)?|deny( all)?|refuse( all)?|"
    r"use necessary cookies only|necessary only|essential( cookies)? only|"
    r"only essential|accept necessary|continue without accepting|opt out)$",
    re.IGNORECASE,
)


def _attempt_auto_reject(page):
    """Try known CMP reject selectors and common necessary-only button labels across frames."""
    for frame in [page.main_frame, *page.frames]:
        for sel in REJECT_SELECTORS:
            try:
                loc = frame.locator(sel).first
                if loc.is_visible(timeout=800):
                    label = (loc.inner_text(timeout=800) or sel).strip()
                    loc.click(timeout=3000)
                    return True, label
            except Exception:
                continue

        try:
            buttons = frame.locator("button, a, [role='button']")
            count = min(buttons.count(), 80)
            for idx in range(count):
                btn = buttons.nth(idx)
                try:
                    if not btn.is_visible(timeout=300):
                        continue
                    txt = (btn.inner_text(timeout=400) or "").replace("\n", " ").strip()
                    if txt and REJECT_TEXT_PATTERN.search(txt):
                        btn.click(timeout=3000)
                        return True, txt
                except Exception:
                    continue
        except Exception:
            continue
    return False, None


def run_guardian_scan(url, block_non_essential=True, headless=True):
    """Scan a URL, auto-reject consent popup, purge unsafe/tracking cookies, and learn into DB."""
    site_host = urlparse(url).hostname or ""
    scan_time = datetime.now().isoformat()

    raw_before = []
    raw_after = []
    auto_rejected = False
    clicked_label = None
    storage_keys = []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=headless)
        # Isolated incognito-style context so no cookies persist on the host system.
        context = browser.new_context()
        page = context.new_page()
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(4000)
            raw_before = context.cookies()

            auto_rejected, clicked_label = _attempt_auto_reject(page)
            if auto_rejected:
                page.wait_for_timeout(2500)
            raw_after = context.cookies()

            try:
                storage_keys = page.evaluate(
                    "() => [...Object.keys(localStorage || {}), ...Object.keys(sessionStorage || {})].slice(0, 60)"
                )
            except Exception:
                storage_keys = []

            # Prevent saving non-essential or threatened cookies in the active session
            if block_non_essential:
                kept_raw = []
                for cookie in raw_after:
                    info = inspect_cookie_details(cookie, site_host)
                    if info["necessity"] == "Required" and info["threat_level"] != "Threatened":
                        kept_raw.append(cookie)
                context.clear_cookies()
                if kept_raw:
                    try:
                        context.add_cookies(kept_raw)
                    except Exception:
                        pass
        finally:
            context.close()
            browser.close()

    # Strip secret cookie values before reporting
    safe_cookies = [{k: v for k, v in c.items() if k != "value"} for c in raw_after]
    compliance = analyze_compliance(
        cookies=safe_cookies,
        consent={
            "banner_present": auto_rejected,
            "controls": {
                "accept": [],
                "reject": [clicked_label] if clicked_label else [],
                "manage_preferences": [],
            },
        },
        website=url,
    )

    enriched = compliance["enriched_cookies"]
    learn_cookies(enriched, source_website=site_host)

    required_kept = []
    blocked_or_rejected = []
    suspicious_alerts = []

    for item in enriched:
        if item["threat_level"] == "Threatened" or len(item["security_issues"]) >= 2:
            suspicious_alerts.append({
                "name": item["name"],
                "domain": item["domain"],
                "vendor": item["vendor"],
                "attack_risk": item["attack_risk"],
                "plain_summary": item["plain_summary"],
                "issues": item["security_issues"],
            })

        if item["necessity"] == "Required" and item["threat_level"] != "Threatened":
            required_kept.append(item)
        else:
            blocked_or_rejected.append(item)

    pre_consent_count = len(raw_before)
    if suspicious_alerts:
        verdict = "PROTECTED — THREATS BLOCKED" if block_non_essential else "HIGH RISK ALERT"
    elif blocked_or_rejected:
        verdict = "PRIVACY SHIELD ACTIVE"
    else:
        verdict = "CLEAN & SAFE"

    headline = (
        f"Auto-rejected popup ('{clicked_label}'). "
        if auto_rejected
        else "Scanned site in isolated sandbox. "
    ) + (
        f"Kept {len(required_kept)} required cookies and blocked/purged {len(blocked_or_rejected)} "
        f"non-essential or tracking cookies ({len(suspicious_alerts)} suspicious alerts)."
    )

    return {
        "mode": "privacy_guardian",
        "website": url,
        "domain": site_host,
        "scan_time": scan_time,
        "verdict": verdict,
        "headline": headline,
        "auto_rejected_banner": auto_rejected,
        "clicked_label": clicked_label,
        "cookies_saved_on_disk": False,
        "pre_consent_cookie_count": pre_consent_count,
        "total_scanned": len(enriched),
        "required_kept": required_kept,
        "blocked_cookies": blocked_or_rejected,
        "suspicious_alerts": suspicious_alerts,
        "storage_keys_found": storage_keys,
        "cookies": enriched,
        "compliance": compliance,
    }
