"""Detect consent banners, CMPs, dark-pattern signals, privacy links, and Web Storage trackers."""

from datetime import datetime
import json
import re
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright


CMP_SIGNATURES = {
    "Cookiebot": {"url": ("cookiebot.com",), "global": ("cookiebot",), "dom": ("cybotcookiebot", "cookiebot")},
    "OneTrust": {"url": ("onetrust", "cookielaw.org"), "global": ("onetrust", "optanon"), "dom": ("onetrust", "optanon")},
    "Usercentrics": {"url": ("usercentrics.eu", "usercentrics.com"), "global": ("uc_ui",), "dom": ("usercentrics", "uc-centralized")},
    "TrustArc": {"url": ("trustarc.com", "truste.com"), "global": ("truste",), "dom": ("trustarc", "truste")},
    "Didomi": {"url": ("didomi.io", "didomi.com"), "global": ("didomi",), "dom": ("didomi",)},
    "Quantcast": {"url": ("quantcast.com", "consensu.org"), "global": ("__qc",), "dom": ("quantcast", "qc-cmp")},
    "CookieYes": {"url": ("cookieyes.com", "cookieyes"), "global": ("ckyconsent",), "dom": ("cookieyes", "cky-consent")},
    "Osano": {"url": ("osano.com",), "global": ("osano",), "dom": ("osano",)},
    "iubenda": {"url": ("iubenda.com",), "global": ("_iub",), "dom": ("iubenda",)},
    "Sourcepoint": {"url": ("sourcepoint.com", "sp-prod.net"), "global": ("_sp_",), "dom": ("sourcepoint",)},
    "Complianz": {"url": ("complianz",), "global": (), "dom": ("cmplz", "complianz")},
    "Termly": {"url": ("termly.io",), "global": (), "dom": ("termly",)},
    "Ketch": {"url": ("ketch.com", "ketchcdn"), "global": ("ketch",), "dom": ("ketch",)},
    "Axeptio": {"url": ("axeptio.eu", "axeptio"), "global": ("axeptio",), "dom": ("axeptio",)},
    "ConsentManager": {"url": ("consentmanager.net",), "global": ("consentmanager",), "dom": ("consentmanager",)},
    "CookieFirst": {"url": ("cookiefirst.com",), "global": ("cookiefirst",), "dom": ("cookiefirst",)},
    "Klaro": {"url": ("klaro",), "global": ("klaro",), "dom": ("klaro",)},
    "CookieScript": {"url": ("cookie-script.com",), "global": ("cookiescript",), "dom": ("cookiescript",)},
}

FRAME_INSPECTION_SCRIPT = r"""() => {
    const isVisible = (element) => {
        const style = window.getComputedStyle(element);
        const rect = element.getBoundingClientRect();
        return style.display !== "none" && style.visibility !== "hidden"
            && Number(style.opacity) !== 0 && rect.width > 0 && rect.height > 0;
    };
    const labelOf = (element) => (
        element.innerText || element.getAttribute("aria-label")
        || element.getAttribute("title") || element.value || ""
    ).replace(/\s+/g, " ").trim().slice(0, 200);

    const resourceUrls = performance.getEntriesByType("resource")
        .map((entry) => entry.name)
        .filter((name) => /cookie|consent|privacy|cmp|onetrust|didomi|usercentrics|trustarc|quantcast|osano|iubenda|sourcepoint|klaro/i.test(name));
    const scriptUrls = Array.from(document.scripts).map((script) => script.src).filter(Boolean);
    const globalNames = [
        "Cookiebot", "OneTrust", "Optanon", "UC_UI", "truste", "Didomi",
        "__qc", "Osano", "ckyConsent", "_iub", "_sp_", "Ketch", "Axeptio", "klaro"
    ];
    const globals = globalNames.filter((name) => name in window);

    const markers = Array.from(document.querySelectorAll("[id], [class], [data-cmp], [data-testid]"))
        .map((element) => [
            element.id,
            typeof element.className === "string" ? element.className : "",
            element.getAttribute("data-cmp") || "",
            element.getAttribute("data-testid") || ""
        ].join(" ").replace(/\s+/g, " ").trim())
        .filter((value) => /cookie|consent|privacy|onetrust|optanon|didomi|usercentrics|trustarc|quantcast|osano|iubenda|sourcepoint|cookieyes|cmplz|termly|ketch|axeptio|klaro/i.test(value))
        .slice(0, 100);

    const controls = Array.from(document.querySelectorAll(
        "button, a, [role='button'], input[type='button'], input[type='submit']"
    )).filter(isVisible).map((element) => {
        const rect = element.getBoundingClientRect();
        const style = window.getComputedStyle(element);
        return {
            label: labelOf(element),
            role: element.getAttribute("role") || element.tagName.toLowerCase(),
            area: Math.round(rect.width * rect.height),
            bg: style.backgroundColor || "",
            href: element.getAttribute("href") || ""
        };
    }).filter((item) => item.label);

    const selector = [
        "[id*='cookie' i]", "[class*='cookie' i]",
        "[id*='consent' i]", "[class*='consent' i]",
        "[id*='privacy' i]", "[class*='privacy' i]",
        "[role='dialog']", "[aria-modal='true']"
    ].join(",");
    const visibleRegions = Array.from(document.querySelectorAll(selector))
        .filter(isVisible).slice(0, 40).map((element) => ({
            id: element.id || "",
            class_name: typeof element.className === "string" ? element.className.slice(0, 180) : "",
            role: element.getAttribute("role") || "",
            text: (element.innerText || element.textContent || "")
                .replace(/\s+/g, " ").trim().slice(0, 600)
        })).filter((region) => region.text);

    let localStorageKeys = [];
    let sessionStorageKeys = [];
    try { localStorageKeys = Object.keys(window.localStorage || {}).slice(0, 100); } catch (e) {}
    try { sessionStorageKeys = Object.keys(window.sessionStorage || {}).slice(0, 100); } catch (e) {}

    return {
        frame_url: location.href,
        script_urls: Array.from(new Set([...scriptUrls, ...resourceUrls])).slice(0, 150),
        globals, markers, controls, visible_regions: visibleRegions,
        local_storage_keys: localStorageKeys,
        session_storage_keys: sessionStorageKeys
    };
}"""


def _classify_control(label):
    text = label.lower()
    if re.search(r"\b(reject|decline|deny|necessary only|essential only|opt out|do not accept|refuse)\b", text):
        return "reject"
    if re.search(r"\b(preference|preferences|settings|manage|customi[sz]e|choose|cookie choices)\b", text):
        return "manage_preferences"
    if re.search(r"\b(accept|allow|agree|consent|okay|ok|got it)\b", text):
        return "accept"
    return None


def _detect_platforms(frame_scans):
    urls = [url.lower() for scan in frame_scans for url in scan["script_urls"]]
    globals_found = {name.lower() for scan in frame_scans for name in scan["globals"]}
    markers = [marker.lower() for scan in frame_scans for marker in scan["markers"]]
    evidence_by_platform = {}

    for platform, signatures in CMP_SIGNATURES.items():
        evidence = []
        for resource_url in urls:
            if any(signature in resource_url for signature in signatures["url"]):
                evidence.append({"type": "resource_url", "value": resource_url[:300]})
        for name in globals_found:
            if any(signature in name for signature in signatures["global"]):
                evidence.append({"type": "javascript_global", "value": name})
        for marker in markers:
            if any(signature in marker for signature in signatures["dom"]):
                evidence.append({"type": "dom_marker", "value": marker[:220]})
        if evidence:
            evidence_by_platform[platform] = evidence[:8]

    return list(evidence_by_platform), evidence_by_platform


def _analyze_dark_signals(control_metrics):
    signals = {}
    accepts = control_metrics.get("accept", [])
    rejects = control_metrics.get("reject", [])

    if accepts and rejects:
        max_accept = max((c.get("area", 0) for c in accepts), default=0)
        max_reject = max((c.get("area", 0) for c in rejects), default=0)
        if max_accept > 0 and max_reject > 0 and max_accept > max_reject * 1.75:
            signals["prominence_asymmetry"] = (
                f"Accept button area ({max_accept}px²) is noticeably larger than "
                f"Reject button area ({max_reject}px²)."
            )

    confirmshaming_re = re.compile(
        r"(no thanks|don'?t want|miss out|hate saving|stay basic|continue without)",
        re.IGNORECASE,
    )
    for bucket in (rejects, control_metrics.get("manage_preferences", [])):
        for item in bucket:
            if confirmshaming_re.search(item.get("label", "")):
                signals["confirmshaming_detected"] = (
                    f"Manipulative phrasing detected on control: '{item['label']}'"
                )
                break
    return signals


def detect_consent(url, headless=True):
    """Return CMP, banner, privacy link, storage, and dark-pattern findings for a URL."""
    result = {
        "url": url,
        "domain": urlparse(url).hostname,
        "scan_time": datetime.now().isoformat(),
        "platform": "Unknown",
        "platforms": [],
        "platform_evidence": {},
        "banner_present": False,
        "controls": {"accept": [], "reject": [], "manage_preferences": []},
        "privacy_links": {"privacy_policy": False, "do_not_sell": False},
        "dark_pattern_signals": {},
        "storage_findings": {"local_storage_count": 0, "session_storage_count": 0, "tracker_keys": []},
        "banner_evidence": [],
        "frames_scanned": 0,
        "error": None,
    }

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=headless)
            try:
                page = browser.new_page()
                page.goto(url, wait_until="domcontentloaded", timeout=60000)
                page.wait_for_timeout(4000)

                frame_scans = []
                for frame in page.frames:
                    try:
                        frame_scans.append(frame.evaluate(FRAME_INSPECTION_SCRIPT))
                    except Exception:
                        continue

                result["frames_scanned"] = len(frame_scans)
                platforms, evidence = _detect_platforms(frame_scans)
                result["platforms"] = platforms
                result["platform_evidence"] = evidence
                if len(platforms) == 1:
                    result["platform"] = platforms[0]
                elif len(platforms) > 1:
                    result["platform"] = "Multiple"

                control_metrics = {"accept": [], "reject": [], "manage_preferences": []}
                local_keys = set()
                session_keys = set()

                for scan in frame_scans:
                    local_keys.update(scan.get("local_storage_keys") or [])
                    session_keys.update(scan.get("session_storage_keys") or [])

                    frame_controls = []
                    for control in scan["controls"]:
                        label_lower = control["label"].lower()
                        if "privacy policy" in label_lower or "privacy notice" in label_lower:
                            result["privacy_links"]["privacy_policy"] = True
                        if any(p in label_lower for p in ("do not sell", "your privacy choices", "opt-out", "ccpa")):
                            result["privacy_links"]["do_not_sell"] = True

                        category = _classify_control(control["label"])
                        if category:
                            frame_controls.append(category)
                            control_metrics[category].append(control)
                            if control["label"] not in result["controls"][category]:
                                result["controls"][category].append(control["label"])

                    for region in scan["visible_regions"]:
                        text = region["text"]
                        combined = " ".join((region["id"], region["class_name"], text)).lower()
                        has_topic = bool(re.search(r"cookie|consent|privacy", combined))
                        has_action = bool(re.search(
                            r"accept|allow|reject|decline|manage|preferences|settings|necessary|essential|opt out",
                            text, re.IGNORECASE
                        ))
                        is_dialog = region["role"].lower() in ("dialog", "alertdialog")

                        if has_topic and (has_action or (is_dialog and frame_controls)):
                            evidence_item = {
                                "frame_url": scan["frame_url"],
                                "id": region["id"],
                                "class_name": region["class_name"],
                                "role": region["role"],
                                "text": text,
                            }
                            if evidence_item not in result["banner_evidence"]:
                                result["banner_evidence"].append(evidence_item)

                tracker_storage_re = re.compile(
                    r"^(_ga|_gid|_hj|amp_|amplitude|mixpanel|hubspot|hs_|fbp|fpjs|intercom|ajs_|ph_|clck|clarity)",
                    re.IGNORECASE,
                )
                tracker_keys = sorted(
                    k for k in (local_keys | session_keys) if tracker_storage_re.search(k)
                )
                result["storage_findings"] = {
                    "local_storage_count": len(local_keys),
                    "session_storage_count": len(session_keys),
                    "tracker_keys": tracker_keys[:25],
                }
                result["dark_pattern_signals"] = _analyze_dark_signals(control_metrics)
                result["banner_present"] = bool(result["banner_evidence"])
            finally:
                browser.close()
    except Exception as error:
        result["error"] = str(error)

    return result


if __name__ == "__main__":
    website = input("Enter website URL: ").strip()
    if not website.startswith(("http://", "https://")):
        website = "https://" + website
    print("\n========== CONSENT DETECTION ==========")
    print(json.dumps(detect_consent(website), indent=2, ensure_ascii=False))
