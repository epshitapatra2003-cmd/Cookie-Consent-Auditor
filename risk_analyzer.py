"""Compare necessary-only and allow-all cookie snapshots to identify risks."""

import json
from pathlib import Path

from cookie_classifier import classify_cookie


PROJECT_DIR = Path(__file__).resolve().parent
RESULTS_DIR = PROJECT_DIR / "consent_results"
REPORTS_DIR = PROJECT_DIR / "reports"
NECESSARY_FILE = RESULTS_DIR / "necessary.json"
ALL_FILE = RESULTS_DIR / "all.json"
RISK_REPORT_FILE = REPORTS_DIR / "risk_report.json"


def _cookie_key(cookie):
    return (
        cookie.get("name", ""),
        cookie.get("domain", ""),
        cookie.get("path", "/"),
    )


def _load_snapshot(path):
    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, list):
        raise ValueError(f"Cookie snapshot must contain a JSON list: {path}")
    return data


def analyze_risks(necessary_cookies=None, all_cookies=None):
    """Return risk findings and save them; load the standard snapshots if omitted."""
    try:
        if necessary_cookies is None:
            necessary_cookies = _load_snapshot(NECESSARY_FILE)
        if all_cookies is None:
            all_cookies = _load_snapshot(ALL_FILE)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        result = {
            "status": "unavailable",
            "error": str(error),
            "findings": [],
        }
        print("[ERROR] Risk analysis unavailable:", error)
        return result

    necessary_set = {_cookie_key(cookie) for cookie in necessary_cookies}
    all_set = {_cookie_key(cookie) for cookie in all_cookies}
    additional = all_set - necessary_set

    findings = []
    for name, domain, path in sorted(additional):
        category = classify_cookie(name, domain)

        if category in ("Advertising / Tracking", "Analytics"):
            priority = "HIGH"
            reason = (
                "Advertising or analytics cookie appears in the allow-all "
                "snapshot but not in the necessary-only snapshot."
            )
        elif category in (
            "Unknown - Requires Investigation",
            "Security / Bot Management",
        ):
            priority = "REVIEW"
            reason = "Cookie purpose requires verification."
        else:
            priority = "LOW"
            reason = "No immediate classification alert."

        findings.append({
            "name": name,
            "domain": domain,
            "path": path,
            "category": category,
            "priority": priority,
            "reason": reason,
        })

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    RISK_REPORT_FILE.write_text(
        json.dumps(findings, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    result = {
        "status": "complete",
        "necessary_cookie_count": len(necessary_set),
        "allow_all_cookie_count": len(all_set),
        "additional_cookie_count": len(additional),
        "findings": findings,
        "report_file": str(RISK_REPORT_FILE),
    }

    print("\n========== COOKIE RISK ANALYSIS ==========")
    print("Necessary-only cookies:", len(necessary_set))
    print("Allow-all cookies:", len(all_set))
    print("Additional cookies:", len(additional))
    for finding in findings:
        print(
            f"[{finding['priority']}] {finding['name']} "
            f"({finding['domain']}) — {finding['category']}"
        )
    print("Risk report saved:", RISK_REPORT_FILE)
    return result


if __name__ == "__main__":
    analyze_risks()
