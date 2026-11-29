"""Run cookie, consent, compliance, risk, alert, PDF, dashboard, and change-monitor stages."""

from datetime import datetime
import json
from pathlib import Path
from urllib.parse import urlparse

from alert_engine import generate_alerts
from audit_dashboard import show_dashboard
from compliance_analyzer import analyze_compliance
from consent_detector import detect_consent
from consent_diagnostics import inspect_consent
from consent_experiment import run_all_experiments
from cookie_database import learn_cookies
from cookie_detector import detect_cookies
from cookie_monitor import compare_scans
from risk_analyzer import analyze_risks


PROJECT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = PROJECT_DIR / "reports"
SUMMARY_PATH = REPORTS_DIR / "audit_summary.json"


def normalize_url(value):
    url = value.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    if not urlparse(url).hostname:
        raise ValueError("Enter a valid website URL or domain.")
    return url


def _experiment_succeeded(results, choice):
    return any(
        item.get("choice") == choice
        and item.get("button_clicked")
        and item.get("saved_file")
        for item in results
    )


def _save_summary(report):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def run_audit(url, run_experiments=False, headless=True):
    """Run detection, compliance scoring, and monitoring, with optional consent experiments."""
    cookie_error = None
    try:
        cookies = detect_cookies(url, headless=headless)
    except Exception as error:
        cookies = []
        cookie_error = str(error)

    if cookie_error:
        cookie_monitor = {
            "status": "skipped",
            "reason": "Cookie scan did not complete.",
            "websites": [],
        }
    else:
        cookie_monitor = compare_scans(urlparse(url).hostname)

    consent = detect_consent(url, headless=headless)
    diagnostics = inspect_consent(url, pause=False, headless=headless)

    experiments = []
    experiment_error = None
    risk_analysis = {
        "status": "skipped",
        "reason": "Consent experiments were not run.",
        "findings": [],
    }
    alerts = {
        "status": "skipped",
        "reason": "Risk analysis was not run.",
        "alerts": [],
    }

    if run_experiments:
        detected_controls = (
            consent.get("controls")
            if consent.get("banner_present")
            else None
        )
        try:
            experiments = run_all_experiments(
                url,
                detected_controls=detected_controls,
                headless=headless,
            )
        except Exception as error:
            experiment_error = str(error)

        if (
            _experiment_succeeded(experiments, "necessary")
            and _experiment_succeeded(experiments, "all")
        ):
            risk_analysis = analyze_risks()
            if risk_analysis.get("status") == "complete":
                alerts = generate_alerts(risk_analysis)
            else:
                alerts = {
                    "status": "skipped",
                    "reason": "Risk analysis did not complete.",
                    "alerts": [],
                }
        else:
            risk_analysis = {
                "status": "skipped",
                "reason": (
                    "Fresh necessary-only and allow-all snapshots are both "
                    "required; at least one consent action did not complete."
                ),
                "findings": [],
            }
            alerts = {
                "status": "skipped",
                "reason": "Risk analysis was skipped.",
                "alerts": [],
            }

    dashboard = show_dashboard()

    # Cookie values can contain session or authentication data, so the
    # combined summary stores metadata only.
    report_cookies = [
        {key: value for key, value in cookie.items() if key != "value"}
        for cookie in cookies
    ]

    compliance = analyze_compliance(
        cookies=report_cookies,
        consent=consent,
        experiments=experiments,
        storage_findings=consent.get("storage_findings"),
        website=url,
    )
    learn_cookies(compliance.get("enriched_cookies") or [], source_website=urlparse(url).hostname or "")

    report = {
        "website": url,
        "scan_time": datetime.now().isoformat(),
        "cookie_count": len(cookies),
        "cookies": report_cookies,
        "cookie_scan_error": cookie_error,
        "cookie_monitor": cookie_monitor,
        "consent": consent,
        "diagnostics": diagnostics,
        "experiments_requested": run_experiments,
        "experiments": experiments,
        "experiment_error": experiment_error,
        "risk_analysis": risk_analysis,
        "alerts": alerts,
        "compliance": compliance,
        "dashboard": dashboard,
        "pdf_report": {"status": "pending"},
    }
    _save_summary(report)

    pdf_error = None
    try:
        import importlib
        import pdf_report

        report["pdf_report"] = {
            "status": "complete",
            "file": importlib.reload(pdf_report).generate_pdf_report(),
        }
    except Exception as error:
        pdf_error = str(error)
        report["pdf_report"] = {
            "status": "failed",
            "error": pdf_error,
        }

    _save_summary(report)

    print("\n========== AUDIT SUMMARY ==========")
    print("Website:", url)
    print("Cookies found:", len(cookies))
    print("Compliance score:", f"{compliance['overall_score']}/100 ({compliance['grade']})")
    print("Dark patterns flagged:", len(compliance["dark_patterns"]))
    print("Cookie monitoring:", cookie_monitor["status"])
    print("CMP:", consent["platform"])
    print("Consent banner detected:", consent["banner_present"])
    print("Diagnostic controls found:", len(diagnostics["consent_controls"]))
    print("Consent experiments:", "run" if run_experiments else "skipped")
    print("Risk analysis:", risk_analysis["status"])
    print("Alerts:", alerts.get("alert_count", 0))
    print("Dashboard:", dashboard["status"])
    print("PDF report:", report["pdf_report"]["status"])
    print("Summary saved:", SUMMARY_PATH)

    if cookie_error:
        print("Cookie scan error:", cookie_error)
    if cookie_monitor.get("reason"):
        print("Cookie monitor:", cookie_monitor["reason"])
    if cookie_monitor.get("websites"):
        site_monitor = cookie_monitor["websites"][0]
        if site_monitor["status"] == "complete":
            print("New cookies:", len(site_monitor["added"]))
            print("Removed cookies:", len(site_monitor["removed"]))
        elif site_monitor.get("status") == "insufficient_history":
            print("Cookie monitor: another successful scan is needed for comparison.")
    if consent["error"]:
        print("Consent scan error:", consent["error"])
    if diagnostics["error"]:
        print("Diagnostics error:", diagnostics["error"])
    if experiment_error:
        print("Experiment error:", experiment_error)
    if dashboard.get("error"):
        print("Dashboard error:", dashboard["error"])
    if pdf_error:
        print("PDF generation error:", pdf_error)

    return report


def main():
    try:
        url = normalize_url(input("Enter website URL: "))
    except ValueError as error:
        print("[ERROR]", error)
        return

    choice = input(
        "Run consent-choice experiments in isolated browser sessions? [y/N]: "
    ).strip().lower()
    run_experiments = choice in ("y", "yes")

    run_audit(url, run_experiments=run_experiments)


if __name__ == "__main__":
    main()
