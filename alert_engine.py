"""Generate alerts from risk findings."""

import json
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = PROJECT_DIR / "reports"
RISK_REPORT_FILE = REPORTS_DIR / "risk_report.json"
ALERT_REPORT_FILE = REPORTS_DIR / "alerts.json"


def generate_alerts(risk_result=None):
    """Return HIGH/REVIEW alerts and save them to reports/alerts.json."""
    if risk_result is None:
        try:
            with RISK_REPORT_FILE.open("r", encoding="utf-8") as file:
                findings = json.load(file)
        except (OSError, json.JSONDecodeError) as error:
            result = {
                "status": "unavailable",
                "error": str(error),
                "alerts": [],
            }
            print("[ERROR] Risk report unavailable:", error)
            return result
    elif isinstance(risk_result, dict):
        if risk_result.get("status") != "complete":
            return {
                "status": "skipped",
                "reason": risk_result.get("error", "Risk analysis did not complete."),
                "alerts": [],
            }
        findings = risk_result.get("findings", [])
    else:
        findings = risk_result

    alerts = []
    for item in findings:
        if item.get("priority") not in ("HIGH", "REVIEW"):
            continue
        alerts.append({
            "cookie": item.get("name", ""),
            "domain": item.get("domain", ""),
            "category": item.get("category", ""),
            "priority": item.get("priority", ""),
            "message": item.get("reason", ""),
        })

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ALERT_REPORT_FILE.write_text(
        json.dumps(alerts, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    result = {
        "status": "complete",
        "alert_count": len(alerts),
        "alerts": alerts,
        "report_file": str(ALERT_REPORT_FILE),
    }

    print("\n========== COOKIE ALERT ENGINE ==========")
    for alert in alerts:
        print(
            f"[{alert['priority']}] {alert['cookie']} "
            f"({alert['domain']}) — {alert['message']}"
        )
    print("Total alerts:", len(alerts))
    print("Alert report saved:", ALERT_REPORT_FILE)
    return result


if __name__ == "__main__":
    generate_alerts()

