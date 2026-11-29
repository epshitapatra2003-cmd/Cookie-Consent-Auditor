import os
import json
import hashlib
from datetime import datetime
from urllib.parse import urlparse
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)
from xml.sax.saxutils import escape


# ==================================================
# 1. PROJECT AND CURRENT AUDIT DATA
# ==================================================

PROJECT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = PROJECT_DIR / "reports"
RESULTS_DIR = PROJECT_DIR / "consent_results"
SUMMARY_PATH = REPORTS_DIR / "audit_summary.json"
NECESSARY_FILE = RESULTS_DIR / "necessary.json"
ALL_FILE = RESULTS_DIR / "all.json"
CUSTOM_FILE = RESULTS_DIR / "custom.json"
RISK_REPORT_FILE = REPORTS_DIR / "risk_report.json"
ALERT_REPORT_FILE = REPORTS_DIR / "alerts.json"
OUTPUT = REPORTS_DIR / "Final_Cookie_Audit_Report.pdf"

REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def load_json(path):
    path = Path(path)
    if not path.is_absolute():
        path = PROJECT_DIR / path

    if not path.exists():
        print("[WARNING] Missing:", path)
        return []

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return data.get("cookies", data.get("results", []))
        return []
    except Exception as error:
        print("[ERROR]", path, error)
        return []


try:
    AUDIT_SUMMARY = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    if not isinstance(AUDIT_SUMMARY, dict):
        AUDIT_SUMMARY = {}
except (OSError, json.JSONDecodeError):
    AUDIT_SUMMARY = {}

URL = AUDIT_SUMMARY.get("website", "")
DOMAIN = urlparse(URL).hostname or "Unknown"
WEBSITE_NAME = DOMAIN if DOMAIN != "Unknown" else (URL or "Audited website")
CONSENT_INFO = AUDIT_SUMMARY.get("consent", {})
CMP = CONSENT_INFO.get("platform", "Unknown")
DASHBOARD_INFO = AUDIT_SUMMARY.get("dashboard", {})
if DASHBOARD_INFO.get("status") == "complete":
    DASHBOARD_RECORDS = str(DASHBOARD_INFO.get("total_cookie_records", 0))
    DASHBOARD_WEBSITES = str(DASHBOARD_INFO.get("unique_websites", 0))
else:
    DASHBOARD_RECORDS = "Unavailable"
    DASHBOARD_WEBSITES = "Unavailable"

MONITOR_INFO = AUDIT_SUMMARY.get("cookie_monitor", {})
MONITOR_SITES = MONITOR_INFO.get("websites", [])
MONITORED_SITE = next(
    (site for site in MONITOR_SITES if site.get("website") == DOMAIN),
    {},
)
if MONITORED_SITE.get("status") == "complete":
    NEW_COOKIE_COUNT = str(len(MONITORED_SITE.get("added", [])))
    REMOVED_COOKIE_COUNT = str(len(MONITORED_SITE.get("removed", [])))
elif MONITORED_SITE.get("status") == "insufficient_history":
    NEW_COOKIE_COUNT = "Insufficient history"
    REMOVED_COOKIE_COUNT = "Insufficient history"
else:
    NEW_COOKIE_COUNT = "Unavailable"
    REMOVED_COOKIE_COUNT = "Unavailable"
OUTPUT = REPORTS_DIR / "Final_Cookie_Audit_Report.pdf"

experiment_results = AUDIT_SUMMARY.get("experiments", [])
successful_choices = {
    result.get("choice")
    for result in experiment_results
    if result.get("button_clicked") and result.get("saved_file")
}
comparison_available = {"necessary", "all"}.issubset(successful_choices)

if AUDIT_SUMMARY:
    necessary = load_json(NECESSARY_FILE) if comparison_available else []
    comparison_all = load_json(ALL_FILE) if comparison_available else []
    all_cookies = (
        comparison_all
        if comparison_available
        else AUDIT_SUMMARY.get("cookies", [])
    )
    custom = load_json(CUSTOM_FILE) if "custom" in successful_choices else []

    risk_info = AUDIT_SUMMARY.get("risk_analysis", {})
    alert_info = AUDIT_SUMMARY.get("alerts", {})
    risks = risk_info.get("findings", []) if risk_info.get("status") == "complete" else []
    alerts = alert_info.get("alerts", []) if alert_info.get("status") == "complete" else []
else:
    necessary = load_json(NECESSARY_FILE)
    all_cookies = load_json(ALL_FILE)
    comparison_all = all_cookies
    custom = load_json(CUSTOM_FILE)
    comparison_available = NECESSARY_FILE.exists() and ALL_FILE.exists()
    risks = load_json(RISK_REPORT_FILE)
    alerts = load_json(ALERT_REPORT_FILE)
# 3. HELPER FUNCTIONS
# ==================================================

def cookie_id(cookie):

    return (
        cookie.get("name", "Unknown"),
        cookie.get("domain", "Unknown"),
        cookie.get("path", "/")
    )


def party(domain):

    cookie_domain = str(domain).lstrip(".").lower()
    host = str(DOMAIN).lstrip(".").lower()

    if cookie_domain and host and (
        host == cookie_domain or host.endswith("." + cookie_domain)
    ):
        return "First Party"

    return "Third Party"


def yes_no(value):

    return "Yes" if value else "No"


def expiry(value):

    if not value or value == 0:
        return "Session"

    try:

        return datetime.fromtimestamp(
            float(value)
        ).strftime("%Y-%m-%d")

    except (ValueError, TypeError, OSError):

        return "Unknown"


def safe(value):

    return escape(
        str(value if value is not None else "Unknown")
    )


# ==================================================
# 4. NORMALIZE RISK AND ALERT RECORDS
# ==================================================

def normalize_risk(record):

    return {
        "name": record.get(
            "name", record.get("cookie", "Unknown")
        ),
        "domain": record.get("domain", "Unknown"),
        "category": record.get("category", "Unknown"),
        "priority": record.get("priority", "REVIEW"),
        "reason": record.get(
            "reason",
            record.get("message", "Requires investigation")
        )
    }


def normalize_alert(record):

    return {
        "name": record.get(
            "cookie", record.get("name", "Unknown")
        ),
        "domain": record.get("domain", "Unknown"),
        "category": record.get("category", "Unknown"),
        "priority": record.get("priority", "REVIEW"),
        "message": record.get(
            "message",
            record.get("reason", "Investigation required")
        )
    }


risks = [normalize_risk(r) for r in risks]

alerts = [normalize_alert(a) for a in alerts]

high_risks = [
    r for r in risks
    if r["priority"] == "HIGH"
]

review_risks = [
    r for r in risks
    if r["priority"] == "REVIEW"
]


# ==================================================
# 5. COOKIE STATISTICS
# ==================================================

first_party = sum(
    1 for c in all_cookies
    if party(c.get("domain", "")) == "First Party"
)

third_party = len(all_cookies) - first_party

necessary_set = {
    cookie_id(c) for c in necessary
}

all_set = {
    cookie_id(c) for c in comparison_all
}

custom_set = {
    cookie_id(c) for c in custom
}

additional = all_set - necessary_set

removed = necessary_set - all_set

common = necessary_set & all_set


# ==================================================
# 6. PDF STYLES
# ==================================================

styles = getSampleStyleSheet()

styles.add(
    ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontSize=16,
        leading=20,
        alignment=1,
        textColor=colors.HexColor("#17365D"),
        spaceAfter=8
    )
)

styles.add(
    ParagraphStyle(
        name="ReportHeading",
        parent=styles["Heading2"],
        fontSize=10,
        leading=13,
        textColor=colors.HexColor("#17365D"),
        spaceBefore=9,
        spaceAfter=5
    )
)

styles.add(
    ParagraphStyle(
        name="ReportBody",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11
    )
)

styles.add(
    ParagraphStyle(
        name="ReportSmallText",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#222222")
    )
)

styles.add(
    ParagraphStyle(
        name="ReportTableHeader",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#17365D"),
        fontName="Helvetica-Bold"
    )
)

styles.add(
    ParagraphStyle(
        name="ReportWarning",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        borderColor=colors.orange,
        borderWidth=0.5,
        borderPadding=6,
        backColor=colors.HexColor("#FFF5E5")
    )
)


# ==================================================
# 7. TABLE GENERATOR
# ==================================================

def create_table(rows, widths):

    data = []

    for index, row in enumerate(rows):

        if index == 0:

            data.append([
                Paragraph(
                    safe(value),
                    styles["ReportTableHeader"]
                )
                for value in row
            ])

        else:

            data.append([
                Paragraph(
                    safe(value),
                    styles["ReportSmallText"]
                )
                for value in row
            ])

    table = Table(
        data,
        colWidths=widths,
        repeatRows=1,
        hAlign="LEFT"
    )

    table.setStyle(
        TableStyle([

            # LIGHT BLUE HEADER
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#DCEAF7")
            ),

            # DARK NAVY HEADER TEXT
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.HexColor("#17365D")
            ),

            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),

            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [
                    colors.white,
                    colors.HexColor("#F2F6FA")
                ]
            ),

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("LEFTPADDING", (0, 0), (-1, -1), 5),

            ("RIGHTPADDING", (0, 0), (-1, -1), 5),

            ("TOPPADDING", (0, 0), (-1, -1), 5),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),

        ])
    )

    return table


# ==================================================
# 8. REPORT BUILDER
# ==================================================

story = []


def heading(title):

    story.append(
        Paragraph(
            safe(title),
            styles["ReportHeading"]
        )
    )


def text_line(text):

    story.append(
        Paragraph(
            safe(text),
            styles["ReportBody"]
        )
    )


# ==================================================
# 9. WEBSITE INFORMATION
# ==================================================

story.append(
    Paragraph(
        "COOKIE CONSENT & RISK ASSESSMENT REPORT",
        styles["ReportTitle"]
    )
)

heading("1. WEBSITE & COOKIE EXAMINATION DETAILS")

website = [

    ["Parameter", "Examined Information"],

    ["Website Name", WEBSITE_NAME],

    ["Website URL", URL],

    ["Domain", DOMAIN],

    ["Consent Management Platform", CMP],

    ["Consent Banner Detected", yes_no(CONSENT_INFO.get("banner_present")) if AUDIT_SUMMARY else "Unknown"],

    ["Total Cookies Detected", str(len(all_cookies))],

    ["Audit Date", AUDIT_SUMMARY.get("scan_time", datetime.now().strftime("%d-%m-%Y %H:%M"))],

    [
        "Audit Scope",
        "Cookie inventory, CMP and banner detection, consent diagnostics, security attributes, and risk review when experiment data is available"
    ]

]

story.append(
    create_table(
        website,
        [65*mm, 103*mm]
    )
)


# ==================================================
# 10. AUDIT SUMMARY
# ==================================================

heading("2. AUDIT SUMMARY")

summary = [

    ["Parameter", "Result"],

    ["Total Cookies", str(len(all_cookies))],

    ["First Party", str(first_party)],

    ["Third Party", str(third_party)],

    ["Database Cookie Records", DASHBOARD_RECORDS],

    ["Websites in Database", DASHBOARD_WEBSITES],

    ["New Cookies Since Previous Scan", NEW_COOKIE_COUNT],

    ["Removed Cookies Since Previous Scan", REMOVED_COOKIE_COUNT],

    ["Necessary Only", str(len(necessary)) if comparison_available else "Not run"],

    ["Allow All", str(len(comparison_all)) if comparison_available else "Not run"],

    ["Custom Selection", str(len(custom)) if "custom" in successful_choices else "Not run"],

    ["High Priority", str(len(high_risks))],

    ["Requires Review", str(len(review_risks))],

    ["Total Alerts", str(len(alerts))]

]

story.append(
    create_table(
        summary,
        [85*mm, 83*mm]
    )
)


# ==================================================
# 11. MAIN PROBLEMS
# ==================================================

heading("3. MAIN PROBLEMS IDENTIFIED")

problems = [[
    "Problem",
    "Evidence / Cookie Names",
    "Potential Threat"
]]

if third_party:

    problems.append([
        "Third Party Cookies",
        f"{third_party} third-party cookies",
        "Potential cross-site tracking or external data sharing"
    ])


analytics = [
    r for r in risks
    if "analytics" in r["category"].lower()
]

advertising = [
    r for r in risks
    if any(
        word in r["category"].lower()
        for word in ["advertising", "tracking"]
    )
]

unknown = [
    r for r in risks
    if "unknown" in r["category"].lower()
]


if analytics:

    problems.append([
        "Analytics Cookies",
        ", ".join(r["name"] for r in analytics),
        "Potential usage tracking and measurement"
    ])


if advertising:

    problems.append([
        "Advertising / Tracking",
        ", ".join(r["name"] for r in advertising),
        "Potential profiling and advertising tracking"
    ])


if unknown:

    problems.append([
        "Unknown Cookie Purpose",
        ", ".join(r["name"] for r in unknown),
        "Purpose and necessity require investigation"
    ])


if MONITORED_SITE.get("status") == "complete":
    if MONITORED_SITE.get("added"):
        problems.append([
            "New Cookies Since Previous Scan",
            ", ".join(cookie["name"] for cookie in MONITORED_SITE["added"]),
            "Review whether the change was expected"
        ])
    if MONITORED_SITE.get("removed"):
        problems.append([
            "Removed Cookies Since Previous Scan",
            ", ".join(cookie["name"] for cookie in MONITORED_SITE["removed"]),
            "Confirm the change reflects intended site behavior"
        ])

problems.append([
    "Consent Verification",
    "Accept All / Reject All",
    "Controls not independently verified"
])


story.append(
    create_table(
        problems,
        [38*mm, 65*mm, 65*mm]
    )
)


# ==================================================
# 12. RISKY COOKIE REGISTER
# ==================================================

heading("4. RISKY / FLAGGED COOKIE REGISTER")

risky = [[
    "Cookie Name",
    "Domain",
    "Category",
    "Priority",
    "Reason"
]]

for r in risks:

    if r["priority"] not in ["HIGH", "REVIEW"]:
        continue

    risky.append([

        r["name"],

        r["domain"],

        r["category"],

        r["priority"],

        r["reason"]

    ])


if len(risky) == 1:

    risky.append([
        "None", "-", "-", "-", "No flagged records"
    ])


story.append(
    create_table(
        risky,
        [30*mm, 35*mm, 35*mm, 22*mm, 44*mm]
    )
)


# ==================================================
# 13. SECURITY ATTRIBUTE REVIEW
# ==================================================

heading("5. COOKIE SECURITY ATTRIBUTE REVIEW")

security = [[
    "Cookie Name",
    "Domain",
    "Secure",
    "HttpOnly",
    "SameSite",
    "Expiry"
]]

for c in all_cookies:

    security.append([

        c.get("name", "Unknown"),

        c.get("domain", "Unknown"),

        yes_no(c.get("secure")),

        yes_no(c.get("httpOnly")),

        c.get("sameSite") or "None",

        expiry(c.get("expires"))

    ])


story.append(
    create_table(
        security,
        [35*mm, 43*mm, 20*mm, 22*mm, 23*mm, 25*mm]
    )
)


# ==================================================
# 14. CONSENT STATE COMPARISON
# ==================================================

heading("6. CONSENT STATE COMPARISON")

comparison = [[
    "Cookie Name",
    "Domain",
    "Necessary",
    "Allow All",
    "Custom"
]]

if comparison_available:
    all_identities = necessary_set | all_set | custom_set

    for name, domain, path in sorted(all_identities):
        key = (name, domain, path)
        comparison.append([
            name,
            domain,
            yes_no(key in necessary_set),
            yes_no(key in all_set),
            yes_no(key in custom_set)
        ])
else:
    comparison.append(["Not run", "-", "Not run", "Not run", "Not run"])

story.append(
    create_table(
        comparison,
        [42*mm, 48*mm, 25*mm, 25*mm, 28*mm]
    )
)


# ==================================================
# 15. DIFFERENTIAL ANALYSIS
# ==================================================

heading("7. DIFFERENTIAL COOKIE ANALYSIS")

differential = [[
    "Cookie Name",
    "Domain",
    "Observation"
]]

if comparison_available:
    for name, domain, path in sorted(additional):
        differential.append([
            name,
            domain,
            "Present in Allow All, absent in Necessary Only"
        ])

    for name, domain, path in sorted(removed):
        differential.append([
            name,
            domain,
            "Present in Necessary Only, absent in Allow All"
        ])

    if len(differential) == 1:
        differential.append(["None", "-", "No differences detected"])
else:
    differential.append(["Not run", "-", "Consent experiments were not completed"])


story.append(
    create_table(
        differential,
        [45*mm, 55*mm, 68*mm]
    )
)


# ==================================================
# 16. AUTOMATED ALERT REGISTER
# ==================================================

heading("8. AUTOMATED ALERT REGISTER")

alert_table = [[
    "Cookie Name",
    "Domain",
    "Category",
    "Priority",
    "Alert"
]]

for a in alerts:

    alert_table.append([

        a["name"],

        a["domain"],

        a["category"],

        a["priority"],

        a["message"]

    ])


if len(alert_table) == 1:

    alert_table.append([
        "None", "-", "-", "-", "No alerts generated"
    ])


story.append(
    create_table(
        alert_table,
        [30*mm, 34*mm, 34*mm, 22*mm, 48*mm]
    )
)


# ==================================================
# 17. OVERALL THREAT ASSESSMENT
# ==================================================

heading("9. OVERALL THREAT ASSESSMENT")

if comparison_available:
    assessment_text = (
        f"The necessary-only versus allow-all comparison found "
        f"{len(additional)} additional cookie records, with "
        f"{len(high_risks)} HIGH-priority findings and "
        f"{len(review_risks)} items requiring review."
    )
else:
    assessment_text = (
        f"The inventory recorded {third_party} third-party cookies, "
        "but consent-choice comparison was not completed. "
        "Optional-cookie behavior therefore remains unassessed."
    )

story.append(
    Paragraph(
        "<b>Assessment:</b> " + safe(assessment_text),
        styles["ReportWarning"]
    )
)


# 18. RECOMMENDED ACTIONS
# ==================================================

heading("10. RECOMMENDED ACTIONS")

actions = [

    "1. Verify whether optional cookies are created before consent.",

    "2. Test Reject All and verify whether optional cookies remain blocked.",

    "3. Investigate cookies classified as Unknown.",

    "4. Verify third-party cookie providers and purposes.",

    "5. Review Secure, HttpOnly and SameSite configurations.",

    "6. Preserve browser evidence, screenshots and JSON records."

]

for action in actions:

    text_line(action)


# ==================================================
# 19. FINAL CONCLUSION
# ==================================================

heading("11. FINAL CONCLUSION")

banner_result = (
    "was detected"
    if CONSENT_INFO.get("banner_present")
    else "was not detected"
)
if not AUDIT_SUMMARY:
    banner_result = "was not assessed"

if comparison_available:
    comparison_conclusion = (
        f"The consent comparison found {len(additional)} cookies in the "
        "allow-all snapshot that were absent from the necessary-only snapshot."
    )
else:
    comparison_conclusion = (
        "Consent-choice behavior was not compared because both fresh "
        "necessary-only and allow-all snapshots were not available."
    )

if MONITORED_SITE.get("status") == "complete":
    monitor_conclusion = (
        f"Cookie monitoring found {len(MONITORED_SITE.get('added', []))} new "
        f"and {len(MONITORED_SITE.get('removed', []))} removed cookies since "
        "the previous successful scan."
    )
elif MONITORED_SITE.get("status") == "insufficient_history":
    monitor_conclusion = (
        "Only one successful scan is available; another scan is needed "
        "to establish cookie changes."
    )
else:
    monitor_conclusion = "Cookie change monitoring was unavailable."

text_line(
    f"The scan detected {len(all_cookies)} cookies, including "
    f"{third_party} classified as third party. The detected CMP was "
    f"{CMP}; a consent banner {banner_result}. {comparison_conclusion} "
    f"Risk analysis recorded {len(high_risks)} HIGH-priority and "
    f"{len(review_risks)} review findings. {monitor_conclusion} "
    "These automated results are "
    "investigation priorities, not confirmed vulnerabilities or legal findings."
)


# ==================================================
# 20. EVIDENCE REFERENCE
# ==================================================

heading("12. EVIDENCE REFERENCE")

evidence_paths = []
if not AUDIT_SUMMARY:
    evidence_paths = [
        NECESSARY_FILE, ALL_FILE, CUSTOM_FILE,
        RISK_REPORT_FILE, ALERT_REPORT_FILE,
    ]
else:
    if comparison_available:
        evidence_paths.extend([NECESSARY_FILE, ALL_FILE])
    if "custom" in successful_choices:
        evidence_paths.append(CUSTOM_FILE)
    if AUDIT_SUMMARY.get("risk_analysis", {}).get("status") == "complete":
        evidence_paths.append(RISK_REPORT_FILE)
    if AUDIT_SUMMARY.get("alerts", {}).get("status") == "complete":
        evidence_paths.append(ALERT_REPORT_FILE)
    database_path = Path(DASHBOARD_INFO.get("database", ""))
    if database_path.is_file():
        evidence_paths.append(database_path)

for evidence_path in evidence_paths:
    if evidence_path.exists():
        with evidence_path.open("rb") as file:
            digest = hashlib.sha256(file.read()).hexdigest()
        text_line(f"{evidence_path.name} SHA-256: {digest}")


text_line(
    "Cookie values and authentication tokens are excluded "
    "from this report."
)

text_line(
    "HIGH and REVIEW are automated investigation priorities, "
    "not confirmed vulnerabilities or legal findings."
)


# ==================================================
# 21. GENERATE PDF
# ==================================================

def footer(canvas, doc):

    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.grey)
    canvas.drawString(
        14*mm,
        7*mm,
        "Cookie Consent & Risk Assessment Report"
    )
    canvas.drawRightString(
        A4[0] - 14*mm,
        7*mm,
        f"Page {doc.page}"
    )
    canvas.restoreState()


def generate_pdf_report(output_path=None):
    """Build the current audit report and return the generated PDF path."""
    output = Path(output_path) if output_path else OUTPUT
    if not output.is_absolute():
        output = PROJECT_DIR / output
    output.parent.mkdir(parents=True, exist_ok=True)

    document = SimpleDocTemplate(
        str(output),
        pagesize=A4,
        rightMargin=14*mm,
        leftMargin=14*mm,
        topMargin=12*mm,
        bottomMargin=12*mm,
    )
    document.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer,
    )

    print("\n======================================")
    print("COOKIE AUDIT REPORT GENERATED")
    print("======================================")
    print("Website:", WEBSITE_NAME)
    print("Domain:", DOMAIN)
    print("Total Cookies:", len(all_cookies))
    print("First Party:", first_party)
    print("Third Party:", third_party)
    print("High Priority:", len(high_risks))
    print("Requires Review:", len(review_risks))
    print("Total Alerts:", len(alerts))
    print("PDF:", output)
    print("======================================")
    return str(output)


if __name__ == "__main__":
    generate_pdf_report()
