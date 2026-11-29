"""Modern privacy compliance scoring (GDPR, CCPA/CPRA, DPDPA) & dark-pattern detector."""

from urllib.parse import urlparse
from cookie_classifier import inspect_cookie_details


def _letter_grade(score):
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 78:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def analyze_compliance(
    cookies,
    consent=None,
    experiments=None,
    storage_findings=None,
    website="",
):
    """Evaluate cookies, consent UI, dark patterns, and security posture."""
    consent = consent or {}
    experiments = experiments or []
    storage_findings = storage_findings or {}
    site_host = urlparse(website).hostname or ""

    enriched_cookies = [inspect_cookie_details(cookie, site_host) for cookie in (cookies or [])]

    # Breakdown counts
    category_counts = {}
    party_counts = {"First Party": 0, "Third Party": 0, "Unknown": 0}
    security_issue_cookies = []
    pre_consent_trackers = []
    excessive_lifetime_cookies = []
    unpartitioned_third_party = []

    for item in enriched_cookies:
        cat = item["category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1
        party_counts[item["type"]] = party_counts.get(item["type"], 0) + 1

        if item["security_issues"]:
            security_issue_cookies.append({
                "name": item["name"],
                "domain": item["domain"],
                "issues": item["security_issues"],
                "grade": item["security_grade"],
            })
        if cat in ("Advertising / Tracking", "Analytics"):
            pre_consent_trackers.append(item["name"])
        if item["retention_status"] == "Excessive (>13m)":
            excessive_lifetime_cookies.append({
                "name": item["name"],
                "domain": item["domain"],
                "days": item["days_remaining"],
            })
        if item["type"] == "Third Party" and not item["partitioned"]:
            unpartitioned_third_party.append(item["name"])

    # Dark pattern checks
    dark_patterns = []
    controls = consent.get("controls") or {}
    accept_labels = controls.get("accept") or []
    reject_labels = controls.get("reject") or []
    manage_labels = controls.get("manage_preferences") or []
    banner_present = bool(consent.get("banner_present"))
    dark_signals = consent.get("dark_pattern_signals") or {}

    if pre_consent_trackers:
        dark_patterns.append({
            "id": "pre_consent_tracking",
            "severity": "HIGH",
            "title": "Pre-Consent Tracking Detected",
            "regulation": "GDPR Art. 6 / ePrivacy Art. 5(3)",
            "detail": (
                f"{len(pre_consent_trackers)} analytics or advertising cookies "
                f"were set on initial load before consent ({', '.join(pre_consent_trackers[:5])})."
            ),
        })

    if banner_present and accept_labels and not reject_labels:
        dark_patterns.append({
            "id": "missing_reject_button",
            "severity": "HIGH",
            "title": "Asymmetric Choice — No First-Layer Reject Option",
            "regulation": "GDPR / EDPB Cookie Banner Taskforce",
            "detail": (
                "An Accept button is visible on the banner, but no equally accessible "
                "Reject / Necessary-Only button was detected on the first layer."
            ),
        })

    if dark_signals.get("prominence_asymmetry"):
        dark_patterns.append({
            "id": "visual_asymmetry",
            "severity": "MEDIUM",
            "title": "Visual Prominence Asymmetry",
            "regulation": "EDPB Dark Patterns Guidelines",
            "detail": dark_signals["prominence_asymmetry"],
        })

    if dark_signals.get("confirmshaming_detected"):
        dark_patterns.append({
            "id": "confirmshaming",
            "severity": "MEDIUM",
            "title": "Nudge / Confirmshaming Wording",
            "regulation": "FTC / EU DSA Art. 25",
            "detail": dark_signals["confirmshaming_detected"],
        })

    if not banner_present and (
        category_counts.get("Advertising / Tracking", 0) > 0
        or category_counts.get("Analytics", 0) > 0
    ):
        dark_patterns.append({
            "id": "missing_banner_with_trackers",
            "severity": "HIGH",
            "title": "Tracking Without Visible Consent Banner",
            "regulation": "GDPR / ePrivacy / DPDPA",
            "detail": "Non-essential tracking cookies are active without a detected consent notice.",
        })

    if excessive_lifetime_cookies:
        dark_patterns.append({
            "id": "excessive_retention",
            "severity": "MEDIUM",
            "title": "Excessive Cookie Retention (>13 Months)",
            "regulation": "CNIL / ePrivacy Guidance",
            "detail": f"{len(excessive_lifetime_cookies)} cookies persist longer than 395 days.",
        })

    # Experiment leak check (cookies still present after choosing necessary-only)
    consent_leaks = []
    nec_exp = next((e for e in experiments if e.get("choice") == "necessary"), None)
    all_exp = next((e for e in experiments if e.get("choice") == "all"), None)
    if nec_exp and nec_exp.get("button_clicked"):
        after_nec = nec_exp.get("cookie_count_after")
        before_nec = nec_exp.get("cookie_count_before")
        if after_nec is not None and before_nec is not None and after_nec > before_nec:
            consent_leaks.append(
                f"Cookie count increased ({before_nec} -> {after_nec}) even after rejecting non-essential cookies."
            )
    if nec_exp and all_exp and nec_exp.get("button_clicked") and all_exp.get("button_clicked"):
        if (nec_exp.get("cookie_count_after") or 0) >= (all_exp.get("cookie_count_after") or 0) > 0:
            consent_leaks.append(
                "Necessary-only choice set at least as many cookies as Allow All — consent enforcement may be broken."
            )

    # Modern Storage audit (localStorage / sessionStorage tracking keys)
    tracker_storage_keys = storage_findings.get("tracker_keys") or []
    if tracker_storage_keys:
        dark_patterns.append({
            "id": "storage_tracking",
            "severity": "MEDIUM",
            "title": "Non-Cookie Tracker Storage Detected",
            "regulation": "ePrivacy Art. 5(3) (Applies to localStorage)",
            "detail": f"Found {len(tracker_storage_keys)} tracking keys in Web Storage: {', '.join(tracker_storage_keys[:5])}.",
        })

    # Framework sub-scores (0-100)
    gdpr_score = 100
    if pre_consent_trackers:
        gdpr_score -= min(35, 12 + len(pre_consent_trackers) * 4)
    if banner_present and accept_labels and not reject_labels:
        gdpr_score -= 22
    if not banner_present and pre_consent_trackers:
        gdpr_score -= 20
    if excessive_lifetime_cookies:
        gdpr_score -= min(12, len(excessive_lifetime_cookies) * 3)
    if consent_leaks:
        gdpr_score -= 18
    gdpr_score = max(0, gdpr_score)

    ccpa_score = 100
    privacy_links = consent.get("privacy_links") or {}
    if not privacy_links.get("do_not_sell") and category_counts.get("Advertising / Tracking", 0) > 0:
        ccpa_score -= 25
    if not privacy_links.get("privacy_policy") and banner_present:
        ccpa_score -= 10
    if not reject_labels and category_counts.get("Advertising / Tracking", 0) > 0:
        ccpa_score -= 15
    ccpa_score = max(0, ccpa_score)

    dpdpa_score = 100
    if not banner_present and enriched_cookies:
        dpdpa_score -= 20
    if not manage_labels and not reject_labels and pre_consent_trackers:
        dpdpa_score -= 20
    if pre_consent_trackers:
        dpdpa_score -= 15
    dpdpa_score = max(0, dpdpa_score)

    # Security posture score (0-100)
    total = max(1, len(enriched_cookies))
    sec_penalty = (len(security_issue_cookies) / total) * 45
    security_score = max(0, round(100 - sec_penalty))

    overall_score = round(
        gdpr_score * 0.40 + ccpa_score * 0.20 + dpdpa_score * 0.15 + security_score * 0.25
    )

    recommendations = []
    if pre_consent_trackers:
        recommendations.append("Defer analytics and ad tags until the user explicitly grants consent (Consent Mode v2 / CMP gating).")
    if banner_present and accept_labels and not reject_labels:
        recommendations.append("Add an equally prominent 'Reject All' or 'Necessary Only' button directly on the first banner layer.")
    if security_issue_cookies:
        recommendations.append("Enforce Secure, HttpOnly (for session tokens), and explicit SameSite attributes on all first-party cookies.")
    if unpartitioned_third_party:
        recommendations.append("Migrate necessary third-party embeds to CHIPS (Partitioned cookies) ahead of third-party cookie restrictions.")
    if excessive_lifetime_cookies:
        recommendations.append("Cap non-essential cookie lifetimes at 13 months (395 days) or less.")
    if not recommendations:
        recommendations.append("Great privacy posture! Continue scheduled cookie drift monitoring.")

    return {
        "overall_score": overall_score,
        "grade": _letter_grade(overall_score),
        "frameworks": {
            "gdpr": gdpr_score,
            "ccpa_cpra": ccpa_score,
            "dpdpa": dpdpa_score,
            "security": security_score,
        },
        "summary": {
            "total_cookies": len(enriched_cookies),
            "first_party": party_counts.get("First Party", 0),
            "third_party": party_counts.get("Third Party", 0),
            "pre_consent_trackers": len(pre_consent_trackers),
            "security_issue_count": len(security_issue_cookies),
            "excessive_lifetime_count": len(excessive_lifetime_cookies),
            "unpartitioned_third_party_count": len(unpartitioned_third_party),
            "dark_pattern_count": len(dark_patterns),
        },
        "category_counts": category_counts,
        "dark_patterns": dark_patterns,
        "consent_leaks": consent_leaks,
        "security_issues": security_issue_cookies,
        "excessive_lifetime_cookies": excessive_lifetime_cookies,
        "storage_findings": storage_findings,
        "recommendations": recommendations,
        "enriched_cookies": enriched_cookies,
    }
