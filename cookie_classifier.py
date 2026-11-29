"""Modern cookie classification, tracker attribution, and security flag auditor."""

from datetime import datetime, timezone


# (pattern, category, vendor, purpose)
NAME_SIGNATURES = [
    # Consent & Essential CMP state
    ("optanonconsent", "Potentially Essential", "OneTrust", "Stores user cookie consent preferences"),
    ("optanonalertboxclosed", "Potentially Essential", "OneTrust", "Records whether the consent banner was dismissed"),
    ("cookieconsent", "Potentially Essential", "Cookiebot / CMP", "Stores user consent state"),
    ("euconsent-v2", "Potentially Essential", "IAB TCF v2", "Stores IAB Transparency & Consent string"),
    ("cmplz_", "Potentially Essential", "Complianz", "Stores cookie consent preferences"),
    ("cookieyes-consent", "Potentially Essential", "CookieYes", "Stores consent status"),
    ("_iub_cs", "Potentially Essential", "iubenda", "Stores cookie consent preferences"),
    ("didomi_token", "Potentially Essential", "Didomi", "Stores user consent choices"),
    ("uc_settings", "Potentially Essential", "Usercentrics", "Stores consent preferences"),
    ("csrftoken", "Security / Bot Management", "CSRF Protection", "Protects forms against cross-site request forgery"),
    ("csrf", "Security / Bot Management", "CSRF Protection", "Anti-CSRF security token"),
    ("xsrf", "Security / Bot Management", "XSRF Protection", "Anti-XSRF security token"),
    ("__cf_bm", "Security / Bot Management", "Cloudflare", "Bot management and traffic filtering"),
    ("cf_clearance", "Security / Bot Management", "Cloudflare", "Security challenge verification token"),
    ("_cfuvid", "Security / Bot Management", "Cloudflare", "Rate limiting and bot mitigation identifier"),
    ("ak_bmsc", "Security / Bot Management", "Akamai", "Bot Manager session protection"),
    ("bm_sz", "Security / Bot Management", "Akamai", "Bot Manager telemetry"),
    ("_abck", "Security / Bot Management", "Akamai", "Bot mitigation verification"),
    ("datadome", "Security / Bot Management", "DataDome", "Automated bot protection"),
    ("incap_ses", "Security / Bot Management", "Imperva", "WAF session stickiness"),
    ("visid_incap", "Security / Bot Management", "Imperva", "WAF visitor security ID"),
    ("awsalb", "Potentially Essential", "AWS ALB", "Load balancer sticky session routing"),
    # Analytics
    ("_ga_", "Analytics", "Google Analytics 4", "Maintains GA4 session state and user metrics"),
    ("_ga", "Analytics", "Google Analytics", "Distinguishes unique users across sessions"),
    ("_gid", "Analytics", "Google Analytics", "Distinguishes users for 24-hour analytics window"),
    ("_gat", "Analytics", "Google Analytics", "Throttles analytics request rate"),
    ("_hj", "Analytics", "Hotjar", "Behavior analytics and heatmap session tracking"),
    ("_clck", "Analytics", "Microsoft Clarity", "Persists Clarity User ID across visits"),
    ("_clsk", "Analytics", "Microsoft Clarity", "Connects page views into a session recording"),
    ("clck", "Analytics", "Microsoft Clarity", "Session analytics identifier"),
    ("mixpanel", "Analytics", "Mixpanel", "Product usage analytics"),
    ("mp_", "Analytics", "Mixpanel", "Product usage analytics"),
    ("amplitude", "Analytics", "Amplitude", "Product analytics and user journey tracking"),
    ("amp_", "Analytics", "Amplitude", "Product analytics identifier"),
    ("matomo", "Analytics", "Matomo", "First/third-party web analytics"),
    ("_pk_id", "Analytics", "Matomo / Piwik", "Unique visitor analytics identifier"),
    ("_pk_ses", "Analytics", "Matomo / Piwik", "Short-lived session tracking"),
    ("ph_", "Analytics", "PostHog", "Product analytics and feature flag state"),
    ("ajs_", "Analytics", "Segment", "Customer data platform analytics ID"),
    ("fs_uid", "Analytics", "FullStory", "Session replay user identifier"),
    ("analyticssynchistory", "Analytics", "LinkedIn", "Syncs LinkedIn analytics across domains"),
    ("analytics", "Analytics", "Analytics", "Tracks site usage and traffic metrics"),
    # Advertising / Tracking
    ("_fbp", "Advertising / Tracking", "Meta Pixel", "Identifies browsers for Meta ad delivery and retargeting"),
    ("_fbc", "Advertising / Tracking", "Meta Pixel", "Stores last Meta ad click identifier"),
    ("fr", "Advertising / Tracking", "Meta / Facebook", "Encrypted ad targeting and measurement ID"),
    ("_gcl_au", "Advertising / Tracking", "Google Ads", "Conversion linker and ad attribution"),
    ("_gcl_aw", "Advertising / Tracking", "Google Ads", "Stores Google Ads click conversion info"),
    ("doubleclick", "Advertising / Tracking", "Google DoubleClick", "Cross-site ad targeting"),
    ("ide", "Advertising / Tracking", "Google DoubleClick", "Measures ad conversions and retargeting"),
    ("dsid", "Advertising / Tracking", "Google DoubleClick", "Identifies signed-in user for ad personalization"),
    ("test_cookie", "Advertising / Tracking", "Google DoubleClick", "Checks whether browser accepts third-party ad cookies"),
    ("muid", "Advertising / Tracking", "Microsoft Advertising", "Cross-domain user ID for Bing/Microsoft Ads"),
    ("_uetsid", "Advertising / Tracking", "Microsoft Advertising", "UET session tracking for Bing Ads"),
    ("_uetvid", "Advertising / Tracking", "Microsoft Advertising", "UET visitor tracking across sessions"),
    ("_ttp", "Advertising / Tracking", "TikTok Pixel", "Measures and improves TikTok ad campaigns"),
    ("_tt_enable_cookie", "Advertising / Tracking", "TikTok Pixel", "Tracks TikTok pixel consent/state"),
    ("_pin_unauth", "Advertising / Tracking", "Pinterest", "Tracks ad conversions when logged out"),
    ("li_fat_id", "Advertising / Tracking", "LinkedIn Ads", "Indirect member ID for LinkedIn conversion tracking"),
    ("bcookie", "Advertising / Tracking", "LinkedIn", "Browser ID for LinkedIn embeds and ads"),
    ("lidc", "Advertising / Tracking", "LinkedIn", "Data center routing and ad sync"),
    ("usermatchhistory", "Advertising / Tracking", "LinkedIn Ads", "Ad ID syncing for LinkedIn Marketing"),
    ("hubspotutk", "Advertising / Tracking", "HubSpot", "Tracks visitor identity across sessions for CRM/marketing"),
    ("__hstc", "Advertising / Tracking", "HubSpot", "Main HubSpot visitor tracking cookie"),
    ("__hssc", "Advertising / Tracking", "HubSpot", "Tracks HubSpot session count"),
    ("__hssrc", "Advertising / Tracking", "HubSpot", "Detects HubSpot session restart"),
    ("messagesutk", "Functional", "HubSpot Chat", "Identifies visitor in support chat widget"),
    ("tapad_", "Advertising / Tracking", "Tapad", "Cross-device ad identity graph sync"),
    ("krtbcookie", "Advertising / Tracking", "PubMatic", "Real-time bidding ad auction ID"),
    ("pugt", "Advertising / Tracking", "PubMatic", "Ad sync timestamp cookie"),
    ("cmid", "Advertising / Tracking", "Casale Media / Index Exchange", "Programmatic ad exchange user ID"),
    ("cmpro", "Advertising / Tracking", "Casale Media / Index Exchange", "Ad partner sync profile"),
    ("cmps", "Advertising / Tracking", "Casale Media / Index Exchange", "Ad partner sync status"),
    ("uuid2", "Advertising / Tracking", "Xandr / AppNexus", "Targeted advertising unique user ID"),
    ("anj", "Advertising / Tracking", "Xandr / AppNexus", "Ad exchange cookie sync status"),
    ("advertising", "Advertising / Tracking", "Ad Network", "Advertising and campaign attribution"),
    ("tracking", "Advertising / Tracking", "Tracker", "Cross-site behavioral tracking"),
    # Essential / Auth
    ("sessionid", "Potentially Essential", "Application Session", "Maintains authenticated user session"),
    ("session_id", "Potentially Essential", "Application Session", "Maintains authenticated user session"),
    ("phpsessid", "Potentially Essential", "PHP Session", "Server session identifier"),
    ("jsessionid", "Potentially Essential", "Java Session", "Server session identifier"),
    ("asp.net_sessionid", "Potentially Essential", "ASP.NET Session", "Server session identifier"),
    ("auth_token", "Potentially Essential", "Authentication", "User authentication credential"),
    ("access_token", "Potentially Essential", "Authentication", "API / OAuth access token"),
    ("refresh_token", "Potentially Essential", "Authentication", "Session refresh token"),
    # Functional
    ("language", "Functional", "Localization", "Stores user language selection"),
    ("locale", "Functional", "Localization", "Stores regional locale settings"),
    ("preferences", "Functional", "UI Preferences", "Stores non-tracking user preferences"),
    ("theme", "Functional", "UI Theme", "Stores dark/light mode preference"),
    ("timezone", "Functional", "Localization", "Stores user time zone"),
    ("currency", "Functional", "Commerce", "Stores selected display currency"),
]

TRACKER_DOMAINS = {
    "doubleclick.net": ("Advertising / Tracking", "Google DoubleClick"),
    "googlesyndication.com": ("Advertising / Tracking", "Google AdSense"),
    "googleadservices.com": ("Advertising / Tracking", "Google Ads"),
    "google-analytics.com": ("Analytics", "Google Analytics"),
    "facebook.com": ("Advertising / Tracking", "Meta / Facebook"),
    "connect.facebook.net": ("Advertising / Tracking", "Meta Pixel"),
    "ads.linkedin.com": ("Advertising / Tracking", "LinkedIn Ads"),
    "linkedin.com": ("Advertising / Tracking", "LinkedIn"),
    "casalemedia.com": ("Advertising / Tracking", "Index Exchange (Casale Media)"),
    "pubmatic.com": ("Advertising / Tracking", "PubMatic Ad Exchange"),
    "rubiconproject.com": ("Advertising / Tracking", "Magnite / Rubicon"),
    "openx.net": ("Advertising / Tracking", "OpenX Ad Exchange"),
    "criteo.com": ("Advertising / Tracking", "Criteo Retargeting"),
    "tapad.com": ("Advertising / Tracking", "Tapad Cross-Device Graph"),
    "eyeota.net": ("Advertising / Tracking", "Eyeota Audience Data"),
    "adnxs.com": ("Advertising / Tracking", "Xandr / AppNexus"),
    "demdex.net": ("Advertising / Tracking", "Adobe Audience Manager"),
    "omtrdc.net": ("Analytics", "Adobe Analytics"),
    "scorecardresearch.com": ("Analytics", "Comscore"),
    "quantserve.com": ("Advertising / Tracking", "Quantcast"),
    "hubspot.com": ("Advertising / Tracking", "HubSpot Marketing"),
    "hs-analytics.net": ("Analytics", "HubSpot Analytics"),
    "hs-banner.com": ("Functional", "HubSpot Banner"),
    "usemessages.com": ("Functional", "HubSpot Conversations"),
    "hotjar.com": ("Analytics", "Hotjar"),
    "clarity.ms": ("Analytics", "Microsoft Clarity"),
    "tiktok.com": ("Advertising / Tracking", "TikTok"),
    "bing.com": ("Advertising / Tracking", "Microsoft Advertising"),
    "taboola.com": ("Advertising / Tracking", "Taboola"),
    "outbrain.com": ("Advertising / Tracking", "Outbrain"),
}

MAX_GDPR_DAYS = 395  # ~13 months per CNIL / ePrivacy guidance


def _match_signature(cookie_name, domain=""):
    name = (cookie_name or "").lower().strip()
    dom = (domain or "").lower().lstrip(".")

    for pattern, category, vendor, purpose in NAME_SIGNATURES:
        if pattern == name or pattern in name:
            return category, vendor, purpose

    if dom:
        for tracker_dom, (category, vendor) in TRACKER_DOMAINS.items():
            if dom == tracker_dom or dom.endswith("." + tracker_dom):
                return category, vendor, f"Third-party cookie associated with {vendor} ({tracker_dom})"

    if any(tok in name for tok in ("sess", "auth", "token", "login")):
        return "Potentially Essential", "First-Party Auth/Session", "Likely manages session or authentication state"
    if any(tok in name for tok in ("ad", "pixel", "retarget", "campaign", "utm")):
        return "Advertising / Tracking", "Marketing / Attribution", "Likely used for campaign or ad attribution"
    if any(tok in name for tok in ("stat", "metric", "telemetry", "perf")):
        return "Analytics", "Telemetry", "Likely measures site performance or usage"

    return "Unknown - Requires Investigation", "Unidentified", "Purpose could not be automatically verified"


def classify_cookie(cookie_name, domain=""):
    """Classify a cookie into a privacy category using name and optional domain."""
    category, _, _ = _match_signature(cookie_name, domain)
    return category


def inspect_cookie_details(cookie, site_host=""):
    """Return enriched classification, vendor attribution, and security flag audit."""
    name = cookie.get("name", "")
    domain = cookie.get("domain", "")
    path = cookie.get("path", "/")
    secure = bool(cookie.get("secure", False))
    http_only = bool(cookie.get("httpOnly", False))
    same_site = cookie.get("sameSite") or "Unset"
    expires = cookie.get("expires", -1)
    partition_key = cookie.get("partitionKey")

    category, vendor, purpose = _match_signature(name, domain)

    clean_domain = domain.lstrip(".").lower()
    clean_host = (site_host or "").lower()
    if "type" in cookie:
        cookie_type = cookie["type"]
    elif clean_host and clean_domain:
        first_party = clean_domain == clean_host or clean_host.endswith("." + clean_domain)
        cookie_type = "First Party" if first_party else "Third Party"
    else:
        cookie_type = "Unknown"

    # Lifetime analysis
    days_remaining = None
    retention_status = "Session"
    if isinstance(expires, (int, float)) and expires > 0:
        now_ts = datetime.now(timezone.utc).timestamp()
        days_remaining = round((expires - now_ts) / 86400, 1)
        if days_remaining <= 0:
            retention_status = "Expired / Immediate"
        elif days_remaining <= 30:
            retention_status = "Short-term (<=30d)"
        elif days_remaining <= MAX_GDPR_DAYS:
            retention_status = "Compliant (<=13m)"
        else:
            retention_status = "Excessive (>13m)"

    # Security & RFC 6265bis flags audit
    security_issues = []
    if not secure:
        security_issues.append("Missing Secure flag (transmittable over HTTP)")
    if str(same_site).lower() == "none" and not secure:
        security_issues.append("SameSite=None requires Secure flag")
    if str(same_site).lower() in ("unset", "none", "") and cookie_type == "First Party":
        security_issues.append(f"Permissive SameSite ({same_site})")
    if category == "Potentially Essential" and any(
        tok in name.lower() for tok in ("sess", "auth", "token", "sid")
    ) and not http_only:
        security_issues.append("Auth/session cookie missing HttpOnly flag")
    if name.startswith("__Host-") and (domain.startswith(".") or path != "/" or not secure):
        security_issues.append("__Host- prefix violated (requires Secure, Path=/, no Domain)")
    if name.startswith("__Secure-") and not secure:
        security_issues.append("__Secure- prefix requires Secure flag")
    if cookie_type == "Third Party" and not partition_key:
        security_issues.append("Unpartitioned 3rd-party cookie (no CHIPS Partitioned attribute)")
    if retention_status == "Excessive (>13m)":
        security_issues.append(f"Lifetime ({days_remaining}d) exceeds 13-month ePrivacy/GDPR guideline")

    security_grade = (
        "A" if not security_issues
        else "B" if len(security_issues) == 1
        else "C" if len(security_issues) == 2
        else "D"
    )

    simplified = simplify_cookie_status(
        name=name,
        category=category,
        vendor=vendor,
        purpose=purpose,
        cookie_type=cookie_type,
        secure=secure,
        http_only=http_only,
        same_site=same_site,
        security_issues=security_issues,
    )

    return {
        "name": name,
        "domain": domain,
        "path": path,
        "type": cookie_type,
        "category": category,
        "vendor": vendor,
        "purpose": purpose,
        "secure": secure,
        "httpOnly": http_only,
        "sameSite": same_site,
        "partitioned": bool(partition_key),
        "expires": expires,
        "days_remaining": days_remaining,
        "retention_status": retention_status,
        "security_issues": security_issues,
        "security_grade": security_grade,
        **simplified,
    }


def simplify_cookie_status(
    name,
    category,
    vendor,
    purpose,
    cookie_type="First Party",
    secure=True,
    http_only=False,
    same_site="Lax",
    security_issues=None,
):
    """Translate technical cookie metadata into plain-English user guidance & attack risk."""
    issues = security_issues or []
    low_name = (name or "").lower()

    if category in ("Potentially Essential", "Security / Bot Management"):
        necessity = "Required"
    elif category == "Functional":
        necessity = "Optional (Functional)"
    elif category in ("Advertising / Tracking", "Analytics"):
        necessity = "Not Required (Reject)"
    else:
        necessity = "Unknown (Review)"

    attack_risks = []
    if not secure:
        attack_risks.append("Can be intercepted over unencrypted Wi-Fi/HTTP (MITM risk)")
    if category == "Potentially Essential" and any(t in low_name for t in ("sess", "auth", "token", "sid")) and not http_only:
        attack_risks.append("Readable by JavaScript — vulnerable to XSS session hijacking")
    if str(same_site).lower() in ("unset", "none", "") and cookie_type == "First Party" and category == "Potentially Essential":
        attack_risks.append("Permissive SameSite increases Cross-Site Request Forgery (CSRF) risk")
    if category == "Advertising / Tracking":
        attack_risks.append("Cross-site behavioral profiling / ad-network data sharing")

    if attack_risks and (category == "Advertising / Tracking" or len(issues) >= 2):
        threat_level = "Threatened"
    elif category == "Analytics" or issues or category == "Unknown - Requires Investigation":
        threat_level = "Caution"
    else:
        threat_level = "Safe"

    if necessity == "Required":
        plain_summary = f"Needed by the site ({vendor}): {purpose}."
    elif category == "Advertising / Tracking":
        plain_summary = f"Ad/tracking cookie from {vendor}. Safe to block or reject."
    elif category == "Analytics":
        plain_summary = f"Usage analytics cookie ({vendor}). Not required for the site to work."
    elif category == "Functional":
        plain_summary = f"Remembers your preferences ({purpose}). Optional."
    else:
        plain_summary = "Unverified cookie purpose. Reject unless you recognize this service."

    return {
        "necessity": necessity,
        "threat_level": threat_level,
        "plain_summary": plain_summary,
        "attack_risk": "; ".join(attack_risks) if attack_risks else "No immediate attack vector detected",
    }


def get_seed_knowledge():
    """Return baseline well-known cookies to seed the persistent Cookie Knowledge Base."""
    seeds = []
    for pattern, category, vendor, purpose in NAME_SIGNATURES:
        clean_name = pattern.rstrip("_")
        if category in ("Potentially Essential", "Security / Bot Management"):
            necessity = "Required"
            threat_level = "Safe"
            attack_risk = "Must stay Secure & HttpOnly for session/CSRF safety"
        elif category == "Advertising / Tracking":
            necessity = "Not Required (Reject)"
            threat_level = "Threatened"
            attack_risk = "Cross-site ad tracking & profiling"
        elif category == "Analytics":
            necessity = "Not Required (Reject)"
            threat_level = "Caution"
            attack_risk = "Tracks browsing behavior without necessity"
        else:
            necessity = "Optional (Functional)"
            threat_level = "Safe"
            attack_risk = "Low risk; stores UI preferences"

        seeds.append({
            "cookie_name": clean_name,
            "category": category,
            "vendor": vendor,
            "necessity": necessity,
            "threat_level": threat_level,
            "purpose": purpose,
            "attack_risk": attack_risk,
        })
    return seeds
