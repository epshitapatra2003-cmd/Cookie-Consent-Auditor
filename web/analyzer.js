/* Client-side Privacy Intelligence, HAR/JSON Parser, Cookie Linter & Compliance Scorer */
(function (global) {
  const MAX_GDPR_DAYS = 395;

  const NAME_SIGNATURES = [
    ["optanonconsent", "Potentially Essential", "OneTrust", "Stores user cookie consent preferences"],
    ["cookieconsent", "Potentially Essential", "Cookiebot / CMP", "Stores user consent state"],
    ["euconsent-v2", "Potentially Essential", "IAB TCF v2", "Stores IAB Transparency & Consent string"],
    ["cmplz_", "Potentially Essential", "Complianz", "Stores cookie consent preferences"],
    ["csrftoken", "Security / Bot Management", "CSRF Protection", "Anti-CSRF security token"],
    ["csrf", "Security / Bot Management", "CSRF Protection", "Anti-CSRF security token"],
    ["xsrf", "Security / Bot Management", "XSRF Protection", "Anti-XSRF security token"],
    ["__cf_bm", "Security / Bot Management", "Cloudflare", "Bot management & traffic filtering"],
    ["cf_clearance", "Security / Bot Management", "Cloudflare", "Security challenge token"],
    ["_cfuvid", "Security / Bot Management", "Cloudflare", "Rate limiting identifier"],
    ["_ga_", "Analytics", "Google Analytics 4", "GA4 session & engagement state"],
    ["_ga", "Analytics", "Google Analytics", "Unique visitor identifier"],
    ["_gid", "Analytics", "Google Analytics", "24h user distinction identifier"],
    ["_gat", "Analytics", "Google Analytics", "Request rate throttling"],
    ["_hj", "Analytics", "Hotjar", "Behavior analytics & session heatmaps"],
    ["_clck", "Analytics", "Microsoft Clarity", "Clarity user identifier"],
    ["_clsk", "Analytics", "Microsoft Clarity", "Session replay connector"],
    ["mixpanel", "Analytics", "Mixpanel", "Product usage analytics"],
    ["amplitude", "Analytics", "Amplitude", "Product journey analytics"],
    ["ph_", "Analytics", "PostHog", "Product analytics & feature flags"],
    ["analyticssynchistory", "Analytics", "LinkedIn", "Cross-domain analytics sync"],
    ["_fbp", "Advertising / Tracking", "Meta Pixel", "Ad delivery and retargeting browser ID"],
    ["_fbc", "Advertising / Tracking", "Meta Pixel", "Meta ad click attribution ID"],
    ["fr", "Advertising / Tracking", "Meta / Facebook", "Ad targeting & measurement ID"],
    ["_gcl_au", "Advertising / Tracking", "Google Ads", "Conversion linker & attribution"],
    ["ide", "Advertising / Tracking", "Google DoubleClick", "Ad conversion & retargeting"],
    ["muid", "Advertising / Tracking", "Microsoft Ads", "Cross-domain ad user ID"],
    ["_ttp", "Advertising / Tracking", "TikTok Pixel", "Ad campaign measurement"],
    ["li_fat_id", "Advertising / Tracking", "LinkedIn Ads", "Conversion tracking ID"],
    ["hubspotutk", "Advertising / Tracking", "HubSpot", "Marketing visitor tracking"],
    ["__hstc", "Advertising / Tracking", "HubSpot", "Main HubSpot tracking cookie"],
    ["cmid", "Advertising / Tracking", "Casale Media", "Programmatic ad exchange ID"],
    ["krtbcookie", "Advertising / Tracking", "PubMatic", "RTB ad auction ID"],
    ["tapad_", "Advertising / Tracking", "Tapad", "Cross-device ad identity sync"],
    ["sessionid", "Potentially Essential", "Application Session", "Authenticated user session"],
    ["session_id", "Potentially Essential", "Application Session", "Authenticated user session"],
    ["auth_token", "Potentially Essential", "Authentication", "User auth token"],
    ["language", "Functional", "Localization", "Stores language preference"],
    ["theme", "Functional", "UI Theme", "Stores dark/light theme preference"],
    ["currency", "Functional", "Commerce", "Stores currency preference"]
  ].filter(Array.isArray);

  const TRACKER_DOMAINS = {
    "doubleclick.net": ["Advertising / Tracking", "Google DoubleClick"],
    "google-analytics.com": ["Analytics", "Google Analytics"],
    "facebook.com": ["Advertising / Tracking", "Meta / Facebook"],
    "linkedin.com": ["Advertising / Tracking", "LinkedIn"],
    "ads.linkedin.com": ["Advertising / Tracking", "LinkedIn Ads"],
    "casalemedia.com": ["Advertising / Tracking", "Index Exchange (Casale)"],
    "pubmatic.com": ["Advertising / Tracking", "PubMatic"],
    "tapad.com": ["Advertising / Tracking", "Tapad"],
    "eyeota.net": ["Advertising / Tracking", "Eyeota"],
    "hubspot.com": ["Advertising / Tracking", "HubSpot"],
    "hotjar.com": ["Analytics", "Hotjar"],
    "clarity.ms": ["Analytics", "Microsoft Clarity"]
  };

  function matchSignature(name, domain) {
    const low = (name || "").toLowerCase().trim();
    const dom = (domain || "").toLowerCase().replace(/^\./, "");
    for (const [pat, cat, vendor, purpose] of NAME_SIGNATURES) {
      if (low === pat || low.includes(pat)) return { category: cat, vendor, purpose };
    }
    for (const [tDom, [cat, vendor]] of Object.entries(TRACKER_DOMAINS)) {
      if (dom === tDom || dom.endsWith("." + tDom)) {
        return { category: cat, vendor, purpose: `Third-party tracker on ${tDom}` };
      }
    }
    if (/sess|auth|token|login/.test(low)) {
      return { category: "Potentially Essential", vendor: "Session/Auth", purpose: "Likely manages login session" };
    }
    if (/ad|pixel|retarget|utm/.test(low)) {
      return { category: "Advertising / Tracking", vendor: "Marketing", purpose: "Campaign attribution or tracking" };
    }
    return { category: "Unknown - Requires Investigation", vendor: "Unidentified", purpose: "Purpose could not be automatically verified" };
  }

  function inspectCookieDetails(cookie, siteHost) {
    const name = cookie.name || "";
    const domain = cookie.domain || "";
    const path = cookie.path || "/";
    const secure = Boolean(cookie.secure);
    const httpOnly = Boolean(cookie.httpOnly);
    const sameSite = cookie.sameSite || "Unset";
    const expires = typeof cookie.expires === "number" ? cookie.expires : -1;
    const partitioned = Boolean(cookie.partitionKey || cookie.partitioned);

    const { category, vendor, purpose } = matchSignature(name, domain);
    const cleanDom = domain.replace(/^\./, "").toLowerCase();
    const cleanHost = (siteHost || "").toLowerCase();
    let type = cookie.type || "Unknown";
    if (!cookie.type && cleanHost && cleanDom) {
      type = cleanDom === cleanHost || cleanHost.endsWith("." + cleanDom) ? "First Party" : "Third Party";
    }

    let days_remaining = cookie.days_remaining ?? null;
    let retention_status = "Session";
    if (expires > 0) {
      days_remaining = Math.round(((expires - Date.now() / 1000) / 86400) * 10) / 10;
      if (days_remaining <= 0) retention_status = "Expired / Immediate";
      else if (days_remaining <= 30) retention_status = "Short-term (<=30d)";
      else if (days_remaining <= MAX_GDPR_DAYS) retention_status = "Compliant (<=13m)";
      else retention_status = "Excessive (>13m)";
    }

    const security_issues = [];
    if (!secure) security_issues.push("Missing Secure flag (transmittable over HTTP)");
    if (String(sameSite).toLowerCase() === "none" && !secure) security_issues.push("SameSite=None requires Secure flag");
    if (["unset", "none", ""].includes(String(sameSite).toLowerCase()) && type === "First Party") {
      security_issues.push(`Permissive SameSite (${sameSite})`);
    }
    if (category === "Potentially Essential" && /sess|auth|token|sid/i.test(name) && !httpOnly) {
      security_issues.push("Auth/session cookie missing HttpOnly flag");
    }
    if (name.startsWith("__Host-") && (domain.startsWith(".") || path !== "/" || !secure)) {
      security_issues.push("__Host- prefix violated (requires Secure, Path=/, no Domain)");
    }
    if (name.startsWith("__Secure-") && !secure) {
      security_issues.push("__Secure- prefix requires Secure flag");
    }
    if (type === "Third Party" && !partitioned) {
      security_issues.push("Unpartitioned 3rd-party cookie (no CHIPS Partitioned attribute)");
    }
    if (retention_status === "Excessive (>13m)") {
      security_issues.push(`Lifetime (${days_remaining}d) exceeds 13-month ePrivacy/GDPR guideline`);
    }

    const security_grade = security_issues.length === 0 ? "A" : security_issues.length === 1 ? "B" : security_issues.length === 2 ? "C" : "D";
    const lowName = name.toLowerCase();
    const necessity = ["Potentially Essential", "Security / Bot Management"].includes(category)
      ? "Required"
      : category === "Functional"
      ? "Optional (Functional)"
      : ["Advertising / Tracking", "Analytics"].includes(category)
      ? "Not Required (Reject)"
      : "Unknown (Review)";

    const attack_risks = [];
    if (!secure) attack_risks.push("Can be intercepted over unencrypted Wi-Fi/HTTP (MITM risk)");
    if (category === "Potentially Essential" && /sess|auth|token|sid/i.test(lowName) && !httpOnly) {
      attack_risks.push("Readable by JavaScript — vulnerable to XSS session hijacking");
    }
    if (["unset", "none", ""].includes(String(sameSite).toLowerCase()) && type === "First Party" && category === "Potentially Essential") {
      attack_risks.push("Permissive SameSite increases CSRF attack risk");
    }
    if (category === "Advertising / Tracking") attack_risks.push("Cross-site behavioral profiling / ad-network tracking");

    const threat_level = attack_risks.length && (category === "Advertising / Tracking" || security_issues.length >= 2)
      ? "Threatened"
      : category === "Analytics" || security_issues.length || category === "Unknown - Requires Investigation"
      ? "Caution"
      : "Safe";

    const plain_summary = necessity === "Required"
      ? `Needed by the site (${vendor}): ${purpose}.`
      : category === "Advertising / Tracking"
      ? `Ad/tracking cookie from ${vendor}. Safe to block or reject.`
      : category === "Analytics"
      ? `Usage analytics cookie (${vendor}). Not required for the site to work.`
      : category === "Functional"
      ? `Remembers your preferences (${purpose}). Optional.`
      : "Unverified cookie purpose. Reject unless you recognize this service.";

    return {
      ...cookie,
      name,
      domain,
      path,
      type,
      category,
      vendor,
      purpose,
      secure,
      httpOnly,
      sameSite,
      partitioned,
      expires,
      days_remaining,
      retention_status,
      security_issues,
      security_grade,
      necessity,
      threat_level,
      plain_summary,
      attack_risk: attack_risks.length ? attack_risks.join("; ") : "No immediate attack vector detected"
    };
  }

  function analyzeComplianceClient(cookies, consent = {}, website = "") {
    let siteHost = "";
    try { siteHost = website ? new URL(website.startsWith("http") ? website : "https://" + website).hostname : ""; } catch {}
    const enriched = (cookies || []).map((c) => inspectCookieDetails(c, siteHost));

    const category_counts = {};
    const party_counts = { "First Party": 0, "Third Party": 0, Unknown: 0 };
    const security_issues = [];
    const pre_consent_trackers = [];
    const excessive_lifetime_cookies = [];
    const unpartitioned = [];

    for (const item of enriched) {
      category_counts[item.category] = (category_counts[item.category] || 0) + 1;
      party_counts[item.type] = (party_counts[item.type] || 0) + 1;
      if (item.security_issues.length) {
        security_issues.push({ name: item.name, domain: item.domain, issues: item.security_issues, grade: item.security_grade });
      }
      if (["Advertising / Tracking", "Analytics"].includes(item.category)) pre_consent_trackers.push(item.name);
      if (item.retention_status === "Excessive (>13m)") {
        excessive_lifetime_cookies.push({ name: item.name, domain: item.domain, days: item.days_remaining });
      }
      if (item.type === "Third Party" && !item.partitioned) unpartitioned.push(item.name);
    }

    const dark_patterns = [];
    const controls = consent.controls || {};
    const acceptLabels = controls.accept || [];
    const rejectLabels = controls.reject || [];
    const bannerPresent = Boolean(consent.banner_present);

    if (pre_consent_trackers.length) {
      dark_patterns.push({
        id: "pre_consent_tracking",
        severity: "HIGH",
        title: "Pre-Consent Tracking Detected",
        regulation: "GDPR Art. 6 / ePrivacy Art. 5(3)",
        detail: `${pre_consent_trackers.length} analytics/advertising cookies fired before user consent (${pre_consent_trackers.slice(0, 4).join(", ")}).`
      });
    }
    if (bannerPresent && acceptLabels.length && !rejectLabels.length) {
      dark_patterns.push({
        id: "missing_reject_button",
        severity: "HIGH",
        title: "Asymmetric Choice — No First-Layer Reject Option",
        regulation: "GDPR / EDPB Cookie Banner Taskforce",
        detail: "Accept button is visible, but no equally accessible Reject / Necessary-Only option was found."
      });
    }
    if (!bannerPresent && pre_consent_trackers.length) {
      dark_patterns.push({
        id: "missing_banner_with_trackers",
        severity: "HIGH",
        title: "Tracking Without Visible Consent Banner",
        regulation: "GDPR / ePrivacy / DPDPA",
        detail: "Non-essential tracking cookies are active without a consent notice."
      });
    }
    if (excessive_lifetime_cookies.length) {
      dark_patterns.push({
        id: "excessive_retention",
        severity: "MEDIUM",
        title: "Excessive Cookie Retention (>13 Months)",
        regulation: "CNIL / ePrivacy Guidance",
        detail: `${excessive_lifetime_cookies.length} cookies persist longer than 395 days.`
      });
    }

    let gdpr = 100;
    if (pre_consent_trackers.length) gdpr -= Math.min(35, 12 + pre_consent_trackers.length * 4);
    if (bannerPresent && acceptLabels.length && !rejectLabels.length) gdpr -= 22;
    if (!bannerPresent && pre_consent_trackers.length) gdpr -= 20;
    if (excessive_lifetime_cookies.length) gdpr -= Math.min(12, excessive_lifetime_cookies.length * 3);
    gdpr = Math.max(0, gdpr);

    let ccpa = 100;
    const pl = consent.privacy_links || {};
    if (!pl.do_not_sell && (category_counts["Advertising / Tracking"] || 0) > 0) ccpa -= 25;
    if (!rejectLabels.length && (category_counts["Advertising / Tracking"] || 0) > 0) ccpa -= 15;
    ccpa = Math.max(0, ccpa);

    let dpdpa = 100;
    if (!bannerPresent && enriched.length) dpdpa -= 20;
    if (pre_consent_trackers.length) dpdpa -= 15;
    dpdpa = Math.max(0, dpdpa);

    const security = Math.max(0, Math.round(100 - (security_issues.length / Math.max(1, enriched.length)) * 45));
    const overall_score = Math.round(gdpr * 0.4 + ccpa * 0.2 + dpdpa * 0.15 + security * 0.25);
    const grade = overall_score >= 95 ? "A+" : overall_score >= 88 ? "A" : overall_score >= 78 ? "B" : overall_score >= 65 ? "C" : overall_score >= 50 ? "D" : "F";

    const recommendations = [];
    if (pre_consent_trackers.length) recommendations.push("Defer analytics and ad tags until explicit consent (Google Consent Mode v2 / CMP gating).");
    if (bannerPresent && acceptLabels.length && !rejectLabels.length) recommendations.push("Add an equally prominent 'Reject All' button directly on layer 1.");
    if (security_issues.length) recommendations.push("Enforce Secure, HttpOnly (for auth/session), and explicit SameSite attributes.");
    if (unpartitioned.length) recommendations.push("Adopt CHIPS Partitioned attribute for required third-party cookies.");
    if (excessive_lifetime_cookies.length) recommendations.push("Cap non-essential cookie lifetimes at <= 395 days.");
    if (!recommendations.length) recommendations.push("Strong privacy posture! Keep monitoring for cookie drift.");

    return {
      overall_score,
      grade,
      frameworks: { gdpr, ccpa_cpra: ccpa, dpdpa, security },
      summary: {
        total_cookies: enriched.length,
        first_party: party_counts["First Party"] || 0,
        third_party: party_counts["Third Party"] || 0,
        pre_consent_trackers: pre_consent_trackers.length,
        security_issue_count: security_issues.length,
        excessive_lifetime_count: excessive_lifetime_cookies.length,
        unpartitioned_third_party_count: unpartitioned.length,
        dark_pattern_count: dark_patterns.length
      },
      category_counts,
      dark_patterns,
      security_issues,
      recommendations,
      enriched_cookies: enriched
    };
  }

  function parseHarOrJsonClient(rawText) {
    const parsed = JSON.parse(rawText);
    if (Array.isArray(parsed)) {
      return { cookies: parsed, website: "imported-cookies.json", consent: {} };
    }
    if (parsed && Array.isArray(parsed.cookies)) {
      return { cookies: parsed.cookies, website: parsed.website || "imported-audit.json", consent: parsed.consent || {}, report: parsed };
    }
    if (parsed && parsed.log && Array.isArray(parsed.log.entries)) {
      const seen = new Set();
      const cookies = [];
      let website = "";
      for (const entry of parsed.log.entries) {
        const reqUrl = entry.request?.url || "";
        if (!website && reqUrl) website = reqUrl;
        let host = "";
        try { host = new URL(reqUrl).hostname; } catch {}
        for (const list of [entry.request?.cookies || [], entry.response?.cookies || []]) {
          for (const c of list) {
            const key = `${c.name}|${c.domain || host}|${c.path || "/"}`;
            if (c.name && !seen.has(key)) {
              seen.add(key);
              cookies.push({
                name: c.name,
                domain: c.domain || host,
                path: c.path || "/",
                secure: Boolean(c.secure),
                httpOnly: Boolean(c.httpOnly),
                sameSite: c.sameSite || "Unset",
                expires: -1
              });
            }
          }
        }
      }
      return { cookies, website: website || "imported-capture.har", consent: {} };
    }
    throw new Error("Unsupported file format. Upload a .har archive or cookie JSON array.");
  }

  const now = Date.now() / 1000;
  const DAY = 86400;

  const DEMO_PRESETS = {
    ecommerce: {
      website: "https://shop-demo.example.com/",
      scan_time: new Date().toISOString(),
      consent: {
        platform: "OneTrust",
        banner_present: true,
        controls: { accept: ["Accept All Cookies"], reject: [], manage_preferences: ["Cookie Settings"] },
        privacy_links: { privacy_policy: true, do_not_sell: false },
        storage_findings: { local_storage_count: 14, session_storage_count: 4, tracker_keys: ["_ga_session", "fbp_queue", "amplitude_unsent"] }
      },
      experiments: [
        { choice: "necessary", button_label: "Cookie Settings", button_clicked: false, cookie_count_before: 7, cookie_count_after: 7 },
        { choice: "all", button_label: "Accept All Cookies", button_clicked: true, cookie_count_before: 7, cookie_count_after: 12 }
      ],
      cookies: [
        { name: "session_id", domain: "shop-demo.example.com", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: -1 },
        { name: "_ga", domain: ".example.com", path: "/", secure: false, httpOnly: false, sameSite: "Unset", expires: now + 730 * DAY },
        { name: "_fbp", domain: ".example.com", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: now + 90 * DAY },
        { name: "IDE", domain: ".doubleclick.net", path: "/", secure: true, httpOnly: false, sameSite: "None", expires: now + 390 * DAY },
        { name: "KRTBCOOKIE_10", domain: ".pubmatic.com", path: "/", secure: true, httpOnly: false, sameSite: "None", expires: now + 90 * DAY },
        { name: "_hjSessionUser_91", domain: ".example.com", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: now + 365 * DAY },
        { name: "OptanonConsent", domain: ".example.com", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: now + 365 * DAY }
      ]
    },
    saas: {
      website: "https://cloud-saas.example.io/",
      scan_time: new Date().toISOString(),
      consent: {
        platform: "Cookiebot",
        banner_present: true,
        controls: { accept: ["Allow All"], reject: ["No thanks, I prefer less personalization"], manage_preferences: ["Customize"] },
        dark_pattern_signals: {
          prominence_asymmetry: "Accept button area (6200px²) is noticeably larger than Reject button area (1900px²).",
          confirmshaming_detected: "Manipulative phrasing detected on control: 'No thanks, I prefer less personalization'"
        },
        privacy_links: { privacy_policy: true, do_not_sell: true },
        storage_findings: { local_storage_count: 6, session_storage_count: 2, tracker_keys: ["mp_mixpanel_id"] }
      },
      experiments: [
        { choice: "necessary", button_label: "No thanks, I prefer less personalization", button_clicked: true, cookie_count_before: 4, cookie_count_after: 4 },
        { choice: "all", button_label: "Allow All", button_clicked: true, cookie_count_before: 4, cookie_count_after: 8 }
      ],
      cookies: [
        { name: "__Host-auth_token", domain: "cloud-saas.example.io", path: "/", secure: true, httpOnly: true, sameSite: "Strict", expires: -1 },
        { name: "__cf_bm", domain: ".example.io", path: "/", secure: true, httpOnly: true, sameSite: "None", expires: now + 1 * DAY },
        { name: "_clck", domain: ".example.io", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: now + 365 * DAY },
        { name: "CookieConsent", domain: "cloud-saas.example.io", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: now + 365 * DAY }
      ]
    },
    privacy: {
      website: "https://privacy-first.example.org/",
      scan_time: new Date().toISOString(),
      consent: {
        platform: "Klaro",
        banner_present: true,
        controls: { accept: ["Accept All"], reject: ["Reject All"], manage_preferences: ["Preferences"] },
        privacy_links: { privacy_policy: true, do_not_sell: true },
        storage_findings: { local_storage_count: 2, session_storage_count: 1, tracker_keys: [] }
      },
      experiments: [
        { choice: "necessary", button_label: "Reject All", button_clicked: true, cookie_count_before: 3, cookie_count_after: 3 },
        { choice: "all", button_label: "Accept All", button_clicked: true, cookie_count_before: 3, cookie_count_after: 5 }
      ],
      cookies: [
        { name: "__Host-sessionid", domain: "privacy-first.example.org", path: "/", secure: true, httpOnly: true, sameSite: "Strict", expires: -1 },
        { name: "csrftoken", domain: "privacy-first.example.org", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: now + 7 * DAY },
        { name: "theme", domain: "privacy-first.example.org", path: "/", secure: true, httpOnly: false, sameSite: "Lax", expires: now + 180 * DAY }
      ]
    }
  };

  const SEED_KNOWLEDGE = NAME_SIGNATURES.map(([pat, category, vendor, purpose]) => {
    const isReq = ["Potentially Essential", "Security / Bot Management"].includes(category);
    const isAd = category === "Advertising / Tracking";
    const isAn = category === "Analytics";
    return {
      cookie_name: pat.replace(/_$/, ""),
      category,
      vendor,
      necessity: isReq ? "Required" : isAd || isAn ? "Not Required (Reject)" : "Optional (Functional)",
      threat_level: isAd ? "Threatened" : isAn ? "Caution" : "Safe",
      purpose,
      attack_risk: isAd ? "Cross-site ad tracking & profiling" : isAn ? "Tracks browsing behavior without necessity" : "Low risk when Secure & HttpOnly",
      seen_count: 1,
      sample_domains: ""
    };
  });

  global.CookieAnalyzer = {
    inspectCookieDetails,
    analyzeComplianceClient,
    parseHarOrJsonClient,
    DEMO_PRESETS,
    SEED_KNOWLEDGE
  };
})(window);
