/* CookiePulse Studio — UI Controller */
(function () {
  const { inspectCookieDetails, analyzeComplianceClient, parseHarOrJsonClient, DEMO_PRESETS, SEED_KNOWLEDGE } = window.CookieAnalyzer;

  const state = {
    backendUrl: localStorage.getItem("cookiepulse_backend_url") || "",
    backendOnline: false,
    report: null,
    cookies: [],
    selectedCookieIdx: -1,
    theme: localStorage.getItem("cookiepulse_theme") || "dark",
    deferredPrompt: null
  };

  const $ = (id) => document.getElementById(id);

  function getApiBase() {
    if (state.backendUrl) return state.backendUrl.replace(/\/$/, "");
    if (location.protocol.startsWith("http") && !location.hostname.endsWith("github.io")) {
      return location.origin;
    }
    return "";
  }

  function showToast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.add("hidden"), 3200);
  }

  function setTheme(theme) {
    state.theme = theme;
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("cookiepulse_theme", theme);
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-panel").forEach((el) => el.classList.toggle("active", el.id === `tab-${tabName}`));
    document.querySelectorAll(".nav-item, .m-nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
  }

  async function checkBackendHealth() {
    const base = getApiBase();
    const dot = $("backendDot");
    const txt = $("backendStatusText");
    const latestBtn = $("loadLatestServerBtn");

    if (!base) {
      state.backendOnline = false;
      dot.className = "status-dot offline";
      txt.textContent = "Standalone Client Mode";
      latestBtn.classList.add("hidden");
      return false;
    }
    try {
      const res = await fetch(`${base}/api/health`, { signal: AbortSignal.timeout(3000) });
      if (res.ok) {
        state.backendOnline = true;
        dot.className = "status-dot online";
        txt.textContent = "Live Playwright Engine Ready";
        latestBtn.classList.remove("hidden");
        return true;
      }
    } catch {}
    state.backendOnline = false;
    dot.className = "status-dot offline";
    txt.textContent = "Offline / Editor Mode";
    latestBtn.classList.add("hidden");
    return false;
  }

  function loadReport(rawReport) {
    const compliance = rawReport.compliance && rawReport.compliance.enriched_cookies
      ? rawReport.compliance
      : analyzeComplianceClient(rawReport.cookies || [], rawReport.consent || {}, rawReport.website || "");

    const merged = { ...rawReport, compliance };
    state.report = merged;
    state.cookies = (compliance.enriched_cookies || []).map((c) => ({ ...c }));
    renderAll();
  }

  function renderAll() {
    if (!state.report) return;
    const r = state.report;
    const comp = r.compliance;
    const sum = comp.summary || {};

    // Score & radial
    $("overviewWebsite").textContent = r.website || "Unknown";
    $("overallScoreNum").textContent = comp.overall_score;
    const badge = $("gradeBadge");
    badge.textContent = comp.grade;
    badge.className = `grade-badge grade-${comp.grade[0]}`;

    const circumference = 351.86;
    const offset = circumference - (circumference * comp.overall_score) / 100;
    const ring = $("scoreRing");
    ring.style.strokeDashoffset = offset;
    ring.style.stroke = comp.overall_score >= 80 ? "var(--emerald)" : comp.overall_score >= 60 ? "var(--cyan)" : "var(--rose)";

    const fw = comp.frameworks || {};
    $("scoreGdpr").textContent = `${fw.gdpr ?? 0}%`;
    $("barGdpr").style.width = `${fw.gdpr ?? 0}%`;
    $("scoreCcpa").textContent = `${fw.ccpa_cpra ?? 0}%`;
    $("barCcpa").style.width = `${fw.ccpa_cpra ?? 0}%`;
    $("scoreDpdpa").textContent = `${fw.dpdpa ?? 0}%`;
    $("barDpdpa").style.width = `${fw.dpdpa ?? 0}%`;
    $("scoreSecurity").textContent = `${fw.security ?? 0}%`;
    $("barSecurity").style.width = `${fw.security ?? 0}%`;

    // KPIs
    $("kpiTotalCookies").textContent = sum.total_cookies ?? state.cookies.length;
    $("kpiPartySplit").textContent = `${sum.first_party ?? 0} First · ${sum.third_party ?? 0} Third Party`;
    $("kpiCmp").textContent = r.consent?.platform || "Unknown";
    $("kpiBannerStatus").textContent = r.consent?.banner_present ? "Banner: Detected" : "Banner: Not detected";
    $("kpiDarkPatterns").textContent = comp.dark_patterns?.length ?? 0;
    $("kpiPreConsent").textContent = `${sum.pre_consent_trackers ?? 0} pre-consent trackers`;
    $("kpiSecurityIssues").textContent = sum.security_issue_count ?? 0;
    $("kpiRetention").textContent = `${sum.excessive_lifetime_count ?? 0} >13m lifetime`;

    $("navCookieBadge").textContent = state.cookies.length;
    const alertCount = (r.alerts?.alerts?.length || 0) + (comp.dark_patterns?.length || 0);
    $("navAlertBadge").textContent = alertCount;
    $("scanTimeLabel").textContent = r.scan_time ? new Date(r.scan_time).toLocaleString() : "Just now";

    if (r.pdf_report?.status === "complete" && getApiBase()) {
      $("downloadPdfBtn").classList.remove("hidden");
    } else {
      $("downloadPdfBtn").classList.add("hidden");
    }

    renderDonut(comp.category_counts || {});
    renderDarkPatterns(comp.dark_patterns || [], comp.consent_leaks || []);
    renderRecommendations(comp.recommendations || [], r.consent?.storage_findings);
    renderGuardianBanner(r);
    renderCookieTable();
    renderExperiments();
    renderAlerts();
  }

  function renderGuardianBanner(r) {
    const required = state.cookies.filter((c) => c.necessity === "Required" && c.threat_level !== "Threatened");
    const rejectable = state.cookies.filter((c) => c.necessity !== "Required" || c.threat_level === "Threatened");
    const threatened = state.cookies.filter((c) => c.threat_level === "Threatened" || (c.security_issues || []).length >= 2);

    $("guardKeptCount").textContent = r.required_kept ? r.required_kept.length : required.length;
    $("guardBlockedCount").textContent = r.blocked_cookies ? r.blocked_cookies.length : rejectable.length;
    $("guardThreatCount").textContent = r.suspicious_alerts ? r.suspicious_alerts.length : threatened.length;

    const pill = $("guardVerdictPill");
    if (r.mode === "privacy_guardian") {
      pill.textContent = r.verdict || "PRIVACY SHIELD ACTIVE";
      pill.className = `guard-pill ${threatened.length ? "warn" : ""}`;
      $("guardHeadline").textContent = r.headline;
      $("guardSubtext").textContent = "Zero cookies saved on disk. Discovered cookies were automatically added to your Cookie Knowledge Database.";
    } else {
      pill.textContent = threatened.length ? "SIMPLIFIED PRIVACY SUMMARY — CAUTION" : "SIMPLIFIED PRIVACY SUMMARY";
      pill.className = `guard-pill ${threatened.length ? "warn" : ""}`;
      $("guardHeadline").textContent = `${required.length} required cookie(s) needed for this site; ${rejectable.length} optional/tracking cookie(s) can be safely rejected.`;
      $("guardSubtext").textContent = threatened.length
        ? `⚠ ${threatened.length} cookie(s) show security or tracking threats. Click 🛡 Auto-Guard to scan and purge unsafe cookies automatically.`
        : "No severe cookie attack flags spotted in this snapshot.";
    }
  }

  async function refreshKnowledgeBase() {
    const filter = $("kbFilterSelect").value;
    const q = ($("kbSearchInput").value || "").trim();
    const base = getApiBase();
    let payload = null;

    if (base && state.backendOnline) {
      try {
        const res = await fetch(`${base}/api/knowledge?filter=${encodeURIComponent(filter)}&q=${encodeURIComponent(q)}`);
        if (res.ok) payload = await res.json();
      } catch {}
    }

    if (!payload) {
      let entries = [...SEED_KNOWLEDGE];
      for (const c of state.cookies) {
        if (!entries.some((e) => e.cookie_name.toLowerCase() === c.name.toLowerCase())) {
          entries.unshift({
            cookie_name: c.name,
            category: c.category,
            vendor: c.vendor,
            necessity: c.necessity,
            threat_level: c.threat_level,
            purpose: c.plain_summary || c.purpose,
            attack_risk: c.attack_risk,
            seen_count: 1,
            sample_domains: c.domain
          });
        }
      }
      if (filter === "REQUIRED") entries = entries.filter((e) => e.necessity === "Required");
      else if (filter === "THREATENED") entries = entries.filter((e) => e.threat_level === "Threatened");
      else if (filter === "CAUTION") entries = entries.filter((e) => ["Threatened", "Caution"].includes(e.threat_level));
      if (q) {
        const low = q.toLowerCase();
        entries = entries.filter((e) => `${e.cookie_name} ${e.vendor} ${e.purpose}`.toLowerCase().includes(low));
      }
      payload = {
        stats: {
          total: SEED_KNOWLEDGE.length,
          required_count: SEED_KNOWLEDGE.filter((e) => e.necessity === "Required").length,
          threatened_count: SEED_KNOWLEDGE.filter((e) => e.threat_level === "Threatened").length,
          observed_count: state.cookies.length
        },
        entries
      };
    }

    const stats = payload.stats || {};
    $("kbTotalCount").textContent = stats.total ?? 0;
    $("kbRequiredCount").textContent = stats.required_count ?? 0;
    $("kbThreatenedCount").textContent = stats.threatened_count ?? 0;
    $("kbObservedCount").textContent = stats.observed_count ?? 0;

    const tbody = $("kbTableBody");
    const rows = payload.entries || [];
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No cookies match your Knowledge Base filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map((e) => {
      const necTag = e.necessity === "Required" ? "tag-ess" : e.threat_level === "Threatened" ? "tag-ad" : "tag-analytics";
      const threatTag = e.threat_level === "Threatened" ? "tag-ad" : e.threat_level === "Caution" ? "tag-analytics" : "tag-ess";
      return `
        <tr>
          <td><div class="mono-name">${escapeHtml(e.cookie_name)}</div><div class="sub-vendor">${escapeHtml(e.vendor)}</div></td>
          <td><span class="tag ${necTag}">${escapeHtml(e.necessity)}</span></td>
          <td><span class="tag ${threatTag}">${escapeHtml(e.threat_level)}</span></td>
          <td class="sub-vendor">${escapeHtml(e.purpose)}</td>
          <td class="sub-vendor">${escapeHtml(e.attack_risk)}</td>
          <td class="mono-name">${e.seen_count ?? 1}×</td>
        </tr>
      `;
    }).join("");
  }

  function renderDonut(counts) {
    const svg = $("categoryDonut");
    const legend = $("categoryLegend");
    svg.innerHTML = "";
    legend.innerHTML = "";

    const palette = {
      "Advertising / Tracking": "#f43f5e",
      "Analytics": "#f59e0b",
      "Security / Bot Management": "#22d3ee",
      "Potentially Essential": "#10b981",
      "Functional": "#8b5cf6",
      "Unknown - Requires Investigation": "#64748b"
    };

    const entries = Object.entries(counts).filter(([, v]) => v > 0);
    const total = entries.reduce((acc, [, v]) => acc + v, 0);

    if (!total) {
      legend.innerHTML = `<div class="empty-state">No cookies recorded.</div>`;
      return;
    }

    const r = 54;
    const circ = 2 * Math.PI * r;
    let accum = 0;

    for (const [cat, count] of entries) {
      const frac = count / total;
      const dash = frac * circ;
      const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      circle.setAttribute("cx", "80");
      circle.setAttribute("cy", "80");
      circle.setAttribute("r", String(r));
      circle.setAttribute("fill", "none");
      circle.setAttribute("stroke", palette[cat] || "#94a3b8");
      circle.setAttribute("stroke-width", "20");
      circle.setAttribute("stroke-dasharray", `${dash} ${circ - dash}`);
      circle.setAttribute("stroke-dashoffset", String(-accum * circ));
      circle.setAttribute("transform", "rotate(-90 80 80)");
      svg.appendChild(circle);
      accum += frac;

      const row = document.createElement("div");
      row.className = "legend-item";
      row.innerHTML = `<span class="legend-dot" style="background:${palette[cat] || "#94a3b8"}"></span><span>${escapeHtml(cat)}</span><span class="legend-count">${count}</span>`;
      legend.appendChild(row);
    }
  }

  function renderDarkPatterns(patterns, leaks) {
    const box = $("darkPatternList");
    const allItems = [
      ...patterns,
      ...(leaks || []).map((msg) => ({ severity: "HIGH", title: "Consent Enforcement Leak", regulation: "GDPR Art. 7", detail: msg }))
    ];
    if (!allItems.length) {
      box.innerHTML = `<div class="radar-item OK"><div class="radar-head"><strong>✓ No Dark Patterns Flagged</strong><span class="radar-reg">Clean Banner &amp; Flow</span></div><div class="radar-detail">No pre-consent tracking or asymmetric consent traps were identified.</div></div>`;
      return;
    }
    box.innerHTML = allItems.map((p) => `
      <div class="radar-item ${p.severity || "MEDIUM"}">
        <div class="radar-head">
          <strong>${escapeHtml(p.title)}</strong>
          <span class="radar-reg">${escapeHtml(p.regulation || p.severity)}</span>
        </div>
        <div class="radar-detail">${escapeHtml(p.detail)}</div>
      </div>
    `).join("");
  }

  function renderRecommendations(recs, storage) {
    $("recommendationsList").innerHTML = recs.map((r) => `<li>✦ ${escapeHtml(r)}</li>`).join("");
    const strip = $("storageStrip");
    if (!storage) {
      strip.innerHTML = `<span class="pill-muted">Web Storage: not inspected in this mode</span>`;
      return;
    }
    const trackers = storage.tracker_keys || [];
    strip.innerHTML = `
      <span class="pill-muted">localStorage keys: ${storage.local_storage_count ?? 0}</span>
      <span class="pill-muted">sessionStorage keys: ${storage.session_storage_count ?? 0}</span>
      <span class="pill-muted">Tracker storage keys: ${trackers.length ? escapeHtml(trackers.join(", ")) : "None"}</span>
    `;
  }

  function catTagClass(cat) {
    if (cat.includes("Advertising")) return "tag-ad";
    if (cat.includes("Analytics")) return "tag-analytics";
    if (cat.includes("Security")) return "tag-sec";
    if (cat.includes("Essential")) return "tag-ess";
    return "";
  }

  function renderCookieTable() {
    const q = ($("cookieSearchInput").value || "").toLowerCase();
    const catFilter = $("categoryFilter").value;
    const tbody = $("cookieTableBody");

    const filtered = state.cookies
      .map((c, idx) => ({ ...c, _idx: idx }))
      .filter((c) => {
        if (catFilter === "ISSUES_ONLY" && (!c.security_issues || !c.security_issues.length)) return false;
        else if (catFilter !== "ALL" && catFilter !== "ISSUES_ONLY" && c.category !== catFilter) return false;
        if (!q) return true;
        return `${c.name} ${c.domain} ${c.vendor || ""} ${c.category}`.toLowerCase().includes(q);
      });

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No cookies match the current filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map((c) => `
      <tr data-idx="${c._idx}" class="${c._idx === state.selectedCookieIdx ? "selected" : ""}">
        <td>
          <div class="mono-name">${escapeHtml(c.name)}</div>
          <div class="sub-vendor">${escapeHtml(c.vendor || "Unidentified")}</div>
        </td>
        <td><span class="tag ${catTagClass(c.category)}">${escapeHtml(c.category)}</span></td>
        <td>
          <div>${escapeHtml(c.domain)}</div>
          <div class="sub-vendor">${escapeHtml(c.type)}</div>
        </td>
        <td class="sub-vendor">
          ${c.secure ? "✓ Secure" : "✕ HTTP"} · ${c.httpOnly ? "HttpOnly" : "JS"} · ${escapeHtml(c.sameSite || "Unset")}
        </td>
        <td class="sub-vendor">${escapeHtml(c.retention_status || "Session")}</td>
        <td><span class="grade-badge sm grade-${c.security_grade || "B"}">${escapeHtml(c.security_grade || "B")}</span></td>
      </tr>
    `).join("");

    tbody.querySelectorAll("tr[data-idx]").forEach((row) => {
      row.addEventListener("click", () => selectCookieForEdit(Number(row.dataset.idx)));
    });
  }

  function selectCookieForEdit(idx) {
    state.selectedCookieIdx = idx;
    const c = state.cookies[idx];
    if (!c) return;
    $("editorPaneTitle").textContent = `Editing: ${c.name}`;
    $("editCookieIdx").value = String(idx);
    $("editName").value = c.name || "";
    $("editDomain").value = c.domain || "";
    $("editPath").value = c.path || "/";
    $("editSameSite").value = ["Lax", "Strict", "None"].includes(c.sameSite) ? c.sameSite : "Unset";
    $("editDays").value = c.days_remaining && c.days_remaining > 0 ? Math.round(c.days_remaining) : 0;
    $("editValue").value = c.value || "sample_token";
    $("editSecure").checked = Boolean(c.secure);
    $("editHttpOnly").checked = Boolean(c.httpOnly);
    $("editPartitioned").checked = Boolean(c.partitioned);
    updateEditorPreview();
    renderCookieTable();
  }

  function updateEditorPreview() {
    const days = Number($("editDays").value || 0);
    const expires = days > 0 ? Date.now() / 1000 + days * 86400 : -1;
    const draft = {
      name: $("editName").value.trim() || "cookie_name",
      domain: $("editDomain").value.trim() || "example.com",
      path: $("editPath").value.trim() || "/",
      sameSite: $("editSameSite").value,
      secure: $("editSecure").checked,
      httpOnly: $("editHttpOnly").checked,
      partitioned: $("editPartitioned").checked,
      expires
    };
    const inspected = inspectCookieDetails(draft, state.report?.website ? safeHost(state.report.website) : "");
    const gradeEl = $("editorGradeBadge");
    gradeEl.textContent = inspected.security_grade;
    gradeEl.className = `grade-badge sm grade-${inspected.security_grade}`;

    const linter = $("editorLinterBox");
    if (!inspected.security_issues.length) {
      linter.innerHTML = `<strong style="color:var(--emerald)">✓ Passes RFC 6265bis &amp; GDPR checks</strong><span>Category: ${escapeHtml(inspected.category)} (${escapeHtml(inspected.vendor)})</span>`;
    } else {
      linter.innerHTML = `<strong>⚠ Security &amp; Compliance Notes (${escapeHtml(inspected.category)}):</strong>` +
        inspected.security_issues.map((i) => `<span>• ${escapeHtml(i)}</span>`).join("");
    }

    const parts = [`${draft.name}=${$("editValue").value || "value"}`, `Path=${draft.path}`];
    if (draft.domain && !draft.name.startsWith("__Host-")) parts.push(`Domain=${draft.domain}`);
    if (days > 0) parts.push(`Max-Age=${days * 86400}`);
    if (draft.secure) parts.push("Secure");
    if (draft.httpOnly) parts.push("HttpOnly");
    if (draft.sameSite !== "Unset") parts.push(`SameSite=${draft.sameSite}`);
    if (draft.partitioned) parts.push("Partitioned");
    $("setCookiePreview").textContent = `Set-Cookie: ${parts.join("; ")}`;
  }

  function renderExperiments() {
    const exps = state.report?.experiments || [];
    const grid = $("experimentsGrid");
    $("expStatusPill").textContent = exps.length ? `${exps.length} Scenarios` : "Not run in this snapshot";
    if (!exps.length) {
      grid.innerHTML = `<div class="empty-state">Enable <strong>Deep Experiments</strong> before clicking Run Audit to compare Necessary-Only vs Allow-All cookie drops.</div>`;
    } else {
      grid.innerHTML = exps.map((e) => `
        <div class="exp-card">
          <div class="card-head">
            <strong>${escapeHtml((e.choice || "").toUpperCase())}</strong>
            <span class="tag ${e.button_clicked ? "tag-ess" : "tag-ad"}">${e.button_clicked ? "Clicked" : "Not Found"}</span>
          </div>
          <div class="sub-vendor">Button: ${escapeHtml(e.button_label || "N/A")}</div>
          <div style="margin-top:8px;font-size:0.9rem;">Cookies: <strong>${e.cookie_count_before ?? "?"}</strong> → <strong>${e.cookie_count_after ?? "?"}</strong></div>
        </div>
      `).join("");
    }

    const controls = state.report?.consent?.controls || {};
    $("controlsEvidenceGrid").innerHTML = ["accept", "reject", "manage_preferences"].map((k) => {
      const list = controls[k] || [];
      return `
        <div class="exp-card">
          <strong style="text-transform:capitalize">${k.replace("_", " ")} Controls (${list.length})</strong>
          <div class="sub-vendor" style="margin-top:6px;">
            ${list.length ? list.map((l) => `<div>• ${escapeHtml(l)}</div>`).join("") : "None detected"}
          </div>
        </div>
      `;
    }).join("");
  }

  function renderAlerts() {
    const alerts = state.report?.alerts?.alerts || [];
    const dark = state.report?.compliance?.dark_patterns || [];
    const combined = [
      ...dark.map((d) => ({ priority: d.severity, cookie: d.title, domain: d.regulation, message: d.detail })),
      ...alerts
    ];
    $("alertsCountLabel").textContent = `${combined.length} Alerts`;
    const list = $("alertsList");
    if (!combined.length) {
      list.innerHTML = `<div class="empty-state">No high-priority alerts in current audit.</div>`;
      return;
    }
    list.innerHTML = combined.map((a) => `
      <div class="radar-item ${a.priority === "HIGH" ? "HIGH" : ""}">
        <div class="radar-head">
          <strong>${escapeHtml(a.cookie)}</strong>
          <span class="radar-reg">${escapeHtml(a.priority)} · ${escapeHtml(a.domain || "")}</span>
        </div>
        <div class="radar-detail">${escapeHtml(a.message)}</div>
      </div>
    `).join("");
  }

  async function refreshHistory() {
    const base = getApiBase();
    const list = $("historyList");
    if (!base) {
      list.innerHTML = `<div class="empty-state">Connect a Python backend in Settings to load persistent SQLite scan history.</div>`;
      return;
    }
    try {
      const res = await fetch(`${base}/api/history`);
      if (!res.ok) throw new Error();
      const data = await res.json();
      const sites = data.websites || [];
      if (!sites.length) {
        list.innerHTML = `<div class="empty-state">No saved scans in database yet.</div>`;
        return;
      }
      list.innerHTML = sites.map((s) => `
        <div class="radar-item OK">
          <div class="radar-head">
            <strong>${escapeHtml(s.website)}</strong>
            <span class="radar-reg">${s.scan_count} scans · ${s.total_cookie_records} cookies</span>
          </div>
          <div class="radar-detail">Last scan: ${new Date(s.last_scan).toLocaleString()}</div>
        </div>
      `).join("");
    } catch {
      list.innerHTML = `<div class="empty-state">Could not fetch history from backend.</div>`;
    }
  }

  // Banner Studio live sync
  function syncBannerStudio() {
    const brand = $("cmpBrand").value.trim() || "Your Site";
    const headline = $("cmpHeadline").value.trim() || "Cookie Preferences";
    const body = $("cmpBody").value.trim();
    const acceptTxt = $("cmpAcceptLabel").value.trim() || "Accept All";
    const rejectTxt = $("cmpRejectLabel").value.trim() || "Reject All";
    const prefsTxt = $("cmpPrefsLabel").value.trim() || "Customize";
    const accent = $("cmpAccent").value;
    const mode = $("cmpEqualButtons").value;

    $("pbBrandBadge").textContent = brand;
    $("pbBrandBadge").style.color = accent;
    $("pbTitle").textContent = headline;
    $("pbDesc").textContent = body;
    $("pbAcceptBtn").textContent = acceptTxt;
    $("pbAcceptBtn").style.background = accent;
    $("pbRejectBtn").textContent = rejectTxt;
    $("pbRejectBtn").style.display = mode === "hide_reject" ? "none" : "inline-block";
    $("pbPrefsBtn").textContent = prefsTxt;

    const linter = $("bannerLinterBox");
    const badge = $("bannerScoreBadge");
    if (mode === "hide_reject") {
      badge.textContent = "D";
      badge.className = "grade-badge sm grade-D";
      linter.innerHTML = `<strong style="color:var(--rose)">⚠ Dark Pattern Warning:</strong><span>Hiding '${escapeHtml(rejectTxt)}' on Layer 1 violates EDPB/GDPR guidelines.</span>`;
    } else {
      badge.textContent = "A+";
      badge.className = "grade-badge sm grade-A";
      linter.innerHTML = `<strong style="color:var(--emerald)">✓ Compliant Banner Design:</strong><span>Equal prominence Accept &amp; Reject controls with Consent Mode v2 defaults.</span>`;
    }

    $("cmpCodePreview").textContent = `<script>
window.dataLayer = window.dataLayer || [];
function gtag(){dataLayer.push(arguments);}
gtag('consent', 'default', { ad_storage: 'denied', analytics_storage: 'denied', wait_for_update: 500 });
function setCookiePulseConsent(analytics, marketing) {
  gtag('consent', 'update', {
    analytics_storage: analytics ? 'granted' : 'denied',
    ad_storage: marketing ? 'granted' : 'denied'
  });
  document.cookie = "cp_consent=" + encodeURIComponent(JSON.stringify({ analytics, marketing })) + "; Path=/; Max-Age=15552000; Secure; SameSite=Lax";
}
</script>
<div id="cp-banner" style="position:fixed;bottom:16px;right:16px;max-width:420px;background:#0f172a;color:#f8fafc;padding:18px;border-radius:16px;border:1px solid rgba(255,255,255,.15);z-index:9999;font-family:system-ui">
  <strong>${headline}</strong>
  <p style="font-size:13px;opacity:.85;margin:8px 0 14px">${body}</p>
  <div style="display:flex;gap:8px;justify-content:flex-end">
    ${mode === "equal" ? `<button onclick="setCookiePulseConsent(false,false);this.closest('#cp-banner').remove()" style="padding:8px 14px;border-radius:8px;background:#1e293b;color:#fff;border:1px solid #334155">${rejectTxt}</button>` : ""}
    <button onclick="setCookiePulseConsent(true,true);this.closest('#cp-banner').remove()" style="padding:8px 14px;border-radius:8px;background:${accent};color:#06101c;font-weight:700;border:none">${acceptTxt}</button>
  </div>
</div>`;
  }

  function safeHost(u) {
    try { return new URL(u.startsWith("http") ? u : "https://" + u).hostname; } catch { return ""; }
  }

  function escapeHtml(s) {
    return String(s ?? "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
  }

  function downloadBlob(filename, content, type) {
    const blob = new Blob([content], { type });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // Event Listeners
  function init() {
    setTheme(state.theme);

    document.querySelectorAll(".nav-item, .m-nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("themeToggleBtn").addEventListener("click", () => setTheme(state.theme === "dark" ? "light" : "dark"));

    // Quick Demo presets
    document.querySelectorAll("[data-demo]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = DEMO_PRESETS[btn.dataset.demo];
        if (preset) {
          loadReport(preset);
          showToast(`Loaded ${btn.dataset.demo} audit preset`);
        }
      });
    });

    // Live Scan form
    $("scanForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const rawUrl = $("urlInput").value.trim();
      if (!rawUrl) {
        showToast("Enter a website URL first.");
        return;
      }
      const base = getApiBase();
      if (!base || !state.backendOnline) {
        showToast("Connect a Python backend in Settings for live URL scans, or import a HAR/JSON file!");
        $("settingsModal").classList.remove("hidden");
        return;
      }

      $("runAuditBtn").disabled = true;
      $("scanProgressBanner").classList.remove("hidden");
      $("progressTitle").textContent = `Auditing ${rawUrl}...`;
      try {
        const res = await fetch(`${base}/api/audit`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: rawUrl,
            run_experiments: $("experimentsToggle").checked,
            headless: true
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Audit failed");
        loadReport(data);
        refreshHistory();
        showToast("Live audit complete!");
      } catch (err) {
        showToast(`Audit error: ${err.message}`);
      } finally {
        $("runAuditBtn").disabled = false;
        $("scanProgressBanner").classList.add("hidden");
      }
    });

    // Auto-Guard button (Auto-reject popup + block non-essential + update Knowledge DB)
    $("runGuardBtn").addEventListener("click", async () => {
      const rawUrl = $("urlInput").value.trim();
      if (!rawUrl) {
        showToast("Enter a website URL to protect & scan.");
        return;
      }
      const base = getApiBase();
      if (!base || !state.backendOnline) {
        showToast("Connect a Python backend in Settings for live Auto-Guard scanning, or import a HAR/JSON file!");
        $("settingsModal").classList.remove("hidden");
        return;
      }
      $("runGuardBtn").disabled = true;
      $("runAuditBtn").disabled = true;
      $("scanProgressBanner").classList.remove("hidden");
      $("progressTitle").textContent = `🛡 Auto-Guarding ${rawUrl}...`;
      $("progressSubtitle").textContent = "Scanning cookies, auto-rejecting consent popup, blocking trackers, and updating Knowledge DB.";
      try {
        const res = await fetch(`${base}/api/guard/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: rawUrl, block_non_essential: true, headless: true })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Auto-Guard scan failed");
        loadReport(data);
        refreshKnowledgeBase();
        refreshHistory();
        showToast("🛡 Auto-Guard complete! Unsafe cookies blocked & DB updated.");
      } catch (err) {
        showToast(`Guard error: ${err.message}`);
      } finally {
        $("runGuardBtn").disabled = false;
        $("runAuditBtn").disabled = false;
        $("scanProgressBanner").classList.add("hidden");
      }
    });

    $("refreshKbBtn").addEventListener("click", refreshKnowledgeBase);
    $("kbSearchInput").addEventListener("input", refreshKnowledgeBase);
    $("kbFilterSelect").addEventListener("change", refreshKnowledgeBase);

    // HAR / JSON file import (100% offline/client-side ready)
    $("harFileInput").addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const parsed = parseHarOrJsonClient(text);
        if (parsed.report && parsed.report.compliance) {
          loadReport(parsed.report);
        } else {
          loadReport({
            website: parsed.website,
            scan_time: new Date().toISOString(),
            cookies: parsed.cookies,
            consent: parsed.consent
          });
        }
        showToast(`Imported ${file.name} (${parsed.cookies.length} cookies)`);
      } catch (err) {
        showToast(err.message);
      } finally {
        e.target.value = "";
      }
    });

    // Load latest local scan from backend
    $("loadLatestServerBtn").addEventListener("click", async () => {
      const base = getApiBase();
      if (!base) return;
      try {
        const res = await fetch(`${base}/api/reports/latest`);
        if (!res.ok) throw new Error("No saved audit on server yet.");
        loadReport(await res.json());
        showToast("Loaded latest server scan");
      } catch (err) {
        showToast(err.message);
      }
    });

    // Cookie Editor interactions
    $("cookieSearchInput").addEventListener("input", renderCookieTable);
    $("categoryFilter").addEventListener("change", renderCookieTable);
    ["editName", "editDomain", "editPath", "editSameSite", "editDays", "editValue", "editSecure", "editHttpOnly", "editPartitioned"]
      .forEach((id) => $(id).addEventListener("input", updateEditorPreview));

    $("newCookieBtn").addEventListener("click", () => {
      state.selectedCookieIdx = -1;
      $("editorPaneTitle").textContent = "Create New Cookie";
      $("editCookieIdx").value = "-1";
      $("editName").value = "__Host-session";
      $("editDomain").value = state.report?.website ? safeHost(state.report.website) : "example.com";
      $("editPath").value = "/";
      $("editSameSite").value = "Strict";
      $("editDays").value = "7";
      $("editSecure").checked = true;
      $("editHttpOnly").checked = true;
      $("editPartitioned").checked = false;
      updateEditorPreview();
      switchTab("editor");
    });

    $("cookieEditorForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const idx = Number($("editCookieIdx").value);
      const days = Number($("editDays").value || 0);
      const item = {
        name: $("editName").value.trim(),
        domain: $("editDomain").value.trim(),
        path: $("editPath").value.trim() || "/",
        sameSite: $("editSameSite").value,
        secure: $("editSecure").checked,
        httpOnly: $("editHttpOnly").checked,
        partitioned: $("editPartitioned").checked,
        expires: days > 0 ? Date.now() / 1000 + days * 86400 : -1
      };
      if (idx >= 0 && idx < state.cookies.length) {
        state.cookies[idx] = item;
      } else {
        state.cookies.push(item);
        state.selectedCookieIdx = state.cookies.length - 1;
      }
      loadReport({ ...state.report, cookies: state.cookies, compliance: null });
      showToast("Cookie saved & compliance score updated!");
    });

    $("deleteCookieBtn").addEventListener("click", () => {
      const idx = Number($("editCookieIdx").value);
      if (idx >= 0 && idx < state.cookies.length) {
        state.cookies.splice(idx, 1);
        state.selectedCookieIdx = -1;
        loadReport({ ...state.report, cookies: state.cookies, compliance: null });
        showToast("Cookie removed & score updated");
      }
    });

    $("copySetCookieBtn").addEventListener("click", () => {
      navigator.clipboard?.writeText($("setCookiePreview").textContent);
      showToast("Copied Set-Cookie header");
    });

    $("exportJsonBtn").addEventListener("click", () => {
      if (!state.report) return;
      downloadBlob("cookie_audit_report.json", JSON.stringify(state.report, null, 2), "application/json");
    });
    $("exportCookiesJsonBtn").addEventListener("click", () => {
      downloadBlob("cookies_edited.json", JSON.stringify(state.cookies, null, 2), "application/json");
    });
    $("exportCookiesCsvBtn").addEventListener("click", () => {
      const header = "name,domain,path,type,category,vendor,secure,httpOnly,sameSite,retention,grade\n";
      const rows = state.cookies.map((c) =>
        [c.name, c.domain, c.path, c.type, c.category, c.vendor, c.secure, c.httpOnly, c.sameSite, c.retention_status, c.security_grade]
          .map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`).join(",")
      ).join("\n");
      downloadBlob("cookies_audit.csv", header + rows, "text/csv");
    });
    $("downloadPdfBtn").addEventListener("click", () => {
      const base = getApiBase();
      if (base) window.open(`${base}/api/reports/pdf`, "_blank");
    });

    // Banner Studio listeners
    ["cmpBrand", "cmpPreset", "cmpHeadline", "cmpBody", "cmpAcceptLabel", "cmpRejectLabel", "cmpPrefsLabel", "cmpAccent", "cmpEqualButtons"]
      .forEach((id) => $(id).addEventListener("input", syncBannerStudio));
    $("cmpPreset").addEventListener("change", () => {
      const p = $("cmpPreset").value;
      if (p === "ccpa") {
        $("cmpHeadline").value = "Your Privacy Choices";
        $("cmpRejectLabel").value = "Do Not Sell or Share";
      } else if (p === "dpdpa") {
        $("cmpHeadline").value = "Consent Notice (DPDPA)";
        $("cmpRejectLabel").value = "Decline Optional";
      } else {
        $("cmpHeadline").value = "We respect your privacy choices";
        $("cmpRejectLabel").value = "Reject All";
      }
      syncBannerStudio();
    });
    $("pbAcceptBtn").addEventListener("click", () => {
      $("simAnalytics").checked = true;
      $("simMarketing").checked = true;
      $("bannerSimLog").textContent = "gtag('consent','update',{ analytics_storage:'granted', ad_storage:'granted' })";
    });
    $("pbRejectBtn").addEventListener("click", () => {
      $("simAnalytics").checked = false;
      $("simMarketing").checked = false;
      $("bannerSimLog").textContent = "gtag('consent','update',{ analytics_storage:'denied', ad_storage:'denied' })";
    });
    $("pbPrefsBtn").addEventListener("click", () => {
      const a = $("simAnalytics").checked ? "granted" : "denied";
      const m = $("simMarketing").checked ? "granted" : "denied";
      $("bannerSimLog").textContent = `Saved custom preferences: analytics_storage=${a}, ad_storage=${m}`;
    });
    $("copyCmpCodeBtn").addEventListener("click", () => {
      navigator.clipboard?.writeText($("cmpCodePreview").textContent);
      showToast("Copied CMP HTML/JS snippet");
    });

    // Settings Modal
    const openSettings = () => {
      $("backendUrlInput").value = state.backendUrl;
      $("settingsModal").classList.remove("hidden");
    };
    $("openSettingsBtn").addEventListener("click", openSettings);
    $("mobileSettingsBtn").addEventListener("click", openSettings);
    $("closeSettingsBtn").addEventListener("click", () => $("settingsModal").classList.add("hidden"));
    $("saveBackendBtn").addEventListener("click", async () => {
      state.backendUrl = $("backendUrlInput").value.trim();
      localStorage.setItem("cookiepulse_backend_url", state.backendUrl);
      const ok = await checkBackendHealth();
      $("backendTestResult").innerHTML = ok
        ? `<strong style="color:var(--emerald)">✓ Connected to live Playwright API!</strong>`
        : `<strong style="color:var(--rose)">✕ Could not reach ${escapeHtml(getApiBase() || "API")}. Standalone mode active.</strong>`;
      if (ok) refreshHistory();
    });
    $("resetBackendBtn").addEventListener("click", async () => {
      state.backendUrl = "";
      localStorage.removeItem("cookiepulse_backend_url");
      $("backendUrlInput").value = "";
      await checkBackendHealth();
      $("backendTestResult").textContent = "Reset to auto-detect / standalone mode.";
    });
    $("refreshHistoryBtn").addEventListener("click", refreshHistory);

    // PWA install prompt
    window.addEventListener("beforeinstallprompt", (e) => {
      e.preventDefault();
      state.deferredPrompt = e;
      $("installPwaBtn").style.display = "inline-flex";
    });
    $("installPwaBtn").addEventListener("click", async () => {
      if (!state.deferredPrompt) return;
      state.deferredPrompt.prompt();
      await state.deferredPrompt.userChoice;
      state.deferredPrompt = null;
      $("installPwaBtn").style.display = "none";
    });

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("./sw.js").catch(() => {});
    }

    // Boot
    syncBannerStudio();
    updateEditorPreview();
    checkBackendHealth().then(async (online) => {
      if (online) {
        refreshHistory();
        refreshKnowledgeBase();
        try {
          const res = await fetch(`${getApiBase()}/api/reports/latest`);
          if (res.ok) {
            loadReport(await res.json());
            return;
          }
        } catch {}
      }
      loadReport(DEMO_PRESETS.ecommerce);
      refreshKnowledgeBase();
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
