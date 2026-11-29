"""Modern ASGI web server & REST API for CookiePulse Studio (Cookie Consent Auditor 2.0)."""

import io
import json
import os
import sqlite3
import webbrowser
from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import anyio
import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from compliance_analyzer import analyze_compliance
from cookie_classifier import inspect_cookie_details
from cookie_database import DB_PATH, initialize_database, learn_cookies, query_knowledge_base
from cookie_monitor import compare_scans
from main import REPORTS_DIR, SUMMARY_PATH, normalize_url, run_audit
from privacy_guardian import run_guardian_scan


PROJECT_DIR = Path(__file__).resolve().parent
WEB_DIR = PROJECT_DIR / "web"
PDF_PATH = REPORTS_DIR / "Final_Cookie_Audit_Report.pdf"


def _parse_set_cookie_header(header_value, fallback_domain=""):
    parts = [part.strip() for part in str(header_value).split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, _ = parts[0].split("=", 1)
    cookie = {
        "name": name.strip(),
        "domain": fallback_domain,
        "path": "/",
        "secure": False,
        "httpOnly": False,
        "sameSite": "Unset",
        "expires": -1,
    }
    for attr in parts[1:]:
        low = attr.lower()
        if low == "secure":
            cookie["secure"] = True
        elif low == "httponly":
            cookie["httpOnly"] = True
        elif low.startswith("domain="):
            cookie["domain"] = attr.split("=", 1)[1].strip()
        elif low.startswith("path="):
            cookie["path"] = attr.split("=", 1)[1].strip()
        elif low.startswith("samesite="):
            cookie["sameSite"] = attr.split("=", 1)[1].strip().capitalize()
        elif low.startswith("max-age="):
            try:
                sec = int(attr.split("=", 1)[1].strip())
                cookie["expires"] = datetime.now().timestamp() + sec
            except ValueError:
                pass
    return cookie


def _extract_cookies_from_payload(payload):
    """Support cookie JSON arrays, {cookies:[...]}, or HTTP Archive (.har) objects."""
    if isinstance(payload, list):
        return payload, ""

    if isinstance(payload, dict):
        if isinstance(payload.get("cookies"), list):
            return payload["cookies"], payload.get("website", "")

        log = payload.get("log")
        if isinstance(log, dict) and isinstance(log.get("entries"), list):
            extracted = []
            seen = set()
            site_url = ""
            for entry in log["entries"]:
                req_url = (entry.get("request") or {}).get("url", "")
                if not site_url and req_url:
                    site_url = req_url
                host = urlparse(req_url).hostname or ""

                for bucket in (
                    (entry.get("request") or {}).get("cookies") or [],
                    (entry.get("response") or {}).get("cookies") or [],
                ):
                    for item in bucket:
                        c = {
                            "name": item.get("name", ""),
                            "domain": item.get("domain") or host,
                            "path": item.get("path") or "/",
                            "secure": bool(item.get("secure", False)),
                            "httpOnly": bool(item.get("httpOnly", False)),
                            "sameSite": item.get("sameSite") or "Unset",
                            "expires": -1,
                        }
                        key = (c["name"], c["domain"], c["path"])
                        if c["name"] and key not in seen:
                            seen.add(key)
                            extracted.append(c)

                for hdr in (entry.get("response") or {}).get("headers") or []:
                    if str(hdr.get("name", "")).lower() == "set-cookie":
                        parsed = _parse_set_cookie_header(hdr.get("value", ""), host)
                        if parsed:
                            key = (parsed["name"], parsed["domain"], parsed["path"])
                            if key not in seen:
                                seen.add(key)
                                extracted.append(parsed)
            return extracted, site_url

    return [], ""


def _enrich_report(report):
    if not isinstance(report, dict):
        return {}
    if "compliance" not in report or not report.get("compliance"):
        report["compliance"] = analyze_compliance(
            cookies=report.get("cookies") or [],
            consent=report.get("consent") or {},
            experiments=report.get("experiments") or [],
            storage_findings=(report.get("consent") or {}).get("storage_findings"),
            website=report.get("website") or "",
        )
    return report


async def health(_request):
    return JSONResponse({
        "status": "ok",
        "service": "CookiePulse Studio API",
        "version": "2.0.0",
        "playwright_available": True,
        "timestamp": datetime.now().isoformat(),
    })


async def run_live_audit(request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

    raw_url = str(body.get("url") or "").strip()
    if not raw_url:
        return JSONResponse({"error": "Website URL is required."}, status_code=400)

    try:
        url = normalize_url(raw_url)
    except ValueError as err:
        return JSONResponse({"error": str(err)}, status_code=400)

    run_experiments = bool(body.get("run_experiments", False))
    headless = bool(body.get("headless", True))

    def _execute():
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return run_audit(url, run_experiments=run_experiments, headless=headless)

    try:
        report = await anyio.to_thread.run_sync(_execute)
        return JSONResponse(_enrich_report(report))
    except Exception as err:
        return JSONResponse({"error": str(err)}, status_code=500)


async def audit_har_or_json(request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON or HAR payload."}, status_code=400)

    cookies, detected_site = _extract_cookies_from_payload(body)
    website = str(body.get("website") or detected_site or "uploaded-capture.local")
    consent = body.get("consent") or {}

    compliance = analyze_compliance(
        cookies=cookies,
        consent=consent,
        website=website,
    )
    return JSONResponse({
        "website": website,
        "scan_time": datetime.now().isoformat(),
        "source": "har_or_json_import",
        "cookie_count": len(cookies),
        "cookies": compliance["enriched_cookies"],
        "consent": consent,
        "compliance": compliance,
    })


async def analyze_editor(request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

    cookies = body.get("cookies") or []
    website = str(body.get("website") or "https://example.com")
    consent = body.get("consent") or {}

    compliance = analyze_compliance(
        cookies=cookies,
        consent=consent,
        website=website,
    )
    return JSONResponse({
        "website": website,
        "compliance": compliance,
    })


async def latest_report(_request):
    if not SUMMARY_PATH.exists():
        return JSONResponse({"status": "empty", "message": "No saved audit report yet."}, status_code=404)
    try:
        data = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
        return JSONResponse(_enrich_report(data))
    except Exception as err:
        return JSONResponse({"error": str(err)}, status_code=500)


async def download_pdf(_request):
    if not PDF_PATH.exists():
        return JSONResponse({"error": "PDF report has not been generated yet."}, status_code=404)
    return FileResponse(
        path=str(PDF_PATH),
        media_type="application/pdf",
        filename="Cookie_Consent_Audit_Report.pdf",
    )


async def scan_history(_request):
    initialize_database()
    sites = []
    try:
        with closing(sqlite3.connect(str(DB_PATH))) as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT website, COUNT(DISTINCT scan_time) AS scans, COUNT(*) AS cookies, MAX(scan_time) AS last_scan
                FROM cookie_audits
                WHERE website IS NOT NULL
                GROUP BY website
                ORDER BY last_scan DESC
                LIMIT 25
            """)
            for row in cur.fetchall():
                sites.append({
                    "website": row[0],
                    "scan_count": row[1],
                    "total_cookie_records": row[2],
                    "last_scan": row[3],
                })
    except sqlite3.Error as err:
        return JSONResponse({"error": str(err)}, status_code=500)

    with redirect_stdout(io.StringIO()):
        monitor = compare_scans()

    return JSONResponse({
        "websites": sites,
        "monitor": monitor,
    })


async def guard_scan(request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

    raw_url = str(body.get("url") or "").strip()
    if not raw_url:
        return JSONResponse({"error": "Website URL is required."}, status_code=400)

    try:
        url = normalize_url(raw_url)
    except ValueError as err:
        return JSONResponse({"error": str(err)}, status_code=400)

    block_non_essential = bool(body.get("block_non_essential", True))
    headless = bool(body.get("headless", True))

    def _execute():
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return run_guardian_scan(url, block_non_essential=block_non_essential, headless=headless)

    try:
        result = await anyio.to_thread.run_sync(_execute)
        return JSONResponse(result)
    except Exception as err:
        return JSONResponse({"error": str(err)}, status_code=500)


async def get_knowledge_base(request):
    filter_type = request.query_params.get("filter", "ALL")
    search = request.query_params.get("q", "").strip()
    data = query_knowledge_base(filter_type=filter_type, search=search)
    return JSONResponse(data)


async def learn_from_client(request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

    cookies = body.get("cookies") or []
    website = str(body.get("website") or "")
    host = urlparse(website).hostname or website
    enriched = [inspect_cookie_details(c, host) for c in cookies if isinstance(c, dict) and c.get("name")]
    count = learn_cookies(enriched, source_website=host)
    return JSONResponse({"status": "learned", "updated_count": count, "cookies": enriched})


async def index(_request):
    return FileResponse(str(WEB_DIR / "index.html"))


routes = [
    Route("/", index, methods=["GET"]),
    Route("/api/health", health, methods=["GET"]),
    Route("/api/audit", run_live_audit, methods=["POST"]),
    Route("/api/guard/scan", guard_scan, methods=["POST"]),
    Route("/api/audit/har", audit_har_or_json, methods=["POST"]),
    Route("/api/editor/analyze", analyze_editor, methods=["POST"]),
    Route("/api/knowledge", get_knowledge_base, methods=["GET"]),
    Route("/api/knowledge/learn", learn_from_client, methods=["POST"]),
    Route("/api/reports/latest", latest_report, methods=["GET"]),
    Route("/api/reports/pdf", download_pdf, methods=["GET"]),
    Route("/api/history", scan_history, methods=["GET"]),
    Mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="static"),
]

middleware = [
    Middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
]

app = Starlette(debug=False, routes=routes, middleware=middleware)


def main():
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0")
    open_browser = os.environ.get("OPEN_BROWSER", "1") == "1" and host in ("127.0.0.1", "0.0.0.0", "localhost")
    if open_browser:
        try:
            webbrowser.open(f"http://127.0.0.1:{port}")
        except Exception:
            pass
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
