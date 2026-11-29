from datetime import datetime
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

from cookie_classifier import classify_cookie
from cookie_database import initialize_database, record_scan, save_cookie


def detect_cookies(url, headless=True):
    """Scan a website, save its cookies, and return structured cookie records."""
    initialize_database()

    scan_time = datetime.now().isoformat()
    website_domain = urlparse(url).hostname
    audited_cookies = []

    print("\n======================================")
    print("       COOKIE CONSENT AUDITOR")
    print("======================================")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=headless)
        context = browser.new_context()
        page = context.new_page()

        try:
            print("\n[INFO] Scanning:", url)
            page.goto(url, wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(5000)
            cookies = context.cookies()

            print("\n========== AUDIT REPORT ==========")
            print("Website:", website_domain)
            print("Scan Time:", scan_time)
            print("Total Cookies:", len(cookies))

            for number, cookie in enumerate(cookies, 1):
                cookie_domain = cookie["domain"].lstrip(".").lower()
                host = (website_domain or "").lower()
                first_party = (
                    cookie_domain == host
                    or bool(host and host.endswith("." + cookie_domain))
                )
                cookie_type = "First Party" if first_party else "Third Party"
                category = classify_cookie(cookie["name"], cookie["domain"])

                print("\n----------------------------------")
                print("Cookie Number:", number)
                print("Name:", cookie["name"])
                print("Domain:", cookie["domain"])
                print("Type:", cookie_type)
                print("Category:", category)
                print("Secure:", cookie["secure"])
                print("HttpOnly:", cookie["httpOnly"])
                print("SameSite:", cookie["sameSite"])
                print("Expiry:", cookie["expires"])

                record = {
                    **cookie,
                    "type": cookie_type,
                    "category": category,
                    "website": website_domain,
                    "scan_time": scan_time,
                }
                audited_cookies.append(record)

                save_cookie(
                    website_domain,
                    cookie,
                    cookie_type,
                    category,
                    scan_time,
                )

            # Record only completed scans, including successful zero-cookie scans.
            record_scan(website_domain, scan_time)

            print("\n======================================")
            print("          SCAN COMPLETE")
            print("======================================")

        except Exception as error:
            print("\n[ERROR]", error)
            raise
        finally:
            browser.close()

    return audited_cookies


if __name__ == "__main__":
    website = input("\nEnter website URL: ").strip()
    if not website.startswith(("http://", "https://")):
        website = "https://" + website

    try:
        results = detect_cookies(website)
        print("\nCookies returned:", len(results))
    except Exception as error:
        print("[ERROR] Scan did not complete:", error)
