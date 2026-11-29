"""Inspect visible consent-related controls and text on a website."""

from datetime import datetime
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright


CONSENT_KEYWORDS = (
    "accept", "reject", "decline", "allow", "cookie", "cookies",
    "consent", "privacy", "preference", "necessary", "essential",
)


def inspect_consent(url, pause=True, headless=True):
    """Return structured diagnostics; optionally pause for manual review."""
    result = {
        "url": url,
        "domain": urlparse(url).hostname,
        "scan_time": datetime.now().isoformat(),
        "total_frames": 0,
        "frames": [],
        "consent_controls": [],
        "text_matches": [],
        "error": None,
    }

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=headless)
            try:
                page = browser.new_page()
                print("\n[INFO] Opening website for consent diagnostics:", url)
                page.goto(url, wait_until="domcontentloaded", timeout=60000)
                page.wait_for_timeout(5000)

                result["total_frames"] = len(page.frames)
                for frame_number, frame in enumerate(page.frames, 1):
                    frame_result = {
                        "frame_number": frame_number,
                        "frame_url": frame.url,
                        "controls": [],
                        "text_matches": [],
                        "error": None,
                    }

                    try:
                        elements = frame.locator(
                            "button, a, [role='button'], input[type='button'], input[type='submit']"
                        )
                        for index in range(min(elements.count(), 100)):
                            try:
                                element = elements.nth(index)
                                if not element.is_visible():
                                    continue

                                text = ""
                                try:
                                    text = element.inner_text(timeout=1000).strip()
                                except Exception:
                                    pass

                                aria = element.get_attribute("aria-label") or ""
                                title = element.get_attribute("title") or ""
                                label = " ".join((text, aria, title)).strip()
                                if not label:
                                    continue

                                if any(keyword in label.lower() for keyword in CONSENT_KEYWORDS):
                                    control = {
                                        "label": label[:200],
                                        "tag": element.evaluate(
                                            "(el) => el.tagName.toLowerCase()"
                                        ),
                                    }
                                    frame_result["controls"].append(control)
                                    if control not in result["consent_controls"]:
                                        result["consent_controls"].append(control)
                            except Exception:
                                continue

                        body_text = frame.locator("body").inner_text(timeout=3000).lower()
                        frame_result["text_matches"] = [
                            keyword for keyword in CONSENT_KEYWORDS
                            if keyword in body_text
                        ]
                    except Exception as error:
                        frame_result["error"] = str(error)

                    result["text_matches"].extend(
                        match for match in frame_result["text_matches"]
                        if match not in result["text_matches"]
                    )
                    result["frames"].append(frame_result)

                print("\n========== CONSENT DIAGNOSTICS ==========")
                print("Frames inspected:", result["total_frames"])
                print("Consent-related controls:", len(result["consent_controls"]))
                print(
                    "Consent-related text matches:",
                    ", ".join(result["text_matches"]) or "none",
                )

                if pause:
                    input("\nInspect the browser manually, then press Enter to close...")
            finally:
                browser.close()
    except Exception as error:
        result["error"] = str(error)
        print("\n[ERROR]", error)

    return result


if __name__ == "__main__":
    website = input("Enter website URL: ").strip()
    if not website.startswith(("http://", "https://")):
        website = "https://" + website
    inspect_consent(website, headless=False)

