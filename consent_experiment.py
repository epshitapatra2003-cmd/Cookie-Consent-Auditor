"""Run isolated consent-choice experiments and compare cookie snapshots."""

import json
import re
from pathlib import Path

from playwright.sync_api import sync_playwright


PROJECT_DIR = Path(__file__).resolve().parent
RESULTS_FOLDER = PROJECT_DIR / "consent_results"

DEFAULT_BUTTON_NAMES = {
    "necessary": "Use necessary cookies only",
    "all": "Allow all cookies",
    "custom": "Allow selection",
}

CONTROL_KEYS = {
    "necessary": "reject",
    "all": "accept",
    "custom": "manage_preferences",
}


def capture_cookies(context):
    return context.cookies()


def save_results(choice, cookies):
    RESULTS_FOLDER.mkdir(parents=True, exist_ok=True)
    filename = RESULTS_FOLDER / f"{choice}.json"

    # Cookie values can contain session data; comparisons only need metadata.
    safe_cookies = [
        {key: value for key, value in cookie.items() if key != "value"}
        for cookie in cookies
    ]
    filename.write_text(
        json.dumps(safe_cookies, indent=4, ensure_ascii=False),
        encoding="utf-8",
    )
    print("[SAVED]", filename)
    return str(filename)


def _click_consent_control(page, label):
    """Attempt to click a visible consent control across top page or iframes."""
    for frame in [page.main_frame, *page.frames]:
        for role in ("button", "link"):
            try:
                locator = frame.get_by_role(role, name=label, exact=True).first
                if locator.is_visible(timeout=1500):
                    locator.click(timeout=5000)
                    return True
            except Exception:
                continue
        try:
            text_loc = frame.get_by_text(label, exact=True).first
            if text_loc.is_visible(timeout=1000):
                text_loc.click(timeout=5000)
                return True
        except Exception:
            continue
    return False


def run_experiment(browser, url, choice, button_name=None):
    if choice not in DEFAULT_BUTTON_NAMES:
        raise ValueError(f"Unsupported consent choice: {choice}")

    context = browser.new_context()
    result = {
        "choice": choice,
        "button_label": button_name or DEFAULT_BUTTON_NAMES[choice],
        "button_clicked": False,
        "cookie_count_before": None,
        "cookie_count_after": None,
        "saved_file": None,
        "error": None,
    }

    print("\n================================")
    print("CONSENT EXPERIMENT:", choice)
    print("================================")

    try:
        page = context.new_page()
        page.goto(url, wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(5000)

        before = capture_cookies(context)
        result["cookie_count_before"] = len(before)
        print("Cookies before selection:", len(before))

        if _click_consent_control(page, result["button_label"]):
            result["button_clicked"] = True
            print("Consent action clicked:", result["button_label"])
        else:
            print("[WARNING] Consent button not found:", result["button_label"])

        page.wait_for_timeout(4000)
        after = capture_cookies(context)
        result["cookie_count_after"] = len(after)
        print("Cookies after action:", len(after))

        if result["button_clicked"]:
            result["saved_file"] = save_results(choice, after)
        else:
            print("[WARNING] Results not saved because no consent action was clicked.")
    except Exception as error:
        result["error"] = str(error)
        print("[ERROR]", error)
    finally:
        context.close()

    return result


def _select_detected_button(choice, candidates):
    """Choose a label that matches the intended action, not merely its category."""
    candidates = candidates or []
    if isinstance(candidates, str):
        candidates = [candidates]

    preference_patterns = {
        "necessary": r"reject|decline|necessary|essential|refuse",
        "all": r"accept all|allow all|agree all|accept cookies|allow cookies",
        "custom": r"allow selection|save (preferences|choices)|confirm (choices|selection)|apply (choices|selection)",
    }
    pattern = preference_patterns[choice]

    for label in candidates:
        if re.search(pattern, label, re.IGNORECASE):
            return label

    if choice == "necessary":
        return candidates[0] if candidates else None

    if choice == "all":
        for label in candidates:
            if re.search(r"\b(accept|allow|agree)\b", label, re.IGNORECASE) and not re.search(
                r"necessary|essential|reject|decline", label, re.IGNORECASE
            ):
                return label

    return None


def run_all_experiments(url, detected_controls=None, headless=True):
    """Run the three consent choices in separate browser contexts."""
    detected_controls = detected_controls or {}
    results = []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=headless)
        try:
            for choice in ("necessary", "all", "custom"):
                key = CONTROL_KEYS[choice]
                button_name = _select_detected_button(
                    choice,
                    detected_controls.get(key, []),
                )
                results.append(
                    run_experiment(browser, url, choice, button_name=button_name)
                )
        finally:
            browser.close()

    print("\nALL CONSENT EXPERIMENTS COMPLETE")
    return results


def main():
    url = input("Enter website URL: ").strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    run_all_experiments(url)


if __name__ == "__main__":
    main()
