from playwright.sync_api import sync_playwright
from urllib.parse import urlparse


def capture_cookies(context):

    cookies = context.cookies()

    return {
        (cookie["name"], cookie["domain"])
        for cookie in cookies
    }


def scan_website(url):

    with sync_playwright() as p:

        browser = p.chromium.launch(headless=False)

        # TEST 1: BEFORE CONSENT

        context1 = browser.new_context()

        page1 = context1.new_page()

        print("\n[TEST 1] BEFORE CONSENT")

        page1.goto(
            url,
            wait_until="domcontentloaded",
            timeout=60000
        )

        page1.wait_for_timeout(5000)

        before_cookies = capture_cookies(context1)

        print("Cookies detected:", len(before_cookies))

        context1.close()

        # TEST 2: AFTER ACCEPTING CONSENT

        context2 = browser.new_context()

        page2 = context2.new_page()

        print("\n[TEST 2] ACCEPT CONSENT")

        page2.goto(
            url,
            wait_until="domcontentloaded",
            timeout=60000
        )

        page2.wait_for_timeout(5000)

        accept_buttons = [
            "Accept All",
            "Accept all cookies",
            "Allow All",
            "I Agree"
        ]

        accepted = False

        for button_text in accept_buttons:

            try:

                button = page2.get_by_role(
                    "button",
                    name=button_text,
                    exact=True
                )

                if button.is_visible():

                    button.click(timeout=2000)

                    accepted = True

                    print("Clicked:", button_text)

                    break

            except Exception:
                continue

        if not accepted:

            print("Accept button not found.")

        page2.wait_for_timeout(4000)

        after_accept = capture_cookies(context2)

        print("Cookies detected:", len(after_accept))

        context2.close()

        # TEST 3: AFTER REJECTING CONSENT

        context3 = browser.new_context()

        page3 = context3.new_page()

        print("\n[TEST 3] REJECT CONSENT")

        page3.goto(
            url,
            wait_until="domcontentloaded",
            timeout=60000
        )

        page3.wait_for_timeout(5000)

        reject_buttons = [
            "Reject All",
            "Reject all cookies",
            "Deny All",
            "Decline All"
        ]

        rejected = False

        for button_text in reject_buttons:

            try:

                button = page3.get_by_role(
                    "button",
                    name=button_text,
                    exact=True
                )

                if button.is_visible():

                    button.click(timeout=2000)

                    rejected = True

                    print("Clicked:", button_text)

                    break

            except Exception:
                continue

        if not rejected:

            print("Reject button not found.")

        page3.wait_for_timeout(4000)

        after_reject = capture_cookies(context3)

        print("Cookies detected:", len(after_reject))

        # COMPARISON

        print("\n========== COOKIE COMPARISON ==========")

        print(
            "Before consent:",
            len(before_cookies)
        )

        print(
            "After acceptance:",
            len(after_accept)
        )

        print(
            "After rejection:",
            len(after_reject)
        )

        print("\nCookies appearing before consent:")

        for cookie in before_cookies:

            print(cookie)

        print("\nCookies appearing after acceptance:")

        for cookie in after_accept - before_cookies:

            print(cookie)

        print("\nCookies appearing after rejection:")

        for cookie in after_reject - before_cookies:

            print(cookie)

        context3.close()

        browser.close()


if __name__ == "__main__":

    website = input("Enter website URL: ").strip()

    if not website.startswith(("http://", "https://")):

        website = "https://" + website

    scan_website(website)