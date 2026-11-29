import json
import os

from cookie_classifier import classify_cookie


RESULTS_FOLDER = "consent_results"


def compare_consent():

    necessary_file = os.path.join(
        RESULTS_FOLDER,
        "necessary.json"
    )

    all_file = os.path.join(
        RESULTS_FOLDER,
        "all.json"
    )

    if not os.path.exists(necessary_file):
        print("Necessary consent data missing.")
        return

    if not os.path.exists(all_file):
        print("Allow-all consent data missing.")
        return

    with open(necessary_file, "r") as file:
        necessary = json.load(file)

    with open(all_file, "r") as file:
        all_cookies = json.load(file)

    necessary_set = {
        (c["name"], c["domain"], c["path"])
        for c in necessary
    }

    all_set = {
        (c["name"], c["domain"], c["path"])
        for c in all_cookies
    }

    additional = all_set - necessary_set

    print("\n======================================")
    print("   CONSENT DIFFERENTIAL ANALYSIS")
    print("======================================")

    print("\nNecessary-only cookies:", len(necessary_set))

    print("Allow-all cookies:", len(all_set))

    print("Additional cookies:", len(additional))

    print("\n========== ADDITIONAL COOKIES ==========")

    category_count = {}

    for name, domain, path in sorted(additional):

        category = classify_cookie(name)

        category_count[category] = (
            category_count.get(category, 0) + 1
        )

        print("\nCookie:", name)

        print("Domain:", domain)

        print("Category:", category)

    print("\n========== CATEGORY SUMMARY ==========")

    for category, count in category_count.items():

        print(category, ":", count)

    print("\n======================================")
    print("       ANALYSIS COMPLETE")
    print("======================================")


if __name__ == "__main__":

    compare_consent()