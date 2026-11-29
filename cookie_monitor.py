"""Compare the latest completed cookie scan with the previous one."""

import sqlite3
from contextlib import closing
from pathlib import Path

from cookie_database import DB_PATH, initialize_database


def _compare_website(cursor, website):
    cursor.execute(
        """
        SELECT scan_time
        FROM cookie_scan_runs
        WHERE website = ?
        ORDER BY scan_time DESC
        LIMIT 2
        """,
        (website,),
    )
    scan_times = [row[0] for row in cursor.fetchall()]

    if not scan_times:
        return {
            "website": website,
            "status": "unavailable",
            "reason": "No completed scans were found.",
            "added": [],
            "removed": [],
        }

    if len(scan_times) < 2:
        return {
            "website": website,
            "status": "insufficient_history",
            "latest_scan": scan_times[0],
            "previous_scan": None,
            "added": [],
            "removed": [],
        }

    latest_scan, previous_scan = scan_times

    cursor.execute(
        """
        SELECT DISTINCT cookie_name, domain
        FROM cookie_audits
        WHERE website = ? AND scan_time = ?
        """,
        (website, previous_scan),
    )
    old_cookies = set(cursor.fetchall())

    cursor.execute(
        """
        SELECT DISTINCT cookie_name, domain
        FROM cookie_audits
        WHERE website = ? AND scan_time = ?
        """,
        (website, latest_scan),
    )
    new_cookies = set(cursor.fetchall())

    added = sorted(new_cookies - old_cookies)
    removed = sorted(old_cookies - new_cookies)

    return {
        "website": website,
        "status": "complete",
        "latest_scan": latest_scan,
        "previous_scan": previous_scan,
        "added": [
            {"name": name, "domain": domain}
            for name, domain in added
        ],
        "removed": [
            {"name": name, "domain": domain}
            for name, domain in removed
        ],
    }


def compare_scans(website=None):
    """Return cookie changes for one website or every website in the database."""
    if not DB_PATH.exists():
        result = {
            "status": "unavailable",
            "reason": "Cookie audit database has not been created.",
            "websites": [],
        }
        print("[INFO]", result["reason"])
        return result

    try:
        # Creates the scan-history table and migrates older cookie rows once.
        initialize_database()
        with closing(sqlite3.connect(str(DB_PATH))) as connection:
            cursor = connection.cursor()
            if website:
                websites = [website]
            else:
                cursor.execute(
                    "SELECT DISTINCT website FROM cookie_scan_runs "
                    "ORDER BY website"
                )
                websites = [row[0] for row in cursor.fetchall()]

            results = [
                _compare_website(cursor, site)
                for site in websites
            ]
    except sqlite3.Error as error:
        result = {
            "status": "unavailable",
            "reason": str(error),
            "websites": [],
        }
        print("[ERROR] Cookie monitor could not read the database:", error)
        return result

    if not results:
        status = "unavailable"
    elif all(item["status"] == "complete" for item in results):
        status = "complete"
    elif any(item["status"] == "complete" for item in results):
        status = "partial"
    elif all(item["status"] == "insufficient_history" for item in results):
        status = "insufficient_history"
    else:
        status = "unavailable"

    result = {
        "status": status,
        "websites": results,
    }

    for item in results:
        print("\n===================================")
        print("COOKIE CHANGE MONITOR")
        print("Website:", item["website"])
        print("===================================")

        if item["status"] != "complete":
            print(item.get("reason", "Perform another scan to compare changes."))
            continue

        print("\nNEW COOKIES:")
        if item["added"]:
            for cookie in item["added"]:
                print("[NEW]", (cookie["name"], cookie["domain"]))
        else:
            print("No new cookies detected.")

        print("\nREMOVED COOKIES:")
        if item["removed"]:
            for cookie in item["removed"]:
                print("[REMOVED]", (cookie["name"], cookie["domain"]))
        else:
            print("No removed cookies detected.")

    return result


if __name__ == "__main__":
    compare_scans()

