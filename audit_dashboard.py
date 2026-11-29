"""Show aggregate cookie-audit counts from the project database."""

import sqlite3
from contextlib import closing
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parent
DB_PATH = PROJECT_DIR / "database" / "cookie_audit.db"


def show_dashboard():
    """Print and return current database totals and category/type breakdowns."""
    if not DB_PATH.exists():
        result = {
            "status": "unavailable",
            "error": "Cookie audit database has not been created.",
            "database": str(DB_PATH),
        }
        print("[INFO]", result["error"])
        return result

    try:
        with closing(sqlite3.connect(str(DB_PATH))) as connection:
            cursor = connection.cursor()

            cursor.execute("SELECT COUNT(*) FROM cookie_audits")
            total = cursor.fetchone()[0]

            cursor.execute(
                "SELECT COUNT(DISTINCT website) FROM cookie_audits"
            )
            websites = cursor.fetchone()[0]

            cursor.execute("""
                SELECT category, COUNT(*)
                FROM cookie_audits
                GROUP BY category
                ORDER BY category
            """)
            categories = dict(cursor.fetchall())

            cursor.execute("""
                SELECT cookie_type, COUNT(*)
                FROM cookie_audits
                GROUP BY cookie_type
                ORDER BY cookie_type
            """)
            types = dict(cursor.fetchall())

    except sqlite3.Error as error:
        result = {
            "status": "unavailable",
            "error": str(error),
            "database": str(DB_PATH),
        }
        print("[ERROR] Dashboard could not read the database:", error)
        return result

    result = {
        "status": "complete",
        "total_cookie_records": total,
        "unique_websites": websites,
        "categories": categories,
        "types": types,
        "database": str(DB_PATH),
    }

    print("\n======================================")
    print("       COOKIE AUDIT DASHBOARD")
    print("======================================")
    print("\nTOTAL COOKIE RECORDS:", total)
    print("WEBSITES SCANNED:", websites)
    print("\n--- COOKIE CATEGORIES ---")
    for category, count in categories.items():
        print(f"{category}: {count}")
    print("\n--- COOKIE TYPES ---")
    for cookie_type, count in types.items():
        print(f"{cookie_type}: {count}")
    print("======================================")

    return result


if __name__ == "__main__":
    show_dashboard()

