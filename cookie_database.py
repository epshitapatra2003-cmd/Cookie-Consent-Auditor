from datetime import datetime
import sqlite3
from contextlib import closing
from pathlib import Path

from cookie_classifier import get_seed_knowledge


PROJECT_DIR = Path(__file__).resolve().parent
DATABASE_DIR = PROJECT_DIR / "database"
DB_PATH = DATABASE_DIR / "cookie_audit.db"


def initialize_database():
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(str(DB_PATH))) as connection:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS cookie_audits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    website TEXT,
                    cookie_name TEXT,
                    domain TEXT,
                    cookie_type TEXT,
                    category TEXT,
                    secure INTEGER,
                    httponly INTEGER,
                    samesite TEXT,
                    expiry REAL,
                    scan_time TEXT
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS cookie_scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    website TEXT NOT NULL,
                    scan_time TEXT NOT NULL,
                    UNIQUE (website, scan_time)
                )
            """)
            # Preserve scan history already present in the cookie table.
            connection.execute("""
                INSERT OR IGNORE INTO cookie_scan_runs (website, scan_time)
                SELECT DISTINCT website, scan_time
                FROM cookie_audits
                WHERE website IS NOT NULL AND scan_time IS NOT NULL
            """)
            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_cookie_scan_runs_website_time
                ON cookie_scan_runs (website, scan_time)
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS cookie_knowledge (
                    cookie_name TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    necessity TEXT NOT NULL,
                    threat_level TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    attack_risk TEXT NOT NULL,
                    seen_count INTEGER NOT NULL DEFAULT 1,
                    sample_domains TEXT NOT NULL DEFAULT '',
                    last_seen TEXT NOT NULL
                )
            """)

            now_iso = datetime.now().isoformat()
            for seed in get_seed_knowledge():
                connection.execute(
                    """
                    INSERT OR IGNORE INTO cookie_knowledge (
                        cookie_name, category, vendor, necessity,
                        threat_level, purpose, attack_risk, seen_count,
                        sample_domains, last_seen
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, '', ?)
                    """,
                    (
                        seed["cookie_name"],
                        seed["category"],
                        seed["vendor"],
                        seed["necessity"],
                        seed["threat_level"],
                        seed["purpose"],
                        seed["attack_risk"],
                        now_iso,
                    ),
                )

    print("[DATABASE] Database initialized successfully.")


def record_scan(website, scan_time):
    """Record a completed scan even when it found no cookies."""
    with closing(sqlite3.connect(str(DB_PATH))) as connection:
        with connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO cookie_scan_runs (website, scan_time)
                VALUES (?, ?)
                """,
                (website, scan_time),
            )


def save_cookie(website, cookie, cookie_type, category, scan_time):
    with closing(sqlite3.connect(str(DB_PATH))) as connection:
        with connection:
            connection.execute("""
                INSERT INTO cookie_audits (
                    website,
                    cookie_name,
                    domain,
                    cookie_type,
                    category,
                    secure,
                    httponly,
                    samesite,
                    expiry,
                    scan_time
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                website,
                cookie["name"],
                cookie["domain"],
                cookie_type,
                category,
                int(cookie["secure"]),
                int(cookie["httpOnly"]),
                cookie["sameSite"],
                cookie["expires"],
                scan_time,
            ))

    print("[DATABASE] Cookie saved:", cookie["name"])


def learn_cookies(enriched_cookies, source_website=""):
    """Upsert discovered cookies into the growing Cookie Knowledge Base."""
    if not enriched_cookies:
        return 0
    initialize_database()
    now_iso = datetime.now().isoformat()
    updated = 0

    with closing(sqlite3.connect(str(DB_PATH))) as connection:
        with connection:
            for item in enriched_cookies:
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                domain = str(item.get("domain") or source_website or "").strip()
                cur = connection.execute(
                    "SELECT seen_count, sample_domains, threat_level FROM cookie_knowledge WHERE cookie_name = ?",
                    (name,),
                )
                row = cur.fetchone()
                if row:
                    seen_count, existing_domains, old_threat = row
                    dom_list = [d for d in existing_domains.split(",") if d]
                    if domain and domain not in dom_list and len(dom_list) < 6:
                        dom_list.append(domain)
                    new_threat = item.get("threat_level", old_threat)
                    if old_threat == "Threatened":
                        new_threat = "Threatened"
                    connection.execute(
                        """
                        UPDATE cookie_knowledge
                        SET seen_count = ?, sample_domains = ?, threat_level = ?,
                            attack_risk = ?, last_seen = ?
                        WHERE cookie_name = ?
                        """,
                        (
                            seen_count + 1,
                            ",".join(dom_list),
                            new_threat,
                            item.get("attack_risk", "No immediate attack vector detected"),
                            now_iso,
                            name,
                        ),
                    )
                else:
                    connection.execute(
                        """
                        INSERT INTO cookie_knowledge (
                            cookie_name, category, vendor, necessity,
                            threat_level, purpose, attack_risk, seen_count,
                            sample_domains, last_seen
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        """,
                        (
                            name,
                            item.get("category", "Unknown - Requires Investigation"),
                            item.get("vendor", "Unidentified"),
                            item.get("necessity", "Unknown (Review)"),
                            item.get("threat_level", "Caution"),
                            item.get("purpose", "Purpose observed during live scan"),
                            item.get("attack_risk", "Review cookie attributes"),
                            domain,
                            now_iso,
                        ),
                    )
                updated += 1
    return updated


def query_knowledge_base(filter_type="ALL", search=""):
    """Return learned + common cookies grouped for easy lookup."""
    initialize_database()
    with closing(sqlite3.connect(str(DB_PATH))) as connection:
        connection.row_factory = sqlite3.Row
        cur = connection.cursor()
        clauses = []
        params = []
        if filter_type == "REQUIRED":
            clauses.append("necessity = 'Required'")
        elif filter_type == "THREATENED":
            clauses.append("threat_level = 'Threatened'")
        elif filter_type == "CAUTION":
            clauses.append("threat_level IN ('Threatened', 'Caution')")
        elif filter_type == "COMMON":
            clauses.append("seen_count > 1")

        if search:
            clauses.append("(LOWER(cookie_name) LIKE ? OR LOWER(vendor) LIKE ? OR LOWER(purpose) LIKE ?)")
            q = f"%{search.lower()}%"
            params.extend([q, q, q])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        cur.execute(
            f"""
            SELECT cookie_name, category, vendor, necessity, threat_level,
                   purpose, attack_risk, seen_count, sample_domains, last_seen
            FROM cookie_knowledge
            {where_sql}
            ORDER BY seen_count DESC, threat_level DESC, cookie_name ASC
            LIMIT 250
            """,
            params,
        )
        rows = [dict(r) for r in cur.fetchall()]

        cur.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN necessity = 'Required' THEN 1 ELSE 0 END) AS required_count,
                SUM(CASE WHEN threat_level = 'Threatened' THEN 1 ELSE 0 END) AS threatened_count,
                SUM(CASE WHEN seen_count > 1 THEN 1 ELSE 0 END) AS observed_count
            FROM cookie_knowledge
        """)
        stats = dict(cur.fetchone())

    return {"stats": stats, "entries": rows}
