# PortWatch database layer (Phase 2)
import os
import sqlite3
from typing import Any, Dict, List, Optional

from config import Config


def get_connection(db_path: str = None) -> sqlite3.Connection:
    db_path = db_path or Config.DATABASE
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 15000;")
    try:
        # WAL lets a scan thread write while the UI reads, instead of
        # "database is locked" during a demo.
        conn.execute("PRAGMA journal_mode = WAL;")
    except sqlite3.DatabaseError:
        pass
    return conn


# Columns added after the first release. CREATE TABLE IF NOT EXISTS never
# alters an existing table, so these are applied by hand on startup.
MIGRATIONS = [
    ("devices", "asset_tag", "ALTER TABLE devices ADD COLUMN asset_tag TEXT"),
    ("devices", "owner", "ALTER TABLE devices ADD COLUMN owner TEXT"),
    ("allowlist", "justification", "ALTER TABLE allowlist ADD COLUMN justification TEXT"),
    ("allowlist", "expires_at", "ALTER TABLE allowlist ADD COLUMN expires_at TEXT"),
    ("users", "must_change_password",
     "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0"),
]


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, ddl in MIGRATIONS:
        try:
            existing = {row[1] for row in conn.execute("PRAGMA table_info(%s)" % table).fetchall()}
        except sqlite3.DatabaseError:
            continue
        if existing and column not in existing:
            try:
                conn.execute(ddl)
            except sqlite3.DatabaseError:
                pass
    conn.commit()


def init_db(db_path: str = None, schema_path: str = None) -> None:
    db_path = db_path or Config.DATABASE
    schema_path = schema_path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "schema.sql")
    schema_path = os.path.abspath(schema_path)
    conn = get_connection(db_path)
    try:
        with open(schema_path, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        _migrate(conn)
        conn.commit()
    finally:
        conn.close()


def row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    if row is None:
        return {}
    return dict(row)


def rows_to_list(rows) -> List[Dict[str, Any]]:
    return [dict(r) for r in rows]


class DB:
    def __init__(self, db_path: str = None):
        self.db_path = db_path or Config.DATABASE

    def connect(self) -> sqlite3.Connection:
        return get_connection(self.db_path)

    # Roles
    def upsert_role(self, name: str, description: str = "") -> int:
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)",
                (name, description),
            )
            conn.commit()
            if cur.lastrowid:
                return cur.lastrowid
            cur2 = conn.execute("SELECT id FROM roles WHERE name = ?", (name,))
            r = cur2.fetchone()
            return r["id"] if r else 0
        finally:
            conn.close()

    # Devices
    def add_device(self, ip_address: str, hostname: str = "", location: str = "", criticality: int = 1, notes: str = "", mac_address: str = "", asset_tag: str = "", owner: str = "") -> int:
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT OR IGNORE INTO devices (ip_address, hostname, location, criticality, notes, mac_address, asset_tag, owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ip_address, hostname, location, criticality, notes, mac_address or None, asset_tag or None, owner or None),
            )
            conn.commit()
            if cur.lastrowid:
                return cur.lastrowid
            cur2 = conn.execute("SELECT id FROM devices WHERE ip_address = ?", (ip_address,))
            r = cur2.fetchone()
            return r["id"] if r else 0
        finally:
            conn.close()

    def get_device_by_ip(self, ip_address: str) -> Optional[Dict[str, Any]]:
        conn = self.connect()
        try:
            cur = conn.execute("SELECT * FROM devices WHERE ip_address = ?", (ip_address,))
            r = cur.fetchone()
            return dict(r) if r else None
        finally:
            conn.close()

    def list_devices(self) -> List[Dict[str, Any]]:
        """Devices plus their live authorization state and counters."""
        conn = self.connect()
        try:
            rows = conn.execute(
                """
                SELECT d.*,
                       (SELECT COUNT(*) FROM allowlist a WHERE a.device_id = d.id) AS allowlist_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.device_id = d.id AND f.status = 'open') AS open_findings,
                       (SELECT MAX(a.expires_at) FROM authorizations a
                         WHERE a.device_id = d.id AND a.revoked = 0) AS expires_at,
                       (SELECT COUNT(*) FROM authorizations a
                         WHERE a.device_id = d.id AND a.revoked = 0) AS authorization_count
                FROM devices d
                ORDER BY d.ip_address
                """
            ).fetchall()
            return rows_to_list(rows)
        finally:
            conn.close()

    def revoke_authorizations(self, device_id: int) -> None:
        conn = self.connect()
        try:
            conn.execute("UPDATE authorizations SET revoked = 1 WHERE device_id = ?", (device_id,))
            conn.commit()
        finally:
            conn.close()

    def update_device(self, device_id: int, hostname: str = "", location: str = "",
                      criticality: int = 1, notes: str = "", mac_address: str = "",
                      asset_tag: str = "", owner: str = "") -> None:
        conn = self.connect()
        try:
            conn.execute(
                "UPDATE devices SET hostname = ?, location = ?, criticality = ?, notes = ?, "
                "mac_address = ?, asset_tag = ?, owner = ?, "
                "updated_at = datetime('now') WHERE id = ?",
                (hostname, location, criticality, notes,
                 mac_address or None, asset_tag or None, owner or None, device_id),
            )
            conn.commit()
        finally:
            conn.close()

    def delete_device(self, device_id: int) -> None:
        conn = self.connect()
        try:
            conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
            conn.commit()
        finally:
            conn.close()

    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def list_scan_results(self, scan_id: int) -> List[Dict[str, Any]]:
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM scan_results WHERE scan_id = ? ORDER BY ip_address, port",
                (scan_id,),
            ).fetchall()
            return rows_to_list(rows)
        finally:
            conn.close()

    # Authorizations
    def add_authorization(self, device_id: int, authorized_by: str = "", reason: str = "", expires_at: str = None) -> int:
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT INTO authorizations (device_id, authorized_by, reason, expires_at) VALUES (?, ?, ?, ?)",
                (device_id, authorized_by, reason, expires_at),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    # Allowlist
    def add_allowlist_entry(self, device_id: int, port: int, protocol: str = "tcp", service: str = "", allowed_by: str = "", justification: str = "", expires_at: str = None) -> int:
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT OR IGNORE INTO allowlist (device_id, port, protocol, service, allowed_by, justification, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (device_id, port, protocol, service, allowed_by, justification or None, expires_at),
            )
            conn.commit()
            if cur.lastrowid:
                return cur.lastrowid
            cur2 = conn.execute("SELECT id FROM allowlist WHERE device_id = ? AND port = ? AND protocol = ?", (device_id, port, protocol))
            r = cur2.fetchone()
            return r["id"] if r else 0
        finally:
            conn.close()

    def get_allowlist(self, device_id: int) -> List[Dict[str, Any]]:
        conn = self.connect()
        try:
            cur = conn.execute("SELECT * FROM allowlist WHERE device_id = ?", (device_id,))
            return rows_to_list(cur.fetchall())
        finally:
            conn.close()

    # Scans
    def create_scan(self, requested_by: int = None, nmap_args: str = "") -> int:
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT INTO scans (requested_by, status, nmap_args, started_at) VALUES (?, 'running', ?, datetime('now'))",
                (requested_by, nmap_args),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    def finish_scan(self, scan_id: int, status: str = "completed") -> None:
        conn = self.connect()
        try:
            conn.execute("UPDATE scans SET status = ?, finished_at = datetime('now') WHERE id = ?", (status, scan_id))
            conn.commit()
        finally:
            conn.close()

    # Scan results
    def add_scan_result(self, scan_id: int, ip_address: str, port: int, protocol: str, state: str, service: str = "", product: str = "", version: str = "", extrainfo: str = "", hostname: str = "", device_id: int = None) -> int:
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT INTO scan_results (scan_id, device_id, ip_address, hostname, protocol, port, state, service, product, version, extrainfo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, device_id, ip_address, hostname, protocol, port, state, service, product, version, extrainfo),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    # Findings
    def upsert_finding(self, device_id: int, ip_address: str, port: int, protocol: str, finding_type: str, severity: str, verdict: str, reason: str = "", scan_id: int = None) -> int:
        conn = self.connect()
        try:
            # Try update first
            cur = conn.execute(
                "SELECT id, occurrence_count FROM findings WHERE device_id = ? AND port = ? AND protocol = ? AND finding_type = ?",
                (device_id, port, protocol, finding_type),
            )
            row = cur.fetchone()
            if row:
                new_count = (row["occurrence_count"] or 1) + 1
                conn.execute(
                    "UPDATE findings SET last_seen_scan = ?, last_seen_at = datetime('now'), occurrence_count = ?, severity = ?, verdict = ?, reason = ?, status = 'open' WHERE id = ?",
                    (scan_id, new_count, severity, verdict, reason, row["id"]),
                )
                conn.commit()
                return row["id"]
            else:
                cur2 = conn.execute(
                    "INSERT INTO findings (scan_id, device_id, ip_address, port, protocol, finding_type, severity, verdict, reason, first_seen_scan, last_seen_scan, occurrence_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                    (scan_id, device_id, ip_address, port, protocol, finding_type, severity, verdict, reason, scan_id, scan_id),
                )
                conn.commit()
                return cur2.lastrowid
        finally:
            conn.close()

    # Audit log
    def log_audit(self, action: str, target_ip: str = "", actor_id: int = None, details: Dict[str, Any] = None) -> int:
        import json
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT INTO audit_log (actor_id, action, target_ip, details_json) VALUES (?, ?, ?, ?)",
                (actor_id, action, target_ip, json.dumps(details or {})),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Baseline comparison / drift
    # ------------------------------------------------------------------
    def previous_scan_results(self, device_id: int, before_scan_id: int):
        """Return (scan_id, rows) for the most recent earlier scan of this device.

        Returns (None, []) when this is the first scan, so callers can tell
        "new listener" apart from "known listener".
        """
        conn = self.connect()
        try:
            prev = conn.execute(
                "SELECT DISTINCT scan_id FROM scan_results "
                "WHERE device_id = ? AND scan_id < ? ORDER BY scan_id DESC LIMIT 1",
                (device_id, before_scan_id),
            ).fetchone()
            if not prev:
                return None, []
            sid = prev["scan_id"]
            rows = conn.execute(
                "SELECT * FROM scan_results WHERE scan_id = ? AND device_id = ?",
                (sid, device_id),
            ).fetchall()
            return sid, rows_to_list(rows)
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Global denylist
    # ------------------------------------------------------------------
    def list_denylist(self) -> List[Dict[str, Any]]:
        conn = self.connect()
        try:
            return rows_to_list(conn.execute("SELECT * FROM denylist ORDER BY ip_address").fetchall())
        finally:
            conn.close()

    def add_denylist_entry(self, ip_address: str, reason: str = "", created_by: str = "") -> int:
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT OR IGNORE INTO denylist (ip_address, reason, created_by) VALUES (?, ?, ?)",
                (ip_address, reason, created_by),
            )
            conn.commit()
            return cur.lastrowid or 0
        finally:
            conn.close()

    def delete_denylist_entry(self, entry_id: int) -> None:
        conn = self.connect()
        try:
            conn.execute("DELETE FROM denylist WHERE id = ?", (entry_id,))
            conn.commit()
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Users (administration)
    # ------------------------------------------------------------------
    def list_users(self) -> List[Dict[str, Any]]:
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT u.id, u.username, u.active, u.created_at, "
                "u.must_change_password, r.name AS role_name "
                "FROM users u JOIN roles r ON r.id = u.role_id ORDER BY u.username"
            ).fetchall()
            return rows_to_list(rows)
        finally:
            conn.close()

    def list_roles(self) -> List[Dict[str, Any]]:
        conn = self.connect()
        try:
            return rows_to_list(conn.execute("SELECT * FROM roles ORDER BY id").fetchall())
        finally:
            conn.close()

    def set_user_active(self, user_id: int, active: bool) -> None:
        conn = self.connect()
        try:
            conn.execute("UPDATE users SET active = ? WHERE id = ?", (1 if active else 0, user_id))
            conn.commit()
        finally:
            conn.close()

    def set_user_role(self, user_id: int, role_id: int) -> None:
        conn = self.connect()
        try:
            conn.execute("UPDATE users SET role_id = ? WHERE id = ?", (role_id, user_id))
            conn.commit()
        finally:
            conn.close()

    def set_user_password(self, user_id: int, password_hash: str, salt: str) -> None:
        conn = self.connect()
        try:
            conn.execute(
                "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
                (password_hash, salt, user_id),
            )
            conn.commit()
        finally:
            conn.close()

    def set_user_must_change(self, user_id: int, flag: bool) -> None:
        """Mark (or clear) the forced password-change requirement."""
        conn = self.connect()
        try:
            conn.execute(
                "UPDATE users SET must_change_password = ? WHERE id = ?",
                (1 if flag else 0, user_id),
            )
            conn.commit()
        finally:
            conn.close()

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT u.*, r.name AS role_name FROM users u "
                "JOIN roles r ON r.id = u.role_id WHERE u.id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Service risk overrides (the editable risk table)
    # ------------------------------------------------------------------
    def list_risk_overrides(self) -> List[Dict[str, Any]]:
        conn = self.connect()
        try:
            return rows_to_list(conn.execute(
                "SELECT * FROM risk_overrides ORDER BY service").fetchall())
        finally:
            conn.close()

    def set_risk_override(self, service: str, risk: int, updated_by: str = "") -> None:
        conn = self.connect()
        try:
            conn.execute(
                "INSERT INTO risk_overrides (service, risk, updated_by, updated_at) "
                "VALUES (?, ?, ?, datetime('now')) "
                "ON CONFLICT(service) DO UPDATE SET risk = excluded.risk, "
                "updated_by = excluded.updated_by, updated_at = datetime('now')",
                (service.lower().strip(), int(risk), updated_by),
            )
            conn.commit()
        finally:
            conn.close()

    def delete_risk_override(self, service: str) -> None:
        conn = self.connect()
        try:
            conn.execute("DELETE FROM risk_overrides WHERE service = ?",
                         (service.lower().strip(),))
            conn.commit()
        finally:
            conn.close()
