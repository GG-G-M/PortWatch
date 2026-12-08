# PortWatch background scheduler
"""Re-runs saved scans on their interval.

Deliberately small: one daemon thread that wakes every 30 seconds, looks at
the `schedules` table and starts a scan for any row that is due. It reuses the
normal scan pipeline, so the gate, allowlist and findings rules are identical
to a manual scan. No external job runner, no dependency.
"""
import datetime
import time

from config import Config
from core import scan_service
from core.db import DB

TICK_SECONDS = 30


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _parse(value: str):
    if not value:
        return None
    try:
        dt = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def tick(db_path: str = None) -> int:
    """Start every due schedule. Returns how many scans were started."""
    db = DB(db_path or Config.DATABASE)
    started = 0
    try:
        conn = db.connect()
    except Exception:
        return 0
    try:
        try:
            rows = conn.execute("SELECT * FROM schedules WHERE enabled = 1").fetchall()
        except Exception:
            return 0
    finally:
        conn.close()

    now = _utcnow()
    for row in rows:
        last = _parse(row["last_run"])
        due = last is None or (now - last).total_seconds() >= int(row["interval_minutes"]) * 60
        if not due:
            continue
        try:
            targets = scan_service.expand_targets(row["target"])
            if not targets:
                continue
            label = f"engine={row['engine']} · {row['port_spec']} · {len(targets)} target(s)"
            scan_id = db.create_scan(requested_by=row["created_by"], nmap_args=label)
            db.log_audit("SCAN_SCHEDULED", actor_id=row["created_by"],
                         details={"scan_id": scan_id, "schedule_id": row["id"],
                                  "target": row["target"]})
            scan_service.start_background(scan_id, targets, row["port_spec"],
                                          row["engine"], row["created_by"])
            conn = db.connect()
            try:
                conn.execute("UPDATE schedules SET last_run = ? WHERE id = ?",
                             (now.isoformat().replace("+00:00", "Z"), row["id"]))
                conn.commit()
            finally:
                conn.close()
            started += 1
        except Exception:
            continue
    return started


def run_forever(app):
    """Thread body. Never lets one bad tick kill the scheduler."""
    while True:
        try:
            with app.app_context():
                tick()
        except Exception:
            pass
        time.sleep(TICK_SECONDS)