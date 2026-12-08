"""Shared test setup.

Several app-level tests call ``create_app()`` without pointing
``Config.DATABASE`` at a temporary file. That meant they read — and in one case
wrote — the live ``instance/portwatch.db``. Redirecting it here, at import time,
happens before any test module imports ``app``, so even the module-level
``create_app()`` in ``app/__init__.py`` builds its schema in a scratch file.

Tests that want their own database still use ``monkeypatch.setattr(Config,
"DATABASE", ...)``; that overrides this value for the life of the test and
restores it afterwards, so the two approaches do not fight.
"""
import os
import tempfile

# Config reads this in its class body, so it has to be set before the import.
os.environ.setdefault("PORTWATCH_SCHEDULER", "0")

import pytest  # noqa: E402

from config import Config  # noqa: E402

_SCRATCH_DIR = tempfile.mkdtemp(prefix="portwatch-tests-")
_TEST_DB = os.path.join(_SCRATCH_DIR, "test.db")

Config.DATABASE = _TEST_DB
Config.ENABLE_SCHEDULER = False


def _seed(path: str) -> None:
    """Roles plus the admin account, so session-stubbed tests have real rows.

    ``_refresh_identity`` re-reads the user on every request, so a test that
    only puts ``user_id = 1`` in the session needs user 1 to exist and be active.
    """
    from app.auth import hash_password
    from core.db import DB, init_db

    init_db(path)
    db = DB(path)
    roles = {
        "Administrator": db.upsert_role("Administrator", "Full access"),
        "Lab Technician / Security Analyst": db.upsert_role(
            "Lab Technician / Security Analyst", "Scan and triage"),
        "Viewer": db.upsert_role("Viewer", "Read-only"),
    }
    pw_hash, salt = hash_password(Config.DEFAULT_ADMIN_PASSWORD)
    conn = db.connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, salt, role_id, "
            "active, must_change_password) VALUES (?, ?, ?, ?, 1, 0)",
            ("admin", pw_hash, salt, roles["Administrator"]),
        )
        conn.commit()
    finally:
        conn.close()
    _seed_history(db)


def _seed_history(db) -> None:
    """One device with two finished scans and an open finding.

    The dashboard only draws its trend chart and its clickable finding rows when
    there is history, and this scratch database used to be the live one, so those
    assertions passed by accident. Two scans and one high finding make the page
    render every element the tests look for.
    """
    device_id = db.add_device("10.0.0.9", hostname="lab-pc", location="Lab 1")
    db.add_authorization(device_id, authorized_by="tests", reason="test fixture")
    for _ in range(2):
        scan_id = db.create_scan(requested_by=1, nmap_args="engine builtin")
        db.add_scan_result(scan_id, "10.0.0.9", 22, "tcp", "open", service="ssh")
        db.add_scan_result(scan_id, "10.0.0.9", 443, "tcp", "open", service="https")
        db.finish_scan(scan_id, "completed")
        db.upsert_finding(
            device_id, "10.0.0.9", 22, "tcp", "unexpected_port", "high", "unapproved",
            "Port 22/tcp is open but not on this device's allowlist.", scan_id=scan_id)


@pytest.fixture(scope="session", autouse=True)
def scratch_database():
    """The database every bare ``create_app()`` in the suite talks to."""
    _seed(_TEST_DB)
    yield _TEST_DB