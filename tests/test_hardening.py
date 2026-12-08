"""Regression tests for the 2026-11-24 demo-safety batch."""
import sqlite3

from app import create_app
from core.db import init_db


def test_schema_includes_new_tables(tmp_path):
    """Old databases predate schedules/denylist; init_db must create them."""
    db_path = str(tmp_path / "schema.db")
    init_db(db_path)
    conn = sqlite3.connect(db_path)
    try:
        names = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert {"roles", "users", "devices", "schedules", "denylist"} <= names


def test_post_without_csrf_is_rejected():
    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "admin"
        sess["role_name"] = "Administrator"
        sess["_csrf"] = "known-token"
    r = client.post("/denylist/add", data={"ip_address": "192.0.2.99", "reason": "x"})
    assert r.status_code == 400


def test_login_page_does_not_print_default_password():
    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()
    html = client.get("/login").get_data(as_text=True)
    assert "admin123" not in html