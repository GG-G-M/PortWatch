"""Tests for the remaining-4% batch: risk editor, alerts, host detail, forced reset."""
import sqlite3

from app import create_app
from app.routes.devices_bp import _sparkline
from config import Config
from core import classifier, notify
from core.db import DB, init_db


# --------------------------------------------------------------------------
# Risk-table overrides
# --------------------------------------------------------------------------
def test_override_changes_severity():
    classifier.clear_override("http")
    assert classifier.get_base_risk("http") == 3
    assert classifier.classify_severity("http") == "low"

    classifier.set_override("http", 9)
    assert classifier.get_base_risk("http") == 9
    assert classifier.classify_severity("http") == "high"

    classifier.clear_override("http")
    assert classifier.classify_severity("http") == "low"


def test_risk_override_roundtrip(tmp_path):
    db_path = str(tmp_path / "risk.db")
    init_db(db_path)
    db = DB(db_path)
    db.set_risk_override("http", 9, "tester")
    rows = db.list_risk_overrides()
    assert rows and rows[0]["service"] == "http" and rows[0]["risk"] == 9

    db.set_risk_override("http", 2, "tester")  # upsert
    assert db.list_risk_overrides()[0]["risk"] == 2

    db.delete_risk_override("http")
    assert db.list_risk_overrides() == []


def test_load_overrides_from_db(tmp_path):
    db_path = str(tmp_path / "load.db")
    init_db(db_path)
    DB(db_path).set_risk_override("telnet", 1)

    classifier.load_overrides(db_path)
    assert classifier.get_base_risk("telnet") == 1

    classifier.load_overrides(str(tmp_path / "absent.db"))  # missing table -> empty
    assert classifier.overrides() == {}
    assert classifier.get_base_risk("telnet") == 9


# --------------------------------------------------------------------------
# Alert threshold + email no-op
# --------------------------------------------------------------------------
def test_alert_threshold_select(monkeypatch):
    findings = [{"severity": "high"}, {"severity": "medium"}, {"severity": "low"}]

    monkeypatch.setattr(Config, "ALERT_SEVERITY", "high")
    assert notify.threshold() == "high"
    assert len(notify.select(findings)) == 1

    monkeypatch.setattr(Config, "ALERT_SEVERITY", "medium")
    assert len(notify.select(findings)) == 2

    monkeypatch.setattr(Config, "ALERT_SEVERITY", "off")
    assert notify.select(findings) == []
    assert notify.alerts_enabled() is False


def test_alert_email_is_noop_when_unconfigured(monkeypatch):
    monkeypatch.setattr(Config, "ALERT_SEVERITY", "high")
    monkeypatch.setattr(Config, "SMTP_HOST", "")
    monkeypatch.setattr(Config, "ALERT_TO", "")
    result = notify.send_email([{"severity": "high", "ip_address": "10.0.0.5", "port": 22}],
                               {"scan_id": 1})
    assert result["sent"] is False
    assert "not configured" in result["reason"]


# --------------------------------------------------------------------------
# Host-detail sparkline maths
# --------------------------------------------------------------------------
def test_sparkline_handles_empty_flat_and_varied():
    assert _sparkline([])["points"] == ""

    flat = _sparkline([4, 4, 4])
    assert flat["n"] == 3 and flat["max"] == 4 and flat["min"] == 4 and flat["last"] == 4

    varied = _sparkline([0, 5, 2])
    assert varied["last"] == 2 and varied["values"] == [0, 5, 2]
    assert varied["points"].count(" ") == 2  # three coordinate pairs


# --------------------------------------------------------------------------
# Forced password change
# --------------------------------------------------------------------------
def test_migration_adds_must_change_and_risk_table(tmp_path):
    db_path = str(tmp_path / "schema.db")
    init_db(db_path)
    conn = sqlite3.connect(db_path)
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert "must_change_password" in cols
    assert "risk_overrides" in tables


def test_must_change_redirects_everywhere_but_change_page():
    """A flagged account is held on the change-password page.

    The flag is read from the database on every request, not just at sign-in,
    so an administrator reset takes effect on the user's next click. The test
    therefore sets the row, not only the session, and restores it afterwards.
    """
    app = create_app()
    app.config["TESTING"] = True
    db = DB(app.config["DATABASE"])

    def set_flag(value):
        conn = db.connect()
        try:
            conn.execute("UPDATE users SET must_change_password = ? WHERE id = 1",
                         (1 if value else 0,))
            conn.commit()
        finally:
            conn.close()

    set_flag(True)
    try:
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = 1
            sess["username"] = "admin"
            sess["role_name"] = "Administrator"
            sess["_csrf"] = "known"
            sess["must_change"] = True

        r = client.get("/")
        assert r.status_code == 302
        assert "/account/password" in r.headers["Location"]

        # A POST is redirected too, and never reaches its handler.
        r2 = client.post("/denylist/add",
                         data={"ip_address": "192.0.2.7", "csrf_token": "known"})
        assert r2.status_code == 302
        assert "/account/password" in r2.headers["Location"]

        # Logout stays reachable so a forced user is never trapped.
        r3 = client.get("/logout")
        assert r3.status_code == 302
        assert "/account/password" not in r3.headers["Location"]
    finally:
        set_flag(False)


# --------------------------------------------------------------------------
# Login page: remember me + show/hide password
# --------------------------------------------------------------------------
def test_login_page_has_remember_and_toggle():
    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()
    html = client.get("/login").get_data(as_text=True)
    assert 'name="remember"' in html
    assert "pw-pass-toggle" in html
    assert "#i-eye" in html and "#i-eye-off" in html


def _login_client(app):
    """Create a client with a fresh CSRF token from the login page."""
    import re
    client = app.test_client()
    page = client.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    return client, token


def _seed_user(db_path, username="tester", password="secret123"):
    from app.auth import hash_password
    db = DB(db_path)
    db.upsert_role("Administrator", "Full access")
    pw_hash, salt = hash_password(password)
    conn = db.connect()
    try:
        role_id = conn.execute(
            "SELECT id FROM roles WHERE name = 'Administrator'").fetchone()["id"]
        conn.execute(
            "INSERT INTO users (username, password_hash, salt, role_id, active) "
            "VALUES (?, ?, ?, ?, 1)", (username, pw_hash, salt, role_id))
        conn.commit()
    finally:
        conn.close()


def test_remember_me_controls_session_permanence(tmp_path, monkeypatch):
    db_path = str(tmp_path / "login.db")
    monkeypatch.setattr(Config, "DATABASE", db_path)
    init_db(db_path)
    _seed_user(db_path)

    app = create_app()
    app.config["TESTING"] = True

    # Remember me checked -> permanent (survives a browser restart).
    client, token = _login_client(app)
    r = client.post("/login", data={"username": "tester", "password": "secret123",
                                    "remember": "1", "csrf_token": token})
    assert r.status_code == 302
    with client.session_transaction() as sess:
        assert sess.permanent is True

    # Remember me absent -> browser-session cookie.
    client2, token2 = _login_client(app)
    r2 = client2.post("/login", data={"username": "tester", "password": "secret123",
                                      "csrf_token": token2})
    assert r2.status_code == 302
    with client2.session_transaction() as sess:
        assert not sess.permanent


# --------------------------------------------------------------------------
# UI polish: route aliases, dashboard chart + clickable drill-downs, guide tour
# --------------------------------------------------------------------------
def _admin_client(app):
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "admin"
        sess["role_name"] = "Administrator"
        sess["_csrf"] = "known"
    return client


def test_dashboard_and_help_route_aliases():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)

    # Root and the named path both serve the dashboard.
    assert client.get("/").status_code == 200
    assert client.get("/dashboard").status_code == 200
    body = client.get("/dashboard").get_data(as_text=True)
    assert "Open ports per scan" in body

    # The guide answers on /help and its friendly aliases.
    for path in ("/help", "/glossary", "/guide"):
        assert client.get(path).status_code == 200


def test_dashboard_chart_is_two_lines_and_clickable():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)
    body = client.get("/dashboard").get_data(as_text=True)

    # The old bar chart is gone; a two-series line chart replaced it.
    assert "pw-trend-bar" not in body
    assert "pw-chart-line is-ports" in body
    assert "pw-chart-line is-findings" in body
    assert "pw-chart-hit" in body          # each point links to its scan


def test_dashboard_cards_and_rows_are_clickable():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)
    body = client.get("/dashboard").get_data(as_text=True)

    # Stat cards link out.
    assert body.count('class="pw-stat"') == 4
    assert 'href="/devices"' in body
    assert 'class="pw-stat" href="/findings?status=open"' in body
    # Risk breakdown links to filtered findings.
    assert "findings?severity=high" in body
    # Table rows carry a link target so a click resolves the finding.
    assert "data-href=" in body
    # The subnet chip explains itself and links to the guide.
    assert "pw-chip-tip" in body
    assert "/help#subnet" in body


def test_help_page_has_tour_and_glossary_links():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)
    body = client.get("/help").get_data(as_text=True)

    # The guided tour is launched from the guide page and driven by tour.js,
    # which walks the real pages instead of faking a browser on this page.
    assert 'id="tour-start"' in body
    assert "data-tour-start" in body
    assert "pw-tour-legend" in body
    assert "/static/js/tour.js" in body
    # The old scripted mock-up is gone.
    assert "pw-tour-node" not in body
    assert "pw-tour-stage" not in body
    # Glossary terms are anchor targets and cross-link to pages.
    assert 'id="subnet"' in body
    assert 'id="finding"' in body
    assert "/allowlist" in body and "/findings" in body
    # The process-flow guide and its supporting sections are present.
    assert 'id="flow"' in body
    assert 'id="gate"' in body
    assert 'id="severity"' in body
    # The redundant "every page at a glance" card is gone.
    assert "Every page at a glance" not in body
    assert "pw-jump" not in body


# --------------------------------------------------------------------------
# Findings and allowlist: pagination, the detail sheet, approve-a-port
# --------------------------------------------------------------------------
def _app_with_db(tmp_path, monkeypatch, name="lists.db"):
    """A throwaway database behind a real app, so list pages can be exercised."""
    db_path = str(tmp_path / name)
    monkeypatch.setattr(Config, "DATABASE", db_path)
    init_db(db_path)
    _seed_user(db_path, username="admin")   # actor 1 exists, so the audit log accepts writes
    app = create_app()
    app.config["TESTING"] = True
    return app, db_path


def _seed_findings(db_path, count, device_id=1, ip="10.0.0.9", first_port=9000):
    """One device plus ``count`` open findings on it."""
    db = DB(db_path)
    conn = db.connect()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip_address, hostname, location) VALUES (?, ?, ?, ?)",
            (device_id, ip, "lab-pc", "Lab"))
        for i in range(count):
            conn.execute(
                "INSERT INTO findings (device_id, ip_address, port, protocol, finding_type,"
                " severity, verdict, reason, status, occurrence_count)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (device_id, ip, first_port + i, "tcp", "unexpected_port", "high",
                 "unapproved", "Port is open but not on the allowlist", "open", 1))
        conn.commit()
    finally:
        conn.close()


def test_pager_window_clamps_and_keeps_filters():
    from app.paging import build_pager, clean_page, clean_per_page

    p = build_pager(5, 10, 200, qs="severity=high")
    assert p["pages"] == 20 and p["page"] == 5
    assert p["numbers"][0] == 1 and p["numbers"][-1] == 20
    assert None in p["numbers"]                 # the skipped pages are an ellipsis
    assert p["has_prev"] and p["has_next"]
    assert p["qs"] == "severity=high"           # paging never drops the filter

    assert build_pager(99, 10, 30)["page"] == 3        # clamps to the last page
    assert build_pager(0, 10, 30)["page"] == 1         # and to the first
    assert not build_pager(3, 10, 30)["has_next"]
    assert clean_page("nonsense") == 1
    assert clean_per_page("7") == 25 and clean_per_page("50") == 50


def test_findings_pagination_shows_a_pager(tmp_path, monkeypatch):
    app, db_path = _app_with_db(tmp_path, monkeypatch)
    _seed_findings(db_path, 12)
    client = _admin_client(app)

    body = client.get("/findings?per_page=10").get_data(as_text=True)
    assert body.count('class="pw-row-link"') == 10
    assert 'class="pw-pager"' in body
    assert "of 12" in body

    page2 = client.get("/findings?per_page=10&page=2").get_data(as_text=True)
    assert page2.count('class="pw-row-link"') == 2

    # A filtered list pages within the filter.
    filtered = client.get("/findings?severity=high&per_page=10").get_data(as_text=True)
    assert "severity=high" in filtered and "page=2" in filtered


def test_findings_page_has_detail_sheet_with_the_same_actions(tmp_path, monkeypatch):
    app, db_path = _app_with_db(tmp_path, monkeypatch)
    _seed_findings(db_path, 3)
    client = _admin_client(app)
    body = client.get("/findings").get_data(as_text=True)

    # Each row carries its own data and opens a sheet.
    assert "data-finding='" in body
    assert 'id="pw-finding-modal"' in body
    # The sheet offers the same three resolutions as the row, approve included.
    for part in ('pw-act-ack', 'pw-act-close', 'pw-act-approve', 'findings/approve'):
        assert part in body
    # The row's action column offers approve as well.
    assert 'class="pw-act-primary"' in body


def test_approving_a_finding_writes_allowlist_and_closes_it(tmp_path, monkeypatch):
    app, db_path = _app_with_db(tmp_path, monkeypatch)
    _seed_findings(db_path, 1)
    client = _admin_client(app)

    conn = DB(db_path).connect()
    try:
        fid = conn.execute("SELECT id FROM findings").fetchone()["id"]
    finally:
        conn.close()

    r = client.post("/findings/approve", data={
        "finding_id": fid, "justification": "Needed by the lab app",
        "expires_days": "30", "csrf_token": "known"})
    assert r.status_code == 302

    conn = DB(db_path).connect()
    try:
        entry = conn.execute(
            "SELECT * FROM allowlist WHERE device_id = 1 AND port = 9000").fetchone()
        finding = conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
    finally:
        conn.close()

    assert entry is not None
    assert entry["protocol"] == "tcp"
    assert entry["justification"] == "Needed by the lab app"
    assert entry["allowed_by"] == "admin"
    assert entry["expires_at"] is not None          # 30 days from now
    assert finding["status"] == "closed"
    assert "Approved 9000/tcp" in finding["note"]


def test_finding_reads_approved_once_its_port_is_allowed(tmp_path, monkeypatch):
    app, db_path = _app_with_db(tmp_path, monkeypatch, name="verdict.db")
    _seed_findings(db_path, 1)                    # port 9000, stored verdict 'unapproved'
    db = DB(db_path)
    client = _admin_client(app)

    # Before the port is allowed, the finding reads unapproved.
    before = client.get("/findings").get_data(as_text=True)
    assert 'pw-chip-unapproved">Unapproved' in before

    # Allow the port the way the allowlist page would, without touching the finding.
    db.add_allowlist_entry(1, 9000, "tcp", "myservice", allowed_by="admin")

    after = client.get("/findings").get_data(as_text=True)
    assert 'pw-chip-approved">Approved' in after
    assert 'pw-chip-unapproved">Unapproved' not in after

    # The stored row is untouched - only the display is live.
    conn = db.connect()
    try:
        stored = conn.execute("SELECT verdict FROM findings").fetchone()["verdict"]
    finally:
        conn.close()
    assert stored == "unapproved"


def test_finding_verdict_returns_to_unapproved_when_the_port_is_removed(tmp_path, monkeypatch):
    app, db_path = _app_with_db(tmp_path, monkeypatch, name="verdict2.db")
    _seed_findings(db_path, 1)
    db = DB(db_path)
    client = _admin_client(app)

    db.add_allowlist_entry(1, 9000, "tcp", "myservice", allowed_by="admin")
    assert 'pw-chip-approved">Approved' in client.get("/findings").get_data(as_text=True)

    conn = db.connect()
    try:
        conn.execute("DELETE FROM allowlist WHERE device_id = 1 AND port = 9000")
        conn.commit()
    finally:
        conn.close()

    assert 'pw-chip-unapproved">Unapproved' in client.get("/findings").get_data(as_text=True)


def test_findings_csv_and_print_carry_the_live_verdict(tmp_path, monkeypatch):
    import csv
    import io

    app, db_path = _app_with_db(tmp_path, monkeypatch, name="verdict_csv.db")
    _seed_findings(db_path, 1)
    DB(db_path).add_allowlist_entry(1, 9000, "tcp", "myservice", allowed_by="admin")
    client = _admin_client(app)

    csv_text = client.get("/reports/findings.csv").get_data(as_text=True)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert rows and rows[0]["port"] == "9000" and rows[0]["verdict"] == "approved"

    printed = client.get("/reports/print").get_data(as_text=True)
    assert "<td>approved</td>" in printed


def test_allowlist_offers_scanned_ports_plus_manual_entry(tmp_path, monkeypatch):
    app, db_path = _app_with_db(tmp_path, monkeypatch)
    _seed_findings(db_path, 1)
    client = _admin_client(app)
    body = client.get("/allowlist").get_data(as_text=True)

    # Selection first: the picker is fed the ports the last scan saw.
    assert "var portMap" in body
    assert "Other" in body                        # the manual fallback stays
    assert 'class="pw-approve-form"' in body

    # A port typed instead of chosen is accepted.
    r = client.post("/allowlist/add", data={
        "device_id": "1", "port": "__other__", "port_manual": "8443",
        "protocol": "tcp", "service": "zqx-a", "justification": "Custom",
        "csrf_token": "known"})
    assert r.status_code == 302

    conn = DB(db_path).connect()
    try:
        row = conn.execute("SELECT * FROM allowlist WHERE port = 8443").fetchone()
    finally:
        conn.close()
    assert row is not None and row["service"] == "zqx-a"

    # With a row present the list renders with its secondary-column hooks.
    listed = client.get("/allowlist").get_data(as_text=True)
    assert "pw-col-opt" in listed and "8443" in listed


def test_allowlist_filters_by_protocol_state_and_search(tmp_path, monkeypatch):
    app, db_path = _app_with_db(tmp_path, monkeypatch)
    _seed_findings(db_path, 1)
    db = DB(db_path)
    db.add_allowlist_entry(1, 80, "tcp", "zqx-a", allowed_by="admin", justification="web")
    db.add_allowlist_entry(1, 53, "udp", "zqx-b", allowed_by="admin", justification="resolver")
    db.add_allowlist_entry(1, 443, "tcp", "zqx-c", allowed_by="admin", justification="old",
                           expires_at="2000-01-01T00:00:00Z")
    client = _admin_client(app)

    only_udp = client.get("/allowlist?protocol=udp").get_data(as_text=True)
    assert "zqx-b" in only_udp and "zqx-a" not in only_udp

    only_expired = client.get("/allowlist?state=expired").get_data(as_text=True)
    assert "zqx-c" in only_expired and "zqx-a" not in only_expired
    assert "Expired" in only_expired

    searched = client.get("/allowlist?q=resolver").get_data(as_text=True)
    assert "zqx-b" in searched and "zqx-a" not in searched

