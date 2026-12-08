"""Template rendering smoke tests for the profile + diagnostics UI.

These render the two pages that grew new blocks - Discover's network checklist
and the scan page's unreachable banner - with synthetic results, so the Jinja
branches are exercised without sending a single packet.
"""
import json

from app import create_app
from core import discovery, netinfo
from core.db import DB


def _admin_client(app):
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "admin"
        sess["role_name"] = "Administrator"
        sess["_csrf"] = "known"
        sess["must_change"] = False
    return client


def test_every_template_compiles():
    app = create_app()
    app.config["TESTING"] = True
    for name in app.jinja_env.list_templates():
        app.jinja_env.get_template(name)  # raises TemplateSyntaxError on a typo


def test_discover_renders_the_network_checklist(monkeypatch):
    app = create_app()
    app.config["TESTING"] = True

    info = {"ip": "192.168.1.4", "subnet": "192.168.1.0/24", "prefix": 24,
            "gateway": "192.168.1.1", "adapter": "Wi-Fi", "wireless": True,
            "virtual": False, "ssid": "Cafe Wifi", "platform": "windows"}
    monkeypatch.setattr(netinfo, "interface_info", lambda prefix=None: dict(info))
    monkeypatch.setattr(discovery, "nmap_path", lambda: None)
    monkeypatch.setattr(discovery, "discover", lambda network=None, deep=False, progress=None: {
        "ok": True, "network": "192.168.1.0/24", "hosts": [], "warnings": [],
        "duration": 0.1, "arp_count": 0, "tcp_count": 0, "nmap_count": 0,
        "nmap": False, "nmap_version": "", "npcap": False, "engines": ["arp", "tcp"],
        "checklist": discovery.network_checklist(info),
        **{k: info[k] for k in ("ip", "gateway", "adapter", "subnet", "platform",
                                "ssid", "wireless", "virtual")},
    })

    client = _admin_client(app)
    html = client.post("/discover", data={"network": "192.168.1.0/24",
                                          "csrf_token": "known"}).get_data(as_text=True)
    assert "Network checklist for this scan" in html
    assert "Cafe Wifi" in html
    assert "I can&#39;t see the other devices" in html or "see the other devices" in html


def test_scan_detail_shows_the_unreachable_banner():
    app = create_app()
    app.config["TESTING"] = True
    db = DB(app.config["DATABASE"])
    scan_id = db.create_scan(requested_by=1, nmap_args="engine builtin")
    summary = {
        "engine": "builtin", "hosts_scanned": 2, "hosts_rejected": 0,
        "hosts_with_ports": 0, "hosts_silent": 0,
        "unreachable": ["192.168.1.20", "192.168.1.21"], "hosts_unreachable": 2,
        "open_ports": 0, "findings": 0, "ports": "quick", "duration_s": 8.0,
    }
    conn = db.connect()
    try:
        conn.execute("UPDATE scans SET notes = ? WHERE id = ?",
                     (json.dumps(summary), scan_id))
        conn.commit()
    finally:
        conn.close()
    db.finish_scan(scan_id, "completed")

    client = _admin_client(app)
    html = client.get(f"/scans/{scan_id}").get_data(as_text=True)
    assert "never answered" in html
    assert "192.168.1.20" in html
    assert "Troubleshooting" in html


def _client_for(app, username, role_name):
    """A signed-in client for a real account with the given role.

    _refresh_identity re-reads the role from the database on every request, so a
    session stub alone cannot pretend to be a Viewer - the user row has to exist.
    """
    from app.auth import hash_password

    db = DB(app.config["DATABASE"])
    role_id = db.upsert_role(role_name, role_name)
    pw_hash, salt = hash_password("testing123")
    conn = db.connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, salt, role_id, "
            "active, must_change_password) VALUES (?, ?, ?, ?, 1, 0)",
            (username, pw_hash, salt, role_id),
        )
        conn.commit()
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    finally:
        conn.close()

    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = row["id"]
        sess["username"] = username
        sess["role_name"] = role_name
        sess["_csrf"] = "known"
        sess["must_change"] = False
    return client


def test_port_reference_renders_for_a_read_only_role():
    app = create_app()
    app.config["TESTING"] = True
    viewer = _client_for(app, "ports-viewer", "Viewer")

    resp = viewer.get("/ports")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Remote Desktop (RDP)" in html
    assert "3389/tcp" in html
    assert "Port reference" in html
    # The reference is a reading aid, not an administration page.
    assert viewer.get("/risk").status_code == 403


def test_findings_rows_carry_the_service_facts():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)
    html = client.get("/findings").get_data(as_text=True)
    # The seeded finding is SSH on port 22; both its name and the detail block
    # must be on the page, so the sheet needs no extra request to explain it.
    assert "Secure Shell" in html
    assert "pw-modal-facts" in html
    assert "What it does" in html


def test_risk_table_shows_what_each_service_does():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)
    html = client.get("/risk").get_data(as_text=True)
    assert "What it does" in html
    assert "Remote Desktop (RDP)" in html


def test_allowlist_form_offers_the_live_preview():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)
    html = client.get("/allowlist").get_data(as_text=True)
    assert "pw-port-facts" in html
    assert '"3389"' in html  # key in the port facts map the preview reads