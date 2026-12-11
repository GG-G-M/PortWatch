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


# --------------------------------------------------------------------------
# Discover -> bulk "Register + authorize"
# --------------------------------------------------------------------------
_BULK_INFO = {"ip": "172.31.77.4", "subnet": "172.31.77.0/24", "prefix": 24,
              "gateway": "172.31.77.1", "adapter": "Wi-Fi", "wireless": True,
              "virtual": False, "ssid": "Home", "platform": "windows"}


def _fake_discovery(hosts):
    """A discovery result shaped like the real one, with the hosts we pass in."""
    info = _BULK_INFO
    result = {
        "ok": True, "network": "172.31.77.0/24", "hosts": hosts, "warnings": [],
        "duration": 0.2, "arp_count": len(hosts), "tcp_count": 0, "nmap_count": 0,
        "nmap": False, "nmap_version": "", "npcap": False, "engines": ["arp"],
        "checklist": discovery.network_checklist(info),
    }
    result.update({k: info[k] for k in ("ip", "gateway", "adapter", "subnet",
                                        "platform", "ssid", "wireless", "virtual")})
    return result


def _host(ip, mac="aa:bb:cc:dd:ee:00"):
    return {"ip": ip, "hostname": "", "mac": mac, "methods": ["arp"],
            "reason": "arp-response", "open_ports": [],
            "is_self": False, "is_gateway": False}


def test_discover_page_offers_bulk_selection(monkeypatch):
    app = create_app()
    app.config["TESTING"] = True
    db = DB(app.config["DATABASE"])
    # One host is already registered + authorized, one is brand new.
    done_id = db.add_device("172.31.77.10")
    db.add_authorization(done_id, authorized_by="tests", reason="fixture")

    monkeypatch.setattr(netinfo, "interface_info", lambda prefix=None: dict(_BULK_INFO))
    monkeypatch.setattr(discovery, "nmap_path", lambda: None)
    monkeypatch.setattr(discovery, "discover",
                        lambda network=None, deep=False, progress=None:
                        _fake_discovery([_host("172.31.77.10"), _host("172.31.77.11")]))

    client = _admin_client(app)
    html = client.post("/discover", data={"network": "172.31.77.0/24",
                                          "csrf_token": "known"}).get_data(as_text=True)

    assert 'id="bulk-form"' in html
    assert 'id="bulk-all"' in html
    assert "Register + authorize selected" in html
    # Only the not-yet-authorized host gets a checkbox.
    assert 'name="selected" value="172.31.77.11"' in html
    assert 'name="selected" value="172.31.77.10"' not in html


def test_bulk_register_authorizes_every_selected_host():
    app = create_app()
    app.config["TESTING"] = True
    client = _admin_client(app)

    resp = client.post("/discover/register-bulk", data={
        "selected": ["172.31.77.20", "172.31.77.21"],
        "mac__172.31.77.20": "aa:bb:cc:00:00:20",
        "host__172.31.77.20": "alpha",
        "csrf_token": "known",
    })
    assert resp.status_code == 302

    db = DB(app.config["DATABASE"])
    devices = {d["ip_address"]: d for d in db.list_devices()}
    assert devices["172.31.77.20"]["authorization_count"] == 1
    assert devices["172.31.77.21"]["authorization_count"] == 1
    # The MAC/hostname carried through from the checkbox row.
    assert db.get_device_by_ip("172.31.77.20")["hostname"] == "alpha"


def test_bulk_register_skips_already_authorized_hosts():
    app = create_app()
    app.config["TESTING"] = True
    db = DB(app.config["DATABASE"])
    done_id = db.add_device("172.31.77.30")
    db.add_authorization(done_id, authorized_by="tests", reason="fixture")

    client = _admin_client(app)
    client.post("/discover/register-bulk", data={
        "selected": ["172.31.77.30", "172.31.77.31"],
        "csrf_token": "known",
    })

    devices = {d["ip_address"]: d for d in db.list_devices()}
    assert devices["172.31.77.30"]["authorization_count"] == 1   # not doubled
    assert devices["172.31.77.31"]["authorization_count"] == 1   # newly added


def test_bulk_register_is_administrator_only():
    app = create_app()
    app.config["TESTING"] = True
    analyst = _client_for(app, "bulk-analyst", "Lab Technician / Security Analyst")

    resp = analyst.post("/discover/register-bulk", data={
        "selected": ["172.31.77.40"], "csrf_token": "known"})
    assert resp.status_code == 403

    db = DB(app.config["DATABASE"])
    assert db.get_device_by_ip("172.31.77.40") is None


# --------------------------------------------------------------------------
# Devices page: collapsible add card + per-row edit
# --------------------------------------------------------------------------
def test_devices_page_collapses_the_add_card_and_offers_edit():
    app = create_app()
    app.config["TESTING"] = True
    db = DB(app.config["DATABASE"])
    db.add_device("172.31.88.5", hostname="lab-pc", location="Lab 2",
                  criticality=2, asset_tag="IT-9", owner="Ops",
                  mac_address="aa:bb:cc:00:00:09")

    client = _admin_client(app)
    html = client.get("/devices").get_data(as_text=True)

    # The Add card is a collapsed <details> (no `open`), toggled by its summary.
    assert "pw-card pw-collapsible" in html
    assert "<details class=\"pw-card pw-collapsible\">" in html
    assert "pw-collapse-mark" in html
    # Each row offers an Edit action and carries its data for the sheet.
    assert "data-edit" in html
    assert "data-device='" in html
    assert 'id="pw-edit-modal"' in html
    assert "172.31.88.5" in html


def test_device_edit_updates_the_descriptive_fields():
    app = create_app()
    app.config["TESTING"] = True
    db = DB(app.config["DATABASE"])
    dev_id = db.add_device("172.31.88.6", hostname="before", notes="keep me")

    client = _admin_client(app)
    resp = client.post(f"/devices/{dev_id}/edit", data={
        "hostname": "after", "location": "Lab 7", "criticality": "3",
        "asset_tag": "IT-77", "owner": "Gil", "mac_address": "de:ad:be:ef:00:01",
        "csrf_token": "known"})
    assert resp.status_code == 302

    d = db.get_device_by_ip("172.31.88.6")
    assert d["hostname"] == "after"
    assert d["location"] == "Lab 7"
    assert d["criticality"] == 3
    assert d["asset_tag"] == "IT-77"
    assert d["owner"] == "Gil"
    assert d["mac_address"] == "de:ad:be:ef:00:01"
    assert d["notes"] == "keep me"   # untouched by the edit form


def test_device_edit_is_administrator_only():
    app = create_app()
    app.config["TESTING"] = True
    db = DB(app.config["DATABASE"])
    dev_id = db.add_device("172.31.88.7", hostname="keep")

    analyst = _client_for(app, "edit-analyst", "Lab Technician / Security Analyst")
    resp = analyst.post(f"/devices/{dev_id}/edit", data={
        "hostname": "changed", "csrf_token": "known"})
    assert resp.status_code == 403
    assert db.get_device_by_ip("172.31.88.7")["hostname"] == "keep"


# --------------------------------------------------------------------------
# Share / QR dialog (topbar)
# --------------------------------------------------------------------------
def test_share_dialog_renders_with_the_lan_url(monkeypatch):
    from config import Config
    monkeypatch.setattr(Config, "BIND_HOST", "0.0.0.0", raising=False)
    app = create_app()
    app.config["TESTING"] = True

    html = _admin_client(app).get("/devices").get_data(as_text=True)

    assert 'id="pw-share-btn"' in html
    assert 'id="pw-share-modal"' in html
    assert 'id="pw-qr-target"' in html
    assert 'data-url="http://' in html          # the QR encodes the LAN URL
    assert "js/qrcode.js" in html               # the offline encoder is loaded
    assert "LAN access is off" not in html


def test_share_dialog_explains_when_lan_is_off(monkeypatch):
    from config import Config
    monkeypatch.setattr(Config, "BIND_HOST", "127.0.0.1", raising=False)
    app = create_app()
    app.config["TESTING"] = True

    html = _admin_client(app).get("/devices").get_data(as_text=True)

    assert 'id="pw-share-modal"' in html
    assert "LAN access is off" in html
    assert 'id="pw-qr-target"' not in html       # no QR when nothing can reach it


def test_qrcode_asset_is_served():
    app = create_app()
    app.config["TESTING"] = True
    resp = app.test_client().get("/static/js/qrcode.js")
    assert resp.status_code == 200
    assert b"createSvgTag" in resp.data