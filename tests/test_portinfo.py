"""The service knowledge base: coverage, wording, and live risk wiring.

The point of these tests is that the reference can never quietly drift from the
port map or the classifier. Every service a scan can produce must have a
description, and the number shown next to it must be the classifier's number -
including an Administrator override.
"""
from core import classifier, portinfo
from core.portscan import SERVICES


def _service_names():
    return {str(s).lower() for s in SERVICES.values() if s}


def test_every_scanned_service_has_a_description():
    missing = sorted(s for s in _service_names() if s not in portinfo.SERVICE_INFO)
    assert missing == [], f"services with no entry: {missing}"


def test_only_couchdb_is_described_without_a_port_mapping():
    """CouchDB is in RISKY_SERVICES but has no port in SERVICES. One exception,
    and it is deliberate, so a new stray key fails this test."""
    extra = sorted(s for s in portinfo.SERVICE_INFO if s not in _service_names())
    assert extra == ["couchdb"]


def test_every_entry_has_real_text_and_a_known_category():
    for service, entry in portinfo.SERVICE_INFO.items():
        for field in ("name", "what", "why", "action"):
            assert entry[field].strip(), f"{service} has an empty {field}"
        assert entry["category"] in portinfo.CATEGORY_ORDER, service


def test_every_scanned_service_is_scored():
    """No service may fall through to the unknown default of 9 any more.

    Only the literal 'unknown' entry is allowed to rely on that default.
    """
    unscored = sorted(s for s in _service_names()
                      if s not in classifier.SERVICE_RISK and s != "unknown")
    assert unscored == [], f"services still defaulting to High: {unscored}"


def test_scores_follow_the_rubric_anchors():
    """A handful of anchors, one per rubric band, so a bad edit is visible."""
    assert classifier.get_base_risk("ntp") <= 2          # discovery/time
    assert classifier.get_base_risk("smtp") in (3, 4)     # plain text, limited impact
    assert classifier.get_base_risk("ldap") in (5, 6)     # directory service
    assert classifier.get_base_risk("ms-sql-s") >= 7      # data store
    assert classifier.get_base_risk("adb-free") >= 9      # unauthenticated control
    assert classifier.get_base_risk("") == 9              # unknown stays High


def test_port_info_reads_the_live_score():
    info = portinfo.port_info("ms-wbt-server", 3389)
    assert info["name"] == "Remote Desktop (RDP)"
    assert info["ports"] == "3389/tcp"
    assert info["risk"] == classifier.get_base_risk("ms-wbt-server")
    assert info["band"] == "high"
    assert info["known"] is True
    assert info["overridden"] is False


def test_an_override_changes_what_the_page_shows(monkeypatch):
    monkeypatch.setitem(classifier._OVERRIDES, "ms-wbt-server", 2)
    info = portinfo.port_info("ms-wbt-server", 3389)
    assert info["risk"] == 2
    assert info["band"] == "low"
    assert info["overridden"] is True


def test_aliases_resolve_to_one_entry():
    assert portinfo.port_info("rdp")["name"] == portinfo.port_info("ms-wbt-server")["name"]
    assert portinfo.port_info("vncs")["name"] == portinfo.port_info("vnc")["name"]
    assert portinfo.port_info("smb")["name"] == portinfo.port_info("microsoft-ds")["name"]


def test_an_unidentified_port_is_honest_about_the_range():
    info = portinfo.port_info("mystery-service", 50001)
    assert info["known"] is False
    assert info["range"] == "dynamic"
    assert info["risk"] == 9 and info["band"] == "high"
    assert "dynamic range" in info["why"]

    well_known = portinfo.port_info("", 999)
    assert well_known["range"] == "well-known"
    assert "well-known range" in well_known["why"]


def test_port_ranges():
    assert portinfo.port_range(22) == "well-known"
    assert portinfo.port_range(3389) == "registered"
    assert portinfo.port_range(55000) == "dynamic"
    assert portinfo.port_range(None) == ""


def test_ports_label_lists_every_known_port():
    label = portinfo.ports_label("http-alt")
    assert "3000/tcp" in label and "8008/tcp" in label
    assert "8080/tcp" in portinfo.ports_label("http-proxy")
    assert portinfo.ports_label("ssh", 2222) == "2222/tcp"


def test_reference_rows_group_and_sort():
    groups = portinfo.reference_rows()
    assert [g["category"] for g in groups] == portinfo.CATEGORY_ORDER
    for group in groups:
        risks = [r["risk"] for r in group["rows"]]
        assert risks == sorted(risks, reverse=True), group["category"]
        assert group["rows"]


def test_preview_map_is_keyed_by_port():
    preview = portinfo.preview_map()
    assert preview["3389"]["name"] == "Remote Desktop (RDP)"
    assert preview["22"]["service"] == "ssh"
    assert set(preview) == {str(p) for p in SERVICES}


def test_reband_rewrites_open_findings_only(tmp_path):
    """Severity is derived, so a score change must reach open rows on screen -
    and must never rewrite the closed ones, or the version-move rule."""
    from core.db import DB, init_db

    path = str(tmp_path / "reband.db")
    init_db(path)
    db = DB(path)
    device = db.add_device("10.0.0.5", hostname="lab")
    scan = db.create_scan(nmap_args="engine builtin")
    db.add_scan_result(scan, "10.0.0.5", 135, "tcp", "open", service="msrpc",
                       device_id=device)

    # Open, and now mis-banded: msrpc is 6 (medium), recorded as high.
    db.upsert_finding(device, "10.0.0.5", 135, "tcp", "unexpected_port", "high",
                      "unapproved", "Port 135/tcp is open here.", scan_id=scan)
    # Closed history: must keep what it was recorded with.
    db.upsert_finding(device, "10.0.0.5", 53, "tcp", "unexpected_port", "high",
                      "unapproved", "Port 53/tcp is open here.", scan_id=scan)
    # Version-move finding: the medium band is its own rule, not the service score.
    db.upsert_finding(device, "10.0.0.5", 22, "tcp", "unexpected_port", "medium",
                      "unapproved", "Version changed from 1.0 to 2.0.", scan_id=scan)
    conn = db.connect()
    try:
        conn.execute("UPDATE findings SET status = 'closed' WHERE port = 53")
        conn.commit()
    finally:
        conn.close()

    assert classifier.reband_findings(path) == 1

    conn = db.connect()
    try:
        bands = {r["port"]: r["severity"]
                 for r in conn.execute("SELECT port, severity FROM findings")}
    finally:
        conn.close()
    assert bands[135] == "medium"   # re-banded from the live table
    assert bands[53] == "high"      # closed rows are history
    assert bands[22] == "medium"    # the version-move rule survived