import ipaddress

from config import Config
from core import scan_service, netinfo, discovery
from core.db import DB, init_db


def test_expand_single_and_list():
    assert scan_service.expand_targets("192.168.1.5") == ["192.168.1.5"]
    assert scan_service.expand_targets("192.168.1.5, 192.168.1.6") == ["192.168.1.5", "192.168.1.6"]


def test_expand_cidr():
    hosts = scan_service.expand_targets("192.168.1.0/30")
    assert hosts == ["192.168.1.1", "192.168.1.2"]


def test_expand_empty():
    assert scan_service.expand_targets("") == []


def test_gate_targets_uses_sqlite_authorizations(tmp_path, monkeypatch):
    db_path = str(tmp_path / "gate.db")
    init_db(db_path)
    monkeypatch.setattr(Config, "DATABASE", db_path)
    monkeypatch.setattr(Config, "INSTANCE_DIR", str(tmp_path))

    db = DB(db_path)
    device_id = db.add_device("192.168.1.77", hostname="lab-pc")

    allowed, rejected = scan_service.gate_targets(["192.168.1.77"])
    assert allowed == []
    assert rejected[0]["code"] == 1  # MISSING_AUTHORIZATION

    db.add_authorization(device_id, authorized_by="admin", reason="test",
                         expires_at="2099-12-31T23:59:59Z")
    allowed, rejected = scan_service.gate_targets(["192.168.1.77"])
    assert len(allowed) == 1 and allowed[0]["ip"] == "192.168.1.77"
    assert rejected == []


def test_gate_rejects_unregistered_and_public(tmp_path, monkeypatch):
    db_path = str(tmp_path / "gate2.db")
    init_db(db_path)
    monkeypatch.setattr(Config, "DATABASE", db_path)
    monkeypatch.setattr(Config, "INSTANCE_DIR", str(tmp_path))

    allowed, rejected = scan_service.gate_targets(["192.168.1.88", "8.8.8.8", "nonsense"])
    assert allowed == []
    codes = sorted(item["code"] for item in rejected)
    assert codes == [2, 4, 5]


def test_store_results_creates_only_unapproved_findings(tmp_path):
    db_path = str(tmp_path / "store.db")
    init_db(db_path)
    db = DB(db_path)
    device_id = db.add_device("192.168.1.50", hostname="pc")
    db.add_allowlist_entry(device_id, 443, "tcp", "https")
    scan_id = db.create_scan(requested_by=None, nmap_args="test")

    rows = [
        {"port": 443, "protocol": "tcp", "service": "https", "product": "",
         "version": "", "extrainfo": "", "hostname": ""},
        {"port": 3389, "protocol": "tcp", "service": "ms-wbt-server", "product": "",
         "version": "", "extrainfo": "", "hostname": ""},
    ]
    stats = scan_service.store_results(db, scan_id, "192.168.1.50", device_id, rows)

    assert stats["open_ports"] == 2
    assert stats["findings"] == 1

    conn = db.connect()
    try:
        findings = [dict(r) for r in conn.execute("SELECT * FROM findings").fetchall()]
        stored = conn.execute("SELECT COUNT(*) AS c FROM scan_results").fetchone()["c"]
    finally:
        conn.close()

    assert stored == 2
    assert len(findings) == 1
    assert findings[0]["port"] == 3389
    assert findings[0]["severity"] == "high"
    assert findings[0]["finding_type"] == "unexpected_port"


def test_subnet_for():
    assert netinfo.subnet_for("192.168.1.4") == "192.168.1.0/24"
    assert netinfo.subnet_for("10.5.9.3", 16) == "10.5.0.0/16"


def test_arp_for_subnet_filters_table():
    entries = {
        "192.168.1.1": {"mac": "aa:bb:cc:dd:ee:ff", "type": "dynamic"},
        "10.0.0.5": {"mac": "11:22:33:44:55:66", "type": "dynamic"},
    }
    kept = netinfo.arp_for_subnet("192.168.1.0/24", entries)
    assert list(kept) == ["192.168.1.1"]


def test_isolation_warning_mentions_isolation():
    hosts = [{"is_self": True, "is_gateway": False}, {"is_self": False, "is_gateway": True}]
    info = {"subnet": "192.168.1.0/24", "ip": "192.168.1.4", "gateway": "192.168.1.1"}
    warning = discovery.isolation_warning(hosts, info)
    assert warning["level"] == "warning"
    assert any("isolation" in hint.lower() for hint in warning["hints"])


# --------------------------------------------------------------------------
# reachability (offline: the network calls are stubbed out)
# --------------------------------------------------------------------------
def test_host_answers_when_it_is_in_the_arp_table(monkeypatch):
    monkeypatch.setattr(netinfo, "arp_table",
                        lambda: {"192.168.1.9": {"mac": "aa:bb:cc:dd:ee:ff", "type": "dynamic"}})
    assert scan_service._host_answers("192.168.1.9") is True


def test_host_answers_false_when_arp_and_probes_are_silent(monkeypatch):
    monkeypatch.setattr(netinfo, "arp_table", lambda: {})
    monkeypatch.setattr(scan_service.portscan, "ALIVE_PORTS", ())
    assert scan_service._host_answers("192.168.1.200") is False
