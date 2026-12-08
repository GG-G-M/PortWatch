"""Discovery tests: engine detection, service normalisation, warning shape.

Everything here is offline - no packets leave the machine. The functions that
would touch the network (nmap_path, npcap_installed) are pointed at temporary
folders so the assertions do not depend on what is installed locally.
"""
from core import discovery, scan_service


# --------------------------------------------------------------------------
# portable Nmap detection
# --------------------------------------------------------------------------
def test_version_key_orders_nmap_releases():
    names = ["nmap-7.80", "nmap-7.92", "nmap-7.9"]
    ordered = sorted(names, key=discovery._version_key, reverse=True)
    assert ordered[0] == "nmap-7.92"
    assert ordered[-1] == "nmap-7.9"


def test_version_key_survives_junk():
    assert discovery._version_key("nonsense") == (0,)
    assert discovery._version_key("") == (0,)


def test_portable_nmap_finds_newest_unpacked_build(tmp_path, monkeypatch):
    for version in ("nmap-7.80", "nmap-7.92", "nmap-7.70"):
        folder = tmp_path / version
        folder.mkdir()
        (folder / "nmap.exe").write_text("stub")
    monkeypatch.setattr(discovery, "PORTABLE_ROOTS", [str(tmp_path)])
    assert discovery.portable_nmap() == str(tmp_path / "nmap-7.92" / "nmap.exe")


def test_portable_nmap_accepts_a_bare_exe(tmp_path, monkeypatch):
    (tmp_path / "nmap.exe").write_text("stub")
    monkeypatch.setattr(discovery, "PORTABLE_ROOTS", [str(tmp_path)])
    assert discovery.portable_nmap() == str(tmp_path / "nmap.exe")


def test_portable_nmap_returns_none_when_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(discovery, "PORTABLE_ROOTS", [str(tmp_path)])
    assert discovery.portable_nmap() is None


def test_nmap_path_prefers_the_system_search(monkeypatch):
    monkeypatch.setattr(discovery.shutil, "which", lambda name: r"C:\fake\nmap.exe")
    monkeypatch.setattr(discovery, "PORTABLE_ROOTS", [])
    assert discovery.nmap_path() == r"C:\fake\nmap.exe"


def test_nmap_path_falls_back_to_portable_when_not_on_path(tmp_path, monkeypatch):
    (tmp_path / "nmap-7.92").mkdir()
    (tmp_path / "nmap-7.92" / "nmap.exe").write_text("stub")
    monkeypatch.setattr(discovery.shutil, "which", lambda name: None)
    monkeypatch.setattr(discovery, "NMAP_FALLBACK_PATHS", [])
    monkeypatch.setattr(discovery, "PORTABLE_ROOTS", [str(tmp_path)])
    assert discovery.nmap_path() == str(tmp_path / "nmap-7.92" / "nmap.exe")


def test_nmap_path_is_none_when_nothing_exists(monkeypatch):
    monkeypatch.setattr(discovery.shutil, "which", lambda name: None)
    monkeypatch.setattr(discovery, "NMAP_FALLBACK_PATHS", [])
    monkeypatch.setattr(discovery, "PORTABLE_ROOTS", [])
    assert discovery.nmap_path() is None


def test_npcap_installed_accepts_the_npcap_subfolder(monkeypatch):
    """Npcap 1.x keeps wpcap.dll in System32\\Npcap, not System32.

    Only that one path is made to "exist", so the assertion proves the real
    function looks in the right place rather than at System32\\wpcap.dll.
    """
    probe = r"C:\Windows\System32\Npcap\wpcap.dll"
    monkeypatch.setattr(discovery.os.path, "exists", lambda path: path == probe)
    assert discovery.npcap_installed() is True


def test_npcap_installed_is_false_when_no_dll_present(monkeypatch):
    monkeypatch.setattr(discovery.os.path, "exists", lambda path: False)
    expected = True if not discovery.sys.platform.startswith("win") else False
    assert discovery.npcap_installed() is expected


# --------------------------------------------------------------------------
# service naming
# --------------------------------------------------------------------------
def test_tls_web_ports_are_reported_as_https():
    row = scan_service._normalise_service({"port": 443, "service": "http"})
    assert row["service"] == "https"
    row = scan_service._normalise_service({"port": 8443, "service": "ssl/http"})
    assert row["service"] == "https"


def test_plain_http_is_left_alone():
    row = scan_service._normalise_service({"port": 80, "service": "http"})
    assert row["service"] == "http"
    row = scan_service._normalise_service({"port": 8080, "service": "http-proxy"})
    assert row["service"] == "http-proxy"


def test_normalise_handles_missing_service():
    row = scan_service._normalise_service({"port": 443, "service": ""})
    assert row["service"] == ""


# --------------------------------------------------------------------------
# nmap command shape
# --------------------------------------------------------------------------
def test_nmap_command_skips_host_discovery():
    args = scan_service._nmap_command("nmap", "192.168.1.10", "quick")
    assert "-Pn" in args, "a ping-blocking host must still be scanned"
    assert args[-1] == "192.168.1.10"
    assert "-p" in args


def test_nmap_command_uses_top_ports_for_the_named_preset():
    args = scan_service._nmap_command("nmap", "192.168.1.10", "top1000")
    assert "--top-ports" in args and "1000" in args


def test_nmap_command_full_range():
    args = scan_service._nmap_command("nmap", "192.168.1.10", "full")
    assert "-p-" in args


# --------------------------------------------------------------------------
# isolation warning
# --------------------------------------------------------------------------
def test_isolation_warning_lists_actionable_hints():
    hosts = [{"is_self": True, "is_gateway": False}, {"is_self": False, "is_gateway": True}]
    info = {"subnet": "192.168.1.0/24", "ip": "192.168.1.4", "gateway": "192.168.1.1"}
    warning = discovery.isolation_warning(hosts, info)
    assert warning["count"] == 0
    assert len(warning["hints"]) >= 3
    assert any("AP Isolation" in hint or "isolation" in hint.lower() for hint in warning["hints"])


def test_isolation_warning_covers_hotspots_and_vpns():
    hosts = [{"is_self": True, "is_gateway": False}]
    info = {"subnet": "192.168.43.0/24", "ip": "192.168.43.5", "gateway": "192.168.43.1"}
    warning = discovery.isolation_warning(hosts, info)
    text = " ".join(warning["hints"]).lower()
    assert "hotspot" in text, "a phone hotspot is the most common demo surprise"
    assert "vpn" in text or "virtual" in text


# --------------------------------------------------------------------------
# network checklist (built from the adapter this machine reports)
# --------------------------------------------------------------------------
def test_network_checklist_warns_about_a_virtual_adapter():
    info = {"subnet": "10.0.0.0/24", "gateway": "10.0.0.1",
            "adapter": "Tailscale", "wireless": False, "virtual": True}
    checklist = discovery.network_checklist(info)
    levels = [c["level"] for c in checklist["checks"]]
    assert "warning" in levels
    assert any("virtual" in c["text"].lower() for c in checklist["checks"])


def test_network_checklist_names_the_wifi_network():
    info = {"subnet": "192.168.1.0/24", "gateway": "192.168.1.1",
            "adapter": "Wi-Fi", "wireless": True, "virtual": False, "ssid": "Cafe Wifi"}
    checklist = discovery.network_checklist(info)
    assert any("Cafe Wifi" in c["text"] for c in checklist["checks"])


def test_network_checklist_covers_wired_and_always_gives_advice():
    info = {"subnet": "10.0.0.0/24", "gateway": "10.0.0.1",
            "adapter": "Ethernet", "wireless": False, "virtual": False, "ssid": ""}
    checklist = discovery.network_checklist(info)
    assert len(checklist["checks"]) >= 3
    text = " ".join(c["text"] for c in checklist["checks"]).lower()
    assert "ethernet" in text or "wired" in text
    assert any(c["level"] == "tip" for c in checklist["checks"])

