"""Site profiles: one database per network.

Everything here runs on a temporary folder - no network calls and nothing
touches the live `instance/` or `sites/` folders. The point of these tests is
the guarantee that makes the feature worth having: the same network always
resolves to the same database, and two different networks never share one.
"""
import os

from core import netinfo, sites


def _home():
    return {"ip": "192.168.1.4", "subnet": "192.168.1.0/24", "prefix": 24,
            "gateway": "192.168.1.1", "adapter": "Wi-Fi",
            "wireless": True, "virtual": False, "ssid": "HomeWifi"}


def _lab():
    return {"ip": "10.10.0.7", "subnet": "10.10.0.0/24", "prefix": 24,
            "gateway": "10.10.0.1", "adapter": "Ethernet",
            "wireless": False, "virtual": False, "ssid": ""}


def test_first_visit_creates_a_profile(tmp_path):
    root = str(tmp_path / "sites")
    site_dir, meta, created = sites.find_or_create(root, _home())
    assert created is True
    assert os.path.isdir(site_dir)
    assert meta["name"] == "HomeWifi"
    assert os.path.exists(os.path.join(site_dir, sites.SITE_FILE))


def test_second_visit_reuses_the_same_database(tmp_path):
    root = str(tmp_path / "sites")
    first_dir, _, first_created = sites.find_or_create(root, _home())
    second_dir, _, second_created = sites.find_or_create(root, _home())
    assert first_created is True
    assert second_created is False
    assert first_dir == second_dir
    assert len(sites.list_sites(root)) == 1


def test_two_networks_get_two_databases(tmp_path):
    root = str(tmp_path / "sites")
    home_dir, _, _ = sites.find_or_create(root, _home())
    lab_dir, _, _ = sites.find_or_create(root, _lab())
    assert home_dir != lab_dir
    assert len(sites.list_sites(root)) == 2


def test_existing_lookup_never_creates(tmp_path):
    root = str(tmp_path / "sites")
    assert sites.find_existing(root, _home()) is None
    sites.find_or_create(root, _home())
    found = sites.find_existing(root, _home())
    assert found is not None and found["name"] == "HomeWifi"


def test_ssid_match_is_case_insensitive(tmp_path):
    root = str(tmp_path / "sites")
    sites.find_or_create(root, _home())
    renamed = dict(_home(), ssid="homewifi")
    found = sites.find_existing(root, renamed)
    assert found is not None, "the same Wi-Fi network must not create a second profile"


def test_find_by_name_matches_folder_or_display_name(tmp_path):
    root = str(tmp_path / "sites")
    site_dir, meta, _ = sites.find_or_create(root, _home())
    by_folder = sites.find_by_name(root, os.path.basename(site_dir))
    by_display = sites.find_by_name(root, "HomeWifi")
    assert by_folder is not None and by_display is not None
    assert by_folder["_dir"] == by_display["_dir"] == site_dir
    assert sites.find_by_name(root, "nope") is None


def test_describe_mentions_the_network(tmp_path):
    root = str(tmp_path / "sites")
    _, meta, _ = sites.find_or_create(root, _home())
    text = sites.describe(meta)
    assert "192.168.1.0/24" in text
    assert "HomeWifi" in text
    assert "192.168.1.1" in text


def test_wired_network_without_ssid_still_gets_a_name(tmp_path):
    root = str(tmp_path / "sites")
    _, meta, _ = sites.find_or_create(root, _lab())
    assert meta["name"] == "Network 10.10.0.0/24"


# --------------------------------------------------------------------------
# netinfo helpers the profile fingerprint depends on
# --------------------------------------------------------------------------
def test_prefix_from_mask_reads_the_real_mask():
    assert netinfo.prefix_from_mask("255.255.255.0") == 24
    assert netinfo.prefix_from_mask("255.255.255.240") == 28   # a phone hotspot
    assert netinfo.prefix_from_mask("") == 0
    assert netinfo.prefix_from_mask("not-a-mask") == 0


def test_wireless_and_virtual_adapter_names():
    assert netinfo.is_wireless("Wireless LAN adapter Wi-Fi")
    assert not netinfo.is_wireless("Ethernet adapter Ethernet")
    assert netinfo.is_virtual("Ethernet adapter vEthernet (Default Switch)")
    assert netinfo.is_virtual("Tailscale")
    assert not netinfo.is_virtual("Wi-Fi")


def test_fingerprint_uses_ssid_subnet_and_gateway():
    fp = sites.fingerprint(_home())
    assert fp["ssid"] == "HomeWifi"
    assert fp["subnet"] == "192.168.1.0/24"
    assert fp["gateway"] == "192.168.1.1"
    assert fp["wireless"] is True
