from core import portscan


def test_parse_port_spec_single_and_list():
    assert portscan.parse_port_spec("22") == [22]
    assert portscan.parse_port_spec("22,80,443") == [22, 80, 443]
    assert portscan.parse_port_spec(" 22 , 80 ") == [22, 80]


def test_parse_port_spec_range_and_dedupe():
    assert portscan.parse_port_spec("1-5") == [1, 2, 3, 4, 5]
    assert portscan.parse_port_spec("80,80,81") == [80, 81]
    assert portscan.parse_port_spec("8000-8002,8001") == [8000, 8001, 8002]


def test_parse_port_spec_presets():
    quick = portscan.parse_port_spec("quick")
    assert 22 in quick and 443 in quick and 3389 in quick
    assert portscan.parse_port_spec("web") == [80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9443]


def test_parse_port_spec_rejects_junk():
    for junk in ("", "abc", "0", "70000"):
        try:
            ports = portscan.parse_port_spec(junk)
        except ValueError:
            continue
        # Empty string and preset fall back to quick; numeric junk filters out.
        assert ports == portscan.parse_port_spec("quick")


def test_describe_spec():
    assert "quick" in portscan.describe_spec("quick")
    assert "top 1000" in portscan.describe_spec("top1000")
    assert "custom" in portscan.describe_spec("22,80")


def test_tcp_connect_scan_finds_listening_socket():
    import socket

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    try:
        rows = portscan.tcp_connect_scan("127.0.0.1", [port], timeout=0.4, grab=False)
    finally:
        server.close()
    assert len(rows) == 1
    assert rows[0]["port"] == port
    assert rows[0]["state"] == "open"


def test_tcp_connect_scan_marks_closed_port_absent():
    rows = portscan.tcp_connect_scan("127.0.0.1", [1], timeout=0.2, grab=False)
    assert rows == []
