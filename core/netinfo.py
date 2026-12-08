# PortWatch network context detection (stdlib only, offline safe)
"""Work out which network this machine is actually on.

Nothing here scans anything. It answers three questions the scanner needs:
what is my address, what subnet am I in, and what does my ARP/neighbour
table already know about.
"""
import ipaddress
import re
import socket
import subprocess
import sys

_MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})")
_IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")

# Adapter names Windows gives a wireless NIC, and the names that mean the
# "network" is really a tunnel or a virtual switch (so it is not the LAN we
# think it is).
_WIRELESS_HINTS = ("wi-fi", "wifi", "wireless", "wlan")
_VIRTUAL_HINTS = ("vpn", "hyper-v", "vmware", "virtualbox", "tailscale",
                  "wireguard", "tap-windows", "wsl", "loopback", "bluetooth",
                  "teredo", "isatap", "npcap loopback", "vethernet")


def _windows_adapter_blocks(out):
    """Split `ipconfig` output into one dict per adapter.

    Each block carries the adapter name, its IPv4 address, subnet mask and
    default gateway. Parsing them together is what lets us read the *real*
    prefix length instead of assuming /24 - a phone hotspot can be a /28.
    """
    blocks = []
    current = None
    for line in out.splitlines():
        stripped = line.strip()
        low = stripped.lower()
        if low.endswith(":") and "adapter" in low:
            name = re.sub(r"^.*?adapter\s+", "", stripped[:-1], flags=re.IGNORECASE)
            current = {"adapter": name or stripped[:-1], "ipv4": "",
                       "mask": "", "gateway": ""}
            blocks.append(current)
            continue
        if current is None:
            continue
        if "ipv4" in low:
            match = _IP_RE.search(stripped)
            if match:
                current["ipv4"] = match.group(1)
        elif "subnet mask" in low:
            match = _IP_RE.search(stripped)
            if match:
                current["mask"] = match.group(1)
        elif "default gateway" in low:
            match = _IP_RE.search(stripped)
            if match and not current["gateway"]:
                current["gateway"] = match.group(1)
    return blocks


def prefix_from_mask(mask):
    """'255.255.255.0' -> 24. 0 when the mask is missing or unparseable."""
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except (ValueError, ipaddress.NetmaskValueError):
        return 0


def is_wireless(adapter):
    return any(hint in (adapter or "").lower() for hint in _WIRELESS_HINTS)


def is_virtual(adapter):
    return any(hint in (adapter or "").lower() for hint in _VIRTUAL_HINTS)


def ssid():
    """The Wi-Fi network name, or '' when not on Wi-Fi."""
    if not sys.platform.startswith("win"):
        return (_run(["iwgetid", "-r"]) or "").strip()
    out = _run(["netsh", "wlan", "show", "interfaces"])
    for line in out.splitlines():
        # 'SSID : name' but not 'BSSID : mac'
        if re.match(r"^\s*SSID\s*:", line):
            return line.split(":", 1)[1].strip()
    return ""


def _run(cmd, timeout=8):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.stdout or ""
    except Exception:
        return ""


def local_ipv4():
    """Best local address: the one the OS would use to reach the outside world."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(1.0)
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


def subnet_for(ip, prefix=24):
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        return "127.0.0.0/8"


def default_gateway():
    if sys.platform.startswith("win"):
        out = _run(["ipconfig"])
        for line in out.splitlines():
            if "Default Gateway" in line:
                found = _IP_RE.search(line)
                if found:
                    return found.group(1)
        out = _run(["route", "print", "-4"])
        for line in out.splitlines():
            match = re.match(r"\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})", line)
            if match:
                return match.group(1)
    else:
        out = _run(["ip", "route", "show", "default"])
        found = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
        if found:
            return found.group(1)
    return ""


def adapter_name(ip):
    """Name of the adapter holding `ip` (e.g. 'Wi-Fi')."""
    if not sys.platform.startswith("win"):
        out = _run(["ip", "addr"])
        current = ""
        for line in out.splitlines():
            if re.match(r"^\d+:\s+", line):
                current = line.split(":", 2)[1].strip()
            if ip in line and current:
                return current
        return ""

    # ipconfig prints "Wireless LAN adapter Wi-Fi:" followed by a blank line and
    # then the addresses, so walk the output and remember the last adapter header.
    out = _run(["ipconfig"])
    current = ""
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.lower().endswith(":") and "adapter" in stripped.lower():
            label = re.sub(r"^.*?adapter\s+", "", stripped[:-1], flags=re.IGNORECASE)
            current = label or stripped[:-1]
            continue
        if current and ip in stripped and "ipv4" in stripped.lower():
            return current
    return ""


def arp_table():
    """Every neighbour the OS knows: {ip: {'mac': ..., 'type': ...}}.

    On Windows the ARP cache is only filled for hosts this machine has
    actually tried to talk to, so callers sweep first and read afterwards.
    """
    entries = {}
    if sys.platform.startswith("win"):
        out = _run(["arp", "-a"])
        for line in out.splitlines():
            ip_match = _IP_RE.match(line.strip())
            mac_match = _MAC_RE.search(line)
            if ip_match and mac_match:
                entries[ip_match.group(1)] = {
                    "mac": mac_match.group(1).lower().replace("-", ":"),
                    "type": line.split()[-1].lower(),
                }
    else:
        out = _run(["ip", "neigh", "show"])
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            ip_match = _IP_RE.match(parts[0])
            mac = next((p for p in parts if _MAC_RE.match(p)), "")
            if ip_match and mac:
                entries[ip_match.group(1)] = {
                    "mac": mac.lower().replace("-", ":"),
                    "type": parts[-1].lower(),
                }
    return entries


def arp_for_subnet(network, entries=None):
    """Filter an ARP table down to one subnet."""
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return {}
    entries = entries if entries is not None else arp_table()
    kept = {}
    for ip, info in entries.items():
        try:
            if ipaddress.ip_address(ip) in net:
                kept[ip] = info
        except ValueError:
            continue
    return kept


def interface_info(prefix=None):
    """One dict describing this machine's active IPv4 network.

    `prefix` is available for callers that want to force a mask. Left as None,
    the real subnet mask of the adapter is read from the OS, so a /28 phone
    hotspot is not mistaken for a /24. `wireless` and `ssid` are what let the
    launcher tell one Wi-Fi network from another.
    """
    ip = local_ipv4()
    adapter = ""
    mask = ""
    gateway = ""
    if sys.platform.startswith("win"):
        for block in _windows_adapter_blocks(_run(["ipconfig"])):
            if block["ipv4"] == ip:
                adapter = block["adapter"]
                mask = block["mask"]
                gateway = block["gateway"]
                break
        if not gateway:
            gateway = default_gateway()
    else:
        adapter = adapter_name(ip)
        gateway = default_gateway()

    detected = prefix or prefix_from_mask(mask) or 24
    wireless = is_wireless(adapter)
    return {
        "ip": ip,
        "subnet": subnet_for(ip, detected),
        "prefix": detected,
        "gateway": gateway,
        "adapter": adapter,
        "wireless": wireless,
        "virtual": is_virtual(adapter),
        "ssid": ssid() if wireless else "",
        "platform": "windows" if sys.platform.startswith("win") else sys.platform,
    }
