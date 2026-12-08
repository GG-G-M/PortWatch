# PortWatch host discovery
"""Find the devices on a local network.

The important trick is ARP. Modern phones ignore ICMP echo and most desktop
firewalls drop it on public networks, so a ping sweep reports almost nothing.
ARP happens below IP: every device that is physically on the same segment
must answer it to receive any traffic at all. So we poke each address (a
throwaway UDP datagram is enough), then read the machine's ARP table. That
list is the real device list.

Order of evidence, strongest first:
  1. ARP / neighbour table  -> devices on this segment, works with firewalls
  2. Nmap ping sweep        -> adds reason + works across subnets (needs Npcap)
  3. TCP connect probes     -> catches routed hosts that block ICMP
"""
import concurrent.futures
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from typing import Callable, Dict, List, Optional

from core import netinfo
from core.portscan import ALIVE_PORTS
from config import Config

NMAP_FALLBACK_PATHS = [
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
    "/usr/bin/nmap",
    "/usr/local/bin/nmap",
]

# Where a portable (zip) Nmap is allowed to live. The zip build needs no
# installer and no administrator rights, which is the only option on a machine
# where the student cannot elevate. Newest version wins.
PORTABLE_ROOTS = [
    os.path.join(Config.BASE_DIR, "tools"),
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "nmap"),
]


def portable_nmap() -> Optional[str]:
    """A `nmap.exe` unpacked from the portable zip, newest version first."""
    if not sys.platform.startswith("win"):
        return None
    for root in PORTABLE_ROOTS:
        if not root or not os.path.isdir(root):
            continue
        direct = os.path.join(root, "nmap.exe")
        if os.path.exists(direct):
            return direct
        candidates = []
        for name in os.listdir(root):
            exe = os.path.join(root, name, "nmap.exe")
            if os.path.exists(exe):
                candidates.append((name, exe))
        if candidates:
            candidates.sort(key=lambda item: _version_key(item[0]), reverse=True)
            return candidates[0][1]
    return None


def _version_key(name: str):
    """'7.92' -> (7, 92, 0); anything unparseable sorts lowest."""
    numbers = []
    for chunk in name.replace("nmap-", "").split("."):
        digits = ""
        for ch in chunk:
            if ch.isdigit():
                digits += ch
            else:
                break
        numbers.append(int(digits) if digits else 0)
    return tuple(numbers) or (0,)


def nmap_path() -> Optional[str]:
    found = shutil.which("nmap")
    if found:
        return found
    for path in NMAP_FALLBACK_PATHS:
        if os.path.exists(path):
            return path
    return portable_nmap()


def npcap_installed() -> bool:
    """Npcap gives Nmap raw-socket/ARP access on Windows.

    Npcap 1.x keeps its DLLs in System32\\Npcap, not System32, so check both
    folders and the helper service rather than one path.
    """
    if not sys.platform.startswith("win"):
        return True
    return any(
        os.path.exists(path)
        for path in (
            r"C:\Windows\System32\Npcap\wpcap.dll",
            r"C:\Windows\System32\wpcap.dll",
            r"C:\Windows\SysWOW64\Npcap\wpcap.dll",
            r"C:\Windows\SysWOW64\wpcap.dll",
        )
    )


def _udp_poke(ips: List[str], port: int = 9, workers: int = 64) -> None:
    """One empty datagram per address. No reply is expected or wanted."""

    def poke(ip):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.05)
        try:
            sock.sendto(b"\x00", (ip, port))
        except OSError:
            pass
        finally:
            sock.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(poke, ips))


def _tcp_touch(ips: List[str], ports=None, timeout: float = 0.28,
               workers: int = 256) -> Dict[str, List[int]]:
    """Which hosts answer a TCP handshake on at least one common port."""
    ports = ports or ALIVE_PORTS
    hits: Dict[str, List[int]] = {}
    lock = threading.Lock()

    def probe(ip):
        for port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                if sock.connect_ex((ip, port)) == 0:
                    with lock:
                        hits.setdefault(ip, []).append(port)
                    return
            except OSError:
                pass
            finally:
                sock.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(probe, ips))
    return hits


def _resolve_name(ip: str, timeout: float = 0.7) -> str:
    box = {"name": ""}

    def work():
        try:
            box["name"] = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            pass

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout)
    return box["name"]


def nmap_ping_sweep(network: str, timeout: int = 120) -> Dict[str, str]:
    """Nmap -sn. Returns {ip: reason}. Empty when nmap is unavailable."""
    binary = nmap_path()
    if not binary:
        return {}
    args = [binary, "-sn", "-PE", "-PS443,80,22,62078", "--reason", "-oX", "-", network]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, OSError):
        return {}
    if proc.returncode != 0 or not proc.stdout:
        return {}
    out = {}
    try:
        root = ET.fromstring(proc.stdout.decode("utf-8", errors="replace"))
    except ET.ParseError:
        return {}
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.attrib.get("state") != "up":
            continue
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            continue
        out[addr.attrib.get("addr", "")] = status.attrib.get("reason", "nmap")
    return out


def arp_sweep(network: str, wait: float = 1.0) -> Dict[str, Dict]:
    """Force ARP resolution for every address in `network`, then read the table."""
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return {}
    if net.num_addresses > 4096:
        return {}
    hosts = [str(host) for host in net.hosts()]
    _udp_poke(hosts)
    time.sleep(wait)
    entries = netinfo.arp_table()
    kept = {}
    for ip, meta in netinfo.arp_for_subnet(str(net), entries).items():
        mac = meta.get("mac", "")
        # Skip the broadcast, multicast and "incomplete resolution" pseudo-entries
        # Windows keeps. An all-zero MAC means nothing answered within the timeout.
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "") or mac.startswith("01:00:5e"):
            continue
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address in (net.network_address, net.broadcast_address):
            continue
        kept[ip] = meta
    return kept


def discover(network: str = None, deep: bool = False,
             progress: Optional[Callable[[str], None]] = None) -> Dict:
    """Multi-method discovery. Never raises for network problems."""
    def note(message):
        if progress:
            progress(message)

    started = time.time()
    info = netinfo.interface_info()
    network = network or info["subnet"]
    info["subnet"] = network

    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts = [str(host) for host in net.hosts()]
    except ValueError:
        return {
            "ok": False,
            "error": f"'{network}' is not a valid network range.",
            "hosts": [],
            **info,
        }

    if net.num_addresses > 4096:
        return {
            "ok": False,
            "error": "Network too large. PortWatch discovers one /24 at a time.",
            "hosts": [],
            **info,
        }

    hosts_by_ip: Dict[str, Dict] = {}

    def add(ip, method, **extra):
        row = hosts_by_ip.setdefault(ip, {
            "ip": ip, "mac": "", "methods": [], "open_ports": [],
            "hostname": "", "is_self": False, "is_gateway": False,
        })
        if method not in row["methods"]:
            row["methods"].append(method)
        for key, value in extra.items():
            if key == "open_ports":
                row["open_ports"] = sorted(set(row["open_ports"]) | set(value))
            elif value:
                row[key] = value

    note("Reading the ARP table...")
    arp = arp_sweep(network)
    for ip, meta in arp.items():
        add(ip, "arp", mac=meta.get("mac", ""))

    note("Probing common ports...")
    tcp_hits = _tcp_touch(hosts)
    for ip, ports in tcp_hits.items():
        add(ip, "tcp", open_ports=ports)

    ping_reasons = {}
    if nmap_path():
        note("Running Nmap ping sweep...")
        ping_reasons = nmap_ping_sweep(network)
        for ip, reason in ping_reasons.items():
            add(ip, "nmap")
            hosts_by_ip[ip]["reason"] = reason

    if deep:
        note("Deep sweep: every address, all common ports...")
        for ip in hosts:
            found = _tcp_touch([ip], ports=[80, 443, 22, 445, 62078, 9100], timeout=0.25)
            if found:
                add(ip, "tcp", open_ports=found[ip])

    for ip, row in hosts_by_ip.items():
        row["is_self"] = ip == info["ip"]
        row["is_gateway"] = ip == info["gateway"]
        if row["is_self"]:
            row["hostname"] = socket.gethostname()
        elif row["is_gateway"]:
            row["hostname"] = _resolve_name(ip) or "router"
        elif len(hosts_by_ip) <= 32:
            row["hostname"] = _resolve_name(ip)

    ordered = sorted(hosts_by_ip.values(), key=lambda r: ipaddress.ip_address(r["ip"]))
    nmap = nmap_path()
    warnings = []
    if info.get("virtual"):
        warnings.append({
            "level": "warning",
            "title": f'The active adapter "{info.get("adapter")}" is a virtual one',
            "body": "A VPN client or a virtual switch (Hyper-V, VirtualBox, WSL, "
                    "Tailscale) is holding the route, so this scan is pointed at a "
                    "virtual network that has no real devices on it. Disconnect the "
                    "VPN or disable the adapter and scan again.",
        })
    if len(ordered) <= 2 and info["gateway"]:
        warnings.append(isolation_warning(ordered, info))
    if not nmap:
        warnings.append({
            "level": "info",
            "title": "Nmap not found - using the built-in scanner",
            "body": "Port scanning, discovery and findings all work with the built-in "
                    "engine. Installing Nmap adds service and version detection and is "
                    "what the paper documents.",
        })
    elif not ping_reasons:
        # Nmap is present but its ping sweep contributed nothing. Say so with the
        # evidence we actually have instead of guessing at the cause.
        warnings.append({
            "level": "info",
            "title": "Nmap is installed but its ping sweep found nothing",
            "body": "ARP and TCP probes above are still authoritative. If this persists "
                    "on a network where hosts are known to be up, check that Npcap is "
                    "installed in WinPcap API-compatible mode, or lower the Windows "
                    "firewall profile on this adapter.",
        })

    return {
        "ok": True,
        "network": network,
        "hosts": ordered,
        "warnings": warnings,
        "duration": round(time.time() - started, 1),
        "arp_count": len(arp),
        "tcp_count": len(tcp_hits),
        "nmap_count": len(ping_reasons),
        "nmap": bool(nmap),
        "nmap_version": nmap_short_version(nmap) if nmap else "",
        "npcap": npcap_installed(),
        "engines": [name for name, on in (
            ("arp", True), ("tcp", True), ("nmap", bool(ping_reasons)),
        ) if on],
        "checklist": network_checklist(info),
        **{k: info[k] for k in ("ip", "gateway", "adapter", "subnet", "platform",
                                "ssid", "wireless", "virtual")},
    }


def nmap_short_version(nmap: str) -> str:
    """'Nmap version 7.92 ...' -> '7.92'. Empty string if it will not run."""
    try:
        proc = subprocess.run([nmap, "--version"], capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    text = (proc.stdout or b"").decode("utf-8", errors="replace")
    match = re.search(r"Nmap version (\d+\.\d+)", text)
    return match.group(1) if match else ""


def isolation_warning(hosts: List[Dict], info: Dict) -> Dict:
    others = [h for h in hosts if not h["is_self"] and not h["is_gateway"]]
    return {
        "level": "warning",
        "title": "Only this computer and the router answered",
        "body": (
            f"PortWatch sent a probe to all {info['subnet'].split('/')[0]} addresses and "
            "only got replies from the router"
            + (" and this PC" if any(h["is_self"] for h in hosts) else "")
            + ". That is a network setting, not a scanner bug. The usual causes, in order:"
        ),
        "count": len(others),
        "hints": [
            "Client / AP isolation is on in the router. It is usually under Wireless "
            "-> Advanced ('AP Isolation', 'Wireless Isolation' or 'Client Isolation'). "
            "Turn it off and rescan.",
            "Your devices are on different SSIDs. A guest network, an 'IoT' SSID or a "
            "separate 5 GHz SSID with isolation behaves like a different LAN.",
            "The PC is wired while the phones are wireless and the router isolates the "
            "wireless bridge. Plugging the PC into a LAN port usually fixes it.",
            "On a phone hotspot the phone is the router and it hides the clients from "
            "each other by default, so nothing but the phone itself will answer.",
            "A VPN or a virtual adapter (Hyper-V, VirtualBox, WSL, Tailscale) can hold "
            "the default route, so the scan runs on a virtual network with no devices. "
            "Disconnect it and rescan.",
            "In the real lab, everything goes through one switch, so this rarely "
            "happens. Home routers are the strict ones.",
        ],
    }


def network_checklist(info: Dict) -> Dict:
    """The reads a person can make themselves when a scan looks empty.

    Everything here is built from what the machine already reported (adapter,
    subnet, gateway, SSID), so it is a list of concrete things to check rather
    than generic advice.
    """
    checks = []
    subnet = info.get("subnet") or "this network"

    if info.get("virtual"):
        checks.append({
            "level": "warning",
            "text": (
                f'The active adapter is "{info.get("adapter")}", which looks like a '
                "VPN or a virtual switch. Scans then run against that tunnel, not the "
                "real LAN. Disconnect the VPN or disable the virtual adapter, then "
                "rescan."
            ),
        })
    if info.get("wireless"):
        ssid = info.get("ssid")
        if ssid:
            checks.append({
                "level": "info",
                "text": (
                    f'You are on Wi-Fi "{ssid}". Check that the device you expect to '
                    "see is on the same SSID - guest and IoT SSIDs are usually "
                    "isolated from the main one."
                ),
            })
        else:
            checks.append({
                "level": "info",
                "text": (
                    "You appear to be on Wi-Fi but PortWatch could not read the SSID. "
                    "If you moved between networks, confirm the laptop is on the one "
                    "the devices are on."
                ),
            })
    else:
        checks.append({
            "level": "info",
            "text": (
                "A wired adapter is active. If the devices you are looking for are "
                "wireless, make sure both hang off the same router, not a separate "
                "access point on its own VLAN."
            ),
        })

    checks.append({
        "level": "info",
        "text": (
            f"The scan covers {subnet} only. Devices on another subnet, a guest "
            "network or a different VLAN are invisible unless routing lets the "
            "probe through."
        ),
    })
    if info.get("gateway"):
        checks.append({
            "level": "info",
            "text": (
                f"The router answers at {info['gateway']}. If even that is missing "
                "from a scan, the machine is not on the network you think it is."
            ),
        })
    checks.append({
        "level": "tip",
        "text": (
            "On the router itself, look under Wireless -> Advanced for 'AP "
            "Isolation', 'Client Isolation' or 'Wireless Isolation' and turn it off "
            "to let devices see each other."
        ),
    })
    return {"checks": checks}
