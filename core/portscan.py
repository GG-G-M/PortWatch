# PortWatch built-in TCP port scanner (stdlib only)
"""A pure-stdlib connect scan.

This is the fallback engine so PortWatch still scans when Nmap is missing.
Nmap remains the preferred engine: it adds service/version detection and
is what the paper documents. This module covers the same ports either way.
"""
import concurrent.futures
import socket
import ssl
import re
from typing import Callable, Dict, Iterable, List, Optional

MAX_PORT = 65535


class ScanCancelled(Exception):
    """The operator cancelled the scan while this host was being scanned.

    Carries the ports found so far, so the caller can still store them before
    marking the scan cancelled. Losing a half-finished host would make the
    cancel button destroy evidence, which is the opposite of what it is for.
    """

    def __init__(self, partial=None):
        super().__init__("Scan cancelled")
        self.partial = list(partial or [])

# Port -> service name. Values match Nmap's naming so the classifier and the
# allowlist comparisons behave identically across both engines.
SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "domain", 67: "dhcp", 69: "tftp", 80: "http", 88: "kerberos-sec",
    110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc",
    137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 162: "snmptrap", 179: "bgp", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 500: "isakmp", 512: "exec",
    513: "login", 514: "shell", 515: "printer", 520: "route", 548: "afp",
    554: "rtsp", 587: "submission", 623: "asf-rmcp", 631: "ipp",
    636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s",
    1025: "NFS-or-IIS", 1080: "socks", 1194: "openvpn", 1433: "ms-sql-s",
    1434: "ms-sql-m", 1521: "oracle-tns", 1723: "pptp", 1883: "mqtt",
    1900: "upnp", 2049: "nfs", 2121: "ftp", 2222: "ssh", 2375: "docker",
    2376: "docker-s", 3000: "http-alt", 3128: "squid-http", 3260: "iscsi",
    3306: "mysql", 3389: "ms-wbt-server", 4443: "https-alt", 5000: "http-alt",
    5060: "sip", 5228: "android-gcm", 5357: "wsdapi", 5432: "postgresql",
    5555: "adb-free", 5601: "kibana", 5672: "amqp", 5900: "vnc",
    5901: "vnc", 5985: "wsman", 5986: "wsmans", 62078: "iphone-sync",
    6379: "redis", 6443: "sun-sr-https", 7000: "afs3-fileserver",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8082: "http-alt", 8088: "http-alt", 8443: "https-alt", 8888: "sun-answerbook",
    9000: "cslistener", 9090: "zeus-admin", 9100: "jetdirect", 9200: "elasticsearch",
    9300: "elasticsearch", 9443: "https-alt", 10000: "webmin", 11211: "memcache",
    27017: "mongodb", 32400: "plex", 49152: "unknown", 49153: "unknown",
    49154: "unknown", 49155: "unknown", 49156: "unknown", 49157: "unknown",
}

# Ports a phone or a modern desktop will actually answer on. Used for host
# discovery when ICMP is blocked (which it usually is).
ALIVE_PORTS = [62078, 445, 80, 443, 22, 8080, 9100, 3389]

PRESETS = {
    "quick": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 515, 631,
              993, 995, 1433, 1521, 2049, 3306, 3389, 5060, 5432, 5900, 62078,
              8000, 8080, 8443, 8888, 9100],
    "web": [80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9443],
    "common": sorted(set(list(range(1, 1025)) + [
        1080, 1194, 1433, 1434, 1521, 1723, 1883, 1900, 2049, 2121, 2222,
        2375, 2376, 3000, 3128, 3260, 3306, 3389, 4443, 5000, 5060, 5228,
        5357, 5432, 5555, 5601, 5672, 5900, 5901, 5985, 5986, 62078, 6379,
        6443, 7000, 8000, 8008, 8080, 8081, 8082, 8088, 8443, 8888, 9000,
        9090, 9100, 9200, 9300, 9443, 10000, 11211, 27017, 32400, 49152,
        49153, 49154, 49155, 49156, 49157,
    ])),
    "top1000": None,  # Nmap only (--top-ports 1000)
    "full": list(range(1, MAX_PORT + 1)),
}

WEB_PORTS = {80, 8000, 8008, 8080, 8081, 8082, 8088, 8888, 3000, 5000, 9000, 9090, 9100}
TLS_PORTS = {443, 8443, 9443, 993, 995, 465, 636, 990, 4443, 6443}


def service_for(port: int) -> str:
    return SERVICES.get(port, "")


def parse_port_spec(spec: str) -> List[int]:
    """Parse '22,80,8000-8100' (or a preset name) into a sorted port list."""
    if spec is None:
        return list(PRESETS["quick"])
    spec = str(spec).strip().lower()
    if not spec:
        return list(PRESETS["quick"])
    if spec in PRESETS:
        ports = PRESETS[spec]
        return list(ports) if ports else list(PRESETS["quick"])

    ports = set()
    for chunk in re.split(r"[,\s]+", spec):
        if not chunk:
            continue
        if "-" in chunk:
            low, _, high = chunk.partition("-")
            try:
                low_i = max(1, int(low))
                high_i = min(MAX_PORT, int(high))
            except ValueError:
                continue
            if low_i <= high_i:
                ports.update(range(low_i, high_i + 1))
        else:
            try:
                value = int(chunk)
            except ValueError:
                continue
            if 1 <= value <= MAX_PORT:
                ports.add(value)
    if not ports:
        raise ValueError(f"Could not read any port from '{spec}'")
    return sorted(ports)


def describe_spec(spec: str) -> str:
    """Human label for a port selection, for the scans table."""
    label = (spec or "quick").strip().lower()
    if label in ("quick", "web"):
        return f"{label} ports ({len(PRESETS[label])})"
    if label == "common":
        return f"top {len(PRESETS['common'])} ports"
    if label == "top1000":
        return "top 1000 ports"
    if label == "full":
        return "all 65535 ports"
    try:
        count = len(parse_port_spec(label))
    except ValueError:
        return label
    return f"custom ports ({count})"


def _grab(ip: str, port: int, timeout: float = 0.6) -> Dict[str, str]:
    """Small, polite banner grab for a port we already know is open."""
    info = {"banner": "", "product": "", "version": ""}
    try:
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=ip) as tls:
                    cert = tls.getpeercert() or {}
                    subject = dict(x[0] for x in cert.get("subject", ()) if x)
                    if subject.get("commonName"):
                        info["product"] = subject["commonName"]
            return info
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in WEB_PORTS:
                try:
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
                except OSError:
                    pass
            try:
                data = sock.recv(256)
            except (socket.timeout, OSError):
                data = b""
            if data:
                text = data.decode("utf-8", errors="replace")
                text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
                text = re.sub(r"\s+", " ", text).strip()
                info["banner"] = text.splitlines()[0][:120] if text else ""
                match = re.search(r"Server:\s*([^\r\n]+)", text, re.IGNORECASE)
                if match:
                    info["product"] = match.group(1).strip()[:60]
    except (OSError, ssl.SSLError, ValueError):
        pass
    return info


def tcp_connect_scan(ip: str, ports: Iterable[int], timeout: float = 0.9,
                     workers: int = 256, grab: bool = True,
                     progress: Optional[Callable[[int, int], None]] = None,
                     cancel: Optional[Callable[[], bool]] = None) -> List[Dict]:
    """Connect-scan `ports` on `ip`. Returns one dict per OPEN port.

    `cancel` is polled once per completed port. When it returns True the scan
    stops at that point and raises `ScanCancelled` carrying the ports found so
    far, so an operator's Cancel takes effect during a host, not only between
    hosts.
    """
    port_list = [int(p) for p in ports]
    total = len(port_list)
    results: List[Dict] = []
    done = 0

    def check(port: int):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            return port if sock.connect_ex((ip, port)) == 0 else None
        except OSError:
            return None
        finally:
            sock.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(check, port): port for port in port_list}
        for future in concurrent.futures.as_completed(futures):
            if cancel is not None and cancel():
                for pending in futures:
                    pending.cancel()
                results.sort(key=lambda r: r["port"])
                raise ScanCancelled(results)
            done += 1
            if progress and (done % 50 == 0 or done == total):
                progress(done, total)
            try:
                port = future.result()
            except Exception:
                port = None
            if port is None:
                continue
            service = service_for(port)
            row = {
                "ip": ip,
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service,
                "product": "",
                "version": "",
                "extrainfo": "",
            }
            if grab and len(results) < 40:
                extra = _grab(ip, port)
                if extra["product"]:
                    row["product"] = extra["product"]
                if extra["banner"]:
                    row["extrainfo"] = extra["banner"]
            results.append(row)

    results.sort(key=lambda r: r["port"])
    return results
