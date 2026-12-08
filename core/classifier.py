# PortWatch severity classifier (D-21)
from typing import Dict, Any, List


# Service risk table (1-10). Read by get_base_risk, banded by classify_severity.
# Values follow one rubric, so the table can be explained rather than asserted:
#
#   9-10  full remote control, or an administrative surface with no login
#    7-8  a data store, a file share, or anything that owns data
#    5-6  account, directory, routing or device-management services
#    3-4  plain-text or informational services with limited direct impact
#    1-2  public read-only, time sync, discovery
#
# A service that is not listed here - and only that - defaults to 9 (High) in
# get_base_risk, because an unknown open port cannot be judged. Any single value
# can be overridden by an Administrator from the Risk table page.
SERVICE_RISK = {
    # --- Remote access and management ---
    "ssh": 5,
    "telnet": 9,
    "telnetd": 9,
    "ms-wbt-server": 9,  # RDP
    "rdp": 9,
    "vnc": 8,
    "vncs": 8,
    "webmin": 9,
    "adb-free": 9,       # network ADB has no password
    "wsman": 7,          # WinRM
    "wsmans": 6,
    "exec": 8,           # r-services: rsh/rlogin/rexec
    "login": 8,
    "shell": 8,
    "asf-rmcp": 8,       # IPMI / BMC
    "docker": 9,         # Docker API is root on the host
    "docker-s": 8,
    # --- File sharing and transfer ---
    "ftp": 7,
    "ftp-data": 7,
    "ftps": 7,
    "tftp": 7,
    "microsoft-ds": 8,   # SMB
    "smb": 8,
    "netbios-ssn": 6,
    "nfs": 8,
    "nfs-or-iis": 4,
    "afp": 7,
    "afs3-fileserver": 7,
    "rsync": 7,
    "iscsi": 7,          # raw block storage
    # --- Databases and data stores ---
    "mysql": 7,
    "postgresql": 7,
    "ms-sql-s": 8,
    "ms-sql-m": 5,
    "oracle-tns": 7,
    "redis": 7,
    "mongodb": 7,
    "couchdb": 7,
    "elasticsearch": 8,
    "kibana": 7,
    "memcache": 8,       # no authentication at all
    # --- Web and app servers ---
    "http": 3,
    "https": 2,
    "http-alt": 4,
    "https-alt": 3,
    "http-proxy": 4,
    "squid-http": 7,     # open proxy
    "socks": 8,          # open proxy
    "sun-answerbook": 4,
    "cslistener": 4,
    "zeus-admin": 7,
    "plex": 4,
    "sun-sr-https": 8,   # Kubernetes API server
    # --- Mail ---
    "smtp": 4,
    "smtps": 3,
    "submission": 3,
    "pop3": 4,
    "pop3s": 3,
    "imap": 4,
    "imaps": 3,
    "nntp": 3,
    # --- Directory, identity and RPC ---
    "ldap": 5,
    "ldaps": 4,
    "kerberos-sec": 5,
    "domain": 3,
    "rpcbind": 6,
    "msrpc": 6,
    "netbios-ns": 5,
    "netbios-dgm": 5,
    # --- Network infrastructure and VPN ---
    "dhcp": 2,
    "ntp": 1,
    "snmp": 5,
    "snmptrap": 3,
    "bgp": 7,
    "route": 6,
    "isakmp": 6,
    "openvpn": 6,
    "pptp": 6,           # broken encryption
    "upnp": 5,           # opens router ports on request
    "sip": 5,
    "rtsp": 5,
    # --- Messaging and brokers ---
    "amqp": 7,
    "mqtt": 6,
    # --- Printing, discovery and management ---
    "printer": 5,
    "ipp": 3,
    "jetdirect": 6,
    "wsdapi": 4,
    # --- Phones and mobile ---
    "android-gcm": 2,
    "iphone-sync": 2,
}

# Operator overrides loaded from the risk_overrides table. A row here replaces
# the built-in number for that service on the next scan. Kept in memory so the
# classifier stays a pure function of (service, cache).
_OVERRIDES: Dict[str, int] = {}


def load_overrides(db_path: str = None) -> Dict[str, int]:
    """Reload the override cache from the database. Never raises.

    A missing table (older database, or a pure unit-test call) simply leaves
    the cache empty, which is exactly the shipped behaviour.
    """
    global _OVERRIDES
    try:
        from config import Config
        from core.db import DB
        db = DB(db_path or Config.DATABASE)
        conn = db.connect()
        try:
            rows = conn.execute("SELECT service, risk FROM risk_overrides").fetchall()
        finally:
            conn.close()
        _OVERRIDES = {str(r["service"]).lower().strip(): int(r["risk"]) for r in rows}
    except Exception:
        _OVERRIDES = {}
    return _OVERRIDES


def set_override(service: str, risk: int) -> None:
    """Update the in-memory cache (call after writing to the database)."""
    if service:
        _OVERRIDES[str(service).lower().strip()] = int(risk)


def clear_override(service: str) -> None:
    if service:
        _OVERRIDES.pop(str(service).lower().strip(), None)


def overrides() -> Dict[str, int]:
    return dict(_OVERRIDES)


def effective_risk_table() -> Dict[str, int]:
    """The built-in table with overrides applied, for display in the editor."""
    merged = dict(SERVICE_RISK)
    merged.update(_OVERRIDES)
    return merged


def get_base_risk(service: str) -> int:
    if not service:
        return 9  # unknown/unfingerprinted -> High
    svc = service.lower().strip()
    if svc in _OVERRIDES:
        return _OVERRIDES[svc]
    if svc in SERVICE_RISK:
        return SERVICE_RISK[svc]
    # Unknown service -> treat as high risk
    return 9


def classify_severity(service: str, verdict: str = "unapproved") -> str:
    """Classify severity band. No numeric score."""
    risk = get_base_risk(service)
    if risk >= 8:
        return "high"
    elif risk >= 4:
        return "medium"
    else:
        return "low"


def reband_findings(db_path: str = None) -> int:
    """Recompute the stored severity of open findings from the current table.

    Severity is derived data - it is never entered by a person - so when the
    table changes (a seeded value, or an Administrator override) an old finding
    would otherwise keep a band that no longer matches the number shown beside
    it on screen. Only open and acknowledged rows are touched: closed rows are
    history and are left exactly as they were recorded.

    A finding annotated "Version changed" keeps its band, because that medium
    rating comes from the version move, not from the service score.

    Never raises; a missing table or an older database simply does nothing.
    """
    try:
        from config import Config
        from core.db import DB
        from core.portscan import service_for
        db = DB(db_path or Config.DATABASE)
        conn = db.connect()
        changed = 0
        try:
            rows = conn.execute(
                "SELECT f.id, f.port, f.reason, "
                "(SELECT sr.service FROM scan_results sr "
                " WHERE sr.device_id = f.device_id AND sr.port = f.port "
                " AND sr.protocol = f.protocol ORDER BY sr.id DESC LIMIT 1) AS service "
                "FROM findings f WHERE f.status IN ('open', 'acknowledged')"
            ).fetchall()
            for row in rows:
                if "Version changed" in (row["reason"] or ""):
                    continue
                service = row["service"] or service_for(row["port"]) or ""
                band = classify_severity(service)
                cur = conn.execute(
                    "UPDATE findings SET severity = ? WHERE id = ? AND severity != ?",
                    (band, row["id"], band))
                changed += cur.rowcount or 0
            conn.commit()
        finally:
            conn.close()
        return changed
    except Exception:
        return 0


def classify_device(compliance_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute device compliance status.

    Device is compliant only if every open port is approved AND no finding is High.
    """
    if not compliance_results:
        return {"compliant": True, "ratio": 1.0, "high_count": 0, "unapproved_count": 0}

    total = len(compliance_results)
    approved = 0
    unapproved_count = 0
    high_count = 0

    for r in compliance_results:
        if r.get("verdict") == "approved":
            approved += 1
        elif r.get("verdict") == "unapproved":
            unapproved_count += 1
        if r.get("severity") == "high":
            high_count += 1

    ratio = approved / total if total > 0 else 1.0
    compliant = (unapproved_count == 0) and (high_count == 0)

    return {
        "compliant": compliant,
        "ratio": round(ratio, 3),
        "high_count": high_count,
        "unapproved_count": unapproved_count,
        "total_open_ports": total,
    }
