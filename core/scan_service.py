# PortWatch scan orchestration
"""Turn a scan request into stored results and findings.

Flow: expand targets -> gate check every one -> run the engine (Nmap when
installed, built-in TCP scanner otherwise) -> store open ports -> compare
against the device allowlist -> upsert findings -> close the scan row.

The gate is checked again here even though the route checks it first. That
way no caller can reach the engine with an unauthorized address.

Two guarantees this module now keeps:
  * A typo like 10.0.0.0/8 never materialises millions of hosts. Expansion is
    lazy and capped at Config.HOST_LIMIT (254), one /24.
  * A scan row can never stay "running" forever. The whole body is wrapped, so
    any unexpected error marks the scan failed; a startup reconcile does the
    same for rows orphaned by a crash or restart.
"""
import ipaddress
import json
import socket
import threading
import time
from datetime import datetime, timezone
from itertools import islice
from typing import Dict, List, Optional, Tuple

from config import Config
from core import discovery, netinfo, portscan
from core.classifier import classify_severity
from core.conformance import check_conformance
from core.db import DB
from core.gate import GateError, GATE_REJECTIONS, authorize_target_db

_PROGRESS: Dict[int, Dict] = {}
_CANCEL = set()
_LOCK = threading.Lock()


# --------------------------------------------------------------------------
# progress (in memory, per scan id)
# --------------------------------------------------------------------------
def set_progress(scan_id: int, **fields) -> None:
    with _LOCK:
        entry = _PROGRESS.setdefault(int(scan_id), {"phase": "starting", "done": 0, "total": 0})
        entry.update(fields)
        entry["updated_at"] = time.time()


def get_progress(scan_id: int) -> Dict:
    with _LOCK:
        return dict(_PROGRESS.get(int(scan_id), {}))


def clear_progress(scan_id: int) -> None:
    with _LOCK:
        _PROGRESS.pop(int(scan_id), None)


# --------------------------------------------------------------------------
# cancellation
# --------------------------------------------------------------------------
def request_cancel(scan_id: int) -> None:
    with _LOCK:
        _CANCEL.add(int(scan_id))
    set_progress(scan_id, phase="cancelling")


def is_cancelled(scan_id: int) -> bool:
    with _LOCK:
        return int(scan_id) in _CANCEL


# --------------------------------------------------------------------------
# target handling
# --------------------------------------------------------------------------
def expand_targets(spec: str, limit: int = None) -> List[str]:
    """Accept '10.0.0.5', '10.0.0.5, 10.0.0.7' or '10.0.0.0/24'.

    CIDR expansion is lazy (islice) and capped, so a /8 costs 254 strings,
    not 16.7 million.
    """
    limit = limit or Config.HOST_LIMIT
    if not spec:
        return []
    spec = spec.strip()

    if "/" in spec and not any(sep in spec for sep in (",", ";")):
        network = ipaddress.ip_network(spec, strict=False)
        return [str(host) for host in islice(network.hosts(), limit)]

    out = []
    for chunk in spec.replace(";", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "/" in chunk:
            network = ipaddress.ip_network(chunk, strict=False)
            for host in islice(network.hosts(), max(0, limit - len(out))):
                out.append(str(host))
        else:
            out.append(chunk)
        if len(out) >= limit:
            break
    return out[:limit]


def gate_targets(targets: List[str]) -> Tuple[List[Dict], List[Dict]]:
    """Split targets into allowed and rejected, keeping the gate's reason."""
    allowed, rejected = [], []
    for ip in targets:
        try:
            ok, info = authorize_target_db(ip)
            if ok:
                allowed.append(info)
        except GateError as exc:
            rejected.append({
                "ip": ip,
                "code": exc.code,
                "code_name": GATE_REJECTIONS.get(exc.code, "REJECTED"),
                "reason": exc.reason,
            })
    return allowed, rejected


# --------------------------------------------------------------------------
# engines
# --------------------------------------------------------------------------
def _host_answers(ip: str, timeout: float = 0.4, arp: Optional[Dict] = None) -> bool:
    """Whether a host responded at all, even with no open ports.

    An empty scan result has two very different meanings: the host is there but
    exposes nothing, or the host cannot be reached. ARP is the strongest
    evidence - a device that answers ARP is physically on this segment - and a
    short TCP probe against the "alive" ports catches routed hosts that block
    ARP and ICMP.
    """
    if arp is None:
        try:
            arp = netinfo.arp_table()
        except Exception:
            arp = {}
    if ip in arp:
        return True
    for port in portscan.ALIVE_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) == 0:
                return True
        except OSError:
            pass
        finally:
            sock.close()
    return False


def _nmap_command(nmap: str, target: str, port_spec: str) -> List[str]:
    # -Pn skips host discovery on purpose: the target is already authorized, and a
    # phone or firewalled PC that ignores ping would otherwise be reported "down"
    # and never scanned.
    args = [nmap, "-sT", "-sV", "--version-light", "-Pn", "-T4", "--open", "-oX", "-"]
    if (port_spec or "").lower() == "top1000":
        args.extend(["--top-ports", "1000"])
    elif (port_spec or "").lower() == "full":
        args.append("-p-")
    else:
        ports = portscan.parse_port_spec(port_spec)
        args.extend(["-p", ",".join(str(p) for p in ports)])
    args.append(target)
    return args


def _normalise_service(row: Dict) -> Dict:
    """Nmap reports TLS-enabled web servers as 'http' or 'ssl/http' on 443.

    Storing them as 'https' keeps the service column honest and lets the
    classifier and the allowlist compare the same name on both engines.
    """
    service = (row.get("service") or "").lower()
    if service in ("http", "ssl/http", "https-alt") and row.get("port") in portscan.TLS_PORTS:
        row["service"] = "https"
    return row


def scan_host(target: str, port_spec: str = "quick", engine: str = "auto",
              progress_cb=None, cancel=None) -> Tuple[List[Dict], str]:
    """Scan one host. Returns (open_port_rows, engine_used).

    `cancel` is polled while the host is being scanned, so Cancel stops the
    current host instead of waiting for the whole scan to finish. With the
    built-in engine the ports found so far are kept and raised back inside
    `portscan.ScanCancelled`; Nmap is terminated and contributes nothing.
    """
    nmap = discovery.nmap_path()
    want_nmap = engine in ("auto", "nmap") and nmap is not None

    if want_nmap:
        import subprocess
        import tempfile
        from core.parser import parse_nmap_xml
        args = _nmap_command(nmap, target, port_spec)
        # Files rather than pipes: a chatty Nmap can fill a pipe buffer and
        # block, which would make the cancel poll below unreachable.
        with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
            try:
                proc = subprocess.Popen(args, stdout=out_file, stderr=err_file)
            except OSError:
                proc = None
            if proc is not None:
                deadline = time.time() + Config.NMAP_TIMEOUT
                while proc.poll() is None:
                    if cancel is not None and cancel():
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
                        raise portscan.ScanCancelled()
                    if time.time() > deadline:
                        proc.kill()
                        proc.wait()
                        break
                    time.sleep(0.2)
                out_file.seek(0)
                xml_data = out_file.read().decode("utf-8", errors="replace")
                if proc.returncode == 0 and xml_data:
                    rows = [row for row in parse_nmap_xml(xml_data=xml_data)
                            if row.get("state") == "open"]
                    for row in rows:
                        row["ip"] = target
                        _normalise_service(row)
                    return rows, "nmap"

    ports = portscan.parse_port_spec(port_spec)
    rows = portscan.tcp_connect_scan(target, ports, timeout=0.8,
                                     progress=progress_cb, cancel=cancel)
    return [_normalise_service(row) for row in rows], "builtin"


# --------------------------------------------------------------------------
# storage
# --------------------------------------------------------------------------
def _allowlist_map(db: DB, device_id: int) -> Dict:
    entries = db.get_allowlist(device_id)
    return {
        "ports": [e["port"] for e in entries],
        "services": [e["service"] for e in entries if e.get("service")],
    }


def store_results(db: DB, scan_id: int, ip: str, device_id: int, rows: List[Dict]) -> Dict:
    """Persist open ports and turn problems into findings.

    Detection layers, in order of certainty:
      * not on the allowlist            -> unexpected_port
      * on the allowlist but risky      -> risky_service
      * on the allowlist, previously unknown -> new_listener
      * approved, but the version moved -> medium finding annotated "version changed"
    """
    allow = _allowlist_map(db, device_id)
    allow_struct = {ip: allow}
    prev_scan_id, prev_rows = db.previous_scan_results(device_id, scan_id)
    prev_by_port = {(r["port"], r["protocol"]): r for r in prev_rows}

    for row in rows:
        db.add_scan_result(
            scan_id, ip, row["port"], row.get("protocol", "tcp"), "open",
            row.get("service", ""), row.get("product", ""), row.get("version", ""),
            row.get("extrainfo", ""), row.get("hostname", ""), device_id,
        )

    created = 0
    unapproved = 0
    touched = []
    for row in rows:
        port = row["port"]
        protocol = row.get("protocol", "tcp")
        service = row.get("service") or "unknown"
        key = (port, protocol)
        previous = prev_by_port.get(key)
        version_changed = bool(
            previous and previous.get("version") and row.get("version")
            and previous["version"] != row["version"]
        )

        conformance = check_conformance(ip, port, row.get("service", ""), allow_struct)
        if conformance["verdict"] == "approved" and not version_changed:
            continue

        if conformance["verdict"] == "approved-but-risky":
            finding_type = "risky_service"
        elif conformance["verdict"] == "approved":
            # Approved port whose version moved: still worth a medium finding.
            finding_type = "unexpected_port"
        elif prev_scan_id is not None and key not in prev_by_port:
            finding_type = "new_listener"
        else:
            finding_type = "unexpected_port"

        verdict = "unapproved"
        severity = classify_severity(row.get("service", ""), verdict)
        if version_changed and conformance["verdict"] == "approved":
            severity = "medium"

        if finding_type == "risky_service":
            reason = (f"Port {port}/{protocol} ({service}) is approved "
                      f"but is a high-risk service.")
        elif finding_type == "new_listener":
            reason = (f"Port {port}/{protocol} ({service}) is a new listener "
                      f"since scan #{prev_scan_id}.")
        else:
            reason = (f"Port {port}/{protocol} ({service}) is open "
                      f"but not on this device's allowlist.")
        if version_changed:
            reason += (f" Version changed from {previous.get('version')} "
                       f"to {row.get('version')}.")

        db.upsert_finding(device_id, ip, port, protocol,
                          finding_type, severity, verdict, reason, scan_id)
        created += 1
        unapproved += 1
        touched.append({
            "ip_address": ip, "port": port, "protocol": protocol,
            "service": service, "finding_type": finding_type,
            "severity": severity, "verdict": verdict, "reason": reason,
        })

    return {"open_ports": len(rows), "findings": created, "unapproved": unapproved,
            "touched": touched}


def summaries(scan_id: int) -> Dict:
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        results = conn.execute(
            "SELECT * FROM scan_results WHERE scan_id = ? ORDER BY ip_address, port", (scan_id,)
        ).fetchall()
        return {
            "scan": dict(scan) if scan else None,
            "results": [dict(row) for row in results],
        }
    finally:
        conn.close()


def _write_notes(db: DB, scan_id: int, payload: Dict) -> None:
    """Store the scan summary JSON on the scan row."""
    conn = db.connect()
    try:
        conn.execute("UPDATE scans SET notes = ? WHERE id = ?", (json.dumps(payload), scan_id))
        conn.commit()
    finally:
        conn.close()


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
def _finish_cancelled(db: DB, scan_id: int, actor_id, started: float,
                      partial: Dict) -> Dict:
    summary = {
        "engine": partial.get("engine", "none"),
        "hosts_scanned": partial.get("hosts_scanned", 0),
        "open_ports": partial.get("open_ports", 0),
        "findings": partial.get("findings", 0),
        "duration_s": round(time.time() - started, 1),
        "cancelled": True,
        "error": "Cancelled by the operator. Results collected so far are kept.",
        "finished_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    _write_notes(db, scan_id, summary)
    db.finish_scan(scan_id, "failed")
    db.log_audit("SCAN_CANCELLED", actor_id=actor_id, details={"scan_id": scan_id})
    set_progress(scan_id, phase="cancelled", error=summary["error"], summary=summary)
    return {"ok": False, "cancelled": True, "error": summary["error"]}


def execute(scan_id: int, targets: List[str], port_spec: str = "quick",
            engine: str = "auto", actor_id: Optional[int] = None) -> Dict:
    """Run a scan to completion. Safe to call in a background thread.

    Never raises: any failure is turned into a 'failed' scan row with the
    error stored, so the UI can explain it instead of hanging on "running".
    """
    db = DB(Config.DATABASE)
    started = time.time()
    try:
        return _execute(db, scan_id, targets, port_spec, engine, actor_id, started)
    except Exception as exc:  # last line of defence
        message = str(exc)[:300] or exc.__class__.__name__
        try:
            _write_notes(db, scan_id, {"error": message, "failed": True})
            db.finish_scan(scan_id, "failed")
            db.log_audit("SCAN_ERROR", actor_id=actor_id,
                         details={"scan_id": scan_id, "error": message})
            set_progress(scan_id, phase="failed", error=message)
        except Exception:
            pass
        return {"ok": False, "error": message}
    finally:
        with _LOCK:
            _CANCEL.discard(int(scan_id))


def _execute(db: DB, scan_id: int, targets: List[str], port_spec: str,
             engine: str, actor_id: Optional[int], started: float) -> Dict:
    set_progress(scan_id, phase="authorizing", done=0, total=len(targets), host="")

    allowed, rejected = gate_targets(targets)
    for item in rejected:
        db.log_audit("GATE_REJECT", target_ip=item["ip"], actor_id=actor_id,
                     details={"code": item["code"], "reason": item["reason"]})

    if is_cancelled(scan_id):
        return _finish_cancelled(db, scan_id, actor_id, started, {})

    if not allowed:
        # Record why, so the scan page can explain the refusal instead of
        # showing an empty table.
        failure = {
            "engine": "none",
            "hosts_scanned": 0,
            "hosts_rejected": len(rejected),
            "open_ports": 0,
            "findings": 0,
            "ports": portscan.describe_spec(port_spec),
            "duration_s": round(time.time() - started, 1),
            "error": ("No authorized targets. Every address was refused by the "
                      "authorization gate - see the list below."),
            "rejected": rejected,
        }
        _write_notes(db, scan_id, failure)
        db.log_audit("SCAN_FAILED", actor_id=actor_id,
                     details={"scan_id": scan_id, "reason": "no authorized targets",
                              "rejected": rejected[:20]})
        db.finish_scan(scan_id, "failed")
        set_progress(scan_id, phase="failed", error=failure["error"], summary=failure)
        return {"ok": False, "error": failure["error"], "rejected": rejected}

    total_open = 0
    total_findings = 0
    engines = set()
    scanned = 0
    observed = []
    answered = []       # hosts that gave at least one open port
    no_ports = []       # hosts the scan finished with zero open ports

    for index, target in enumerate(allowed, start=1):
        if is_cancelled(scan_id):
            return _finish_cancelled(db, scan_id, actor_id, started, {
                "engine": ", ".join(sorted(engines)) or "none",
                "hosts_scanned": scanned,
                "open_ports": total_open,
                "findings": total_findings,
            })
        ip = target["ip"]
        set_progress(scan_id, phase="scanning", host=ip, done=index - 1, total=len(allowed))
        try:
            rows, used = scan_host(ip, port_spec, engine,
                                   cancel=lambda: is_cancelled(scan_id))
        except portscan.ScanCancelled as exc:
            # Cancelled mid-host: keep the ports found on this host, then stop.
            scanned += 1
            if exc.partial:
                stats = store_results(db, scan_id, ip, target["device_id"], exc.partial)
                total_open += stats["open_ports"]
                total_findings += stats["findings"]
                observed.extend(stats.get("touched", []))
            return _finish_cancelled(db, scan_id, actor_id, started, {
                "engine": ", ".join(sorted(engines)) or "none",
                "hosts_scanned": scanned,
                "open_ports": total_open,
                "findings": total_findings,
            })
        except Exception as exc:  # keep going, one bad host must not kill the scan
            db.log_audit("SCAN_HOST_ERROR", target_ip=ip, actor_id=actor_id,
                         details={"scan_id": scan_id, "error": str(exc)[:300]})
            continue
        engines.add(used)
        scanned += 1
        stats = store_results(db, scan_id, ip, target["device_id"], rows)
        total_open += stats["open_ports"]
        total_findings += stats["findings"]
        observed.extend(stats.get("touched", []))
        if stats["open_ports"] > 0:
            answered.append(ip)
        else:
            no_ports.append(ip)

    # Decide whether each empty result is "alive but closed" or "unreachable".
    # Read the ARP table once, not once per host, and only fall back to a TCP
    # probe for a modest number of hosts: an unreachable host costs one timeout
    # per port, so probing a whole /24 of them would turn a 30-second scan into
    # ten minutes.
    silent = []
    unreachable = []
    if no_ports:
        try:
            arp = netinfo.arp_table()
        except Exception:
            arp = {}
        probe = len(no_ports) <= 32
        for ip in no_ports:
            if ip in arp or (probe and _host_answers(ip, timeout=0.25, arp=arp)):
                silent.append(ip)
            else:
                unreachable.append(ip)

    duration = round(time.time() - started, 1)
    summary = {
        "engine": ", ".join(sorted(engines)) or "none",
        "hosts_scanned": scanned,
        "hosts_rejected": len(rejected),
        "hosts_with_ports": len(answered),
        "hosts_silent": len(silent),
        "unreachable": unreachable,
        "hosts_unreachable": len(unreachable),
        "open_ports": total_open,
        "findings": total_findings,
        "ports": portscan.describe_spec(port_spec),
        "duration_s": duration,
        "finished_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if rejected:
        summary["rejected"] = rejected
    if scanned and not answered and len(unreachable) == scanned:
        summary["reachability_hint"] = (
            "None of the scanned hosts answered. Devices may be hidden by AP / "
            "client isolation, or they may be on a different network. See the "
            "discovery page for the checklist."
        )

    # Alerting (FR-08). Same for every caller - manual, scheduled or cancelled.
    # Wrapped so a mail or config problem can never turn a good scan into a
    # failed one.
    try:
        from core import notify
        if notify.alerts_enabled():
            candidates = notify.select(observed)
            summary["alert"] = {
                "threshold": notify.threshold(),
                "matched": len(candidates),
                "emailed": False,
            }
            if candidates:
                result = notify.send_email(candidates, {"scan_id": scan_id, **summary})
                summary["alert"]["emailed"] = bool(result.get("sent"))
                if result.get("sent"):
                    db.log_audit("ALERT_EMAIL_SENT", actor_id=actor_id,
                                 details={"scan_id": scan_id, "count": result.get("count"),
                                          "to": result.get("recipients")})
                elif result.get("reason"):
                    db.log_audit("ALERT_EMAIL_SKIPPED", actor_id=actor_id,
                                 details={"scan_id": scan_id, "reason": result.get("reason")})
    except Exception as exc:
        summary["alert"] = {"error": str(exc)[:200]}

    _write_notes(db, scan_id, summary)
    db.finish_scan(scan_id, "completed")
    db.log_audit("SCAN_COMPLETE", actor_id=actor_id,
                 details={"scan_id": scan_id, **summary})
    set_progress(scan_id, phase="completed", done=len(allowed), total=len(allowed), summary=summary)
    return {"ok": True, "summary": summary, "rejected": rejected}


def reconcile_running_scans(grace_seconds: int = 900) -> int:
    """Mark orphaned 'running' scans as failed, so the UI never lies.

    On a fresh process there is no in-memory progress for an old row, which
    means no thread is scanning it: it was orphaned by a restart or crash.
    """
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        rows = conn.execute("SELECT id FROM scans WHERE status = 'running'").fetchall()
    except Exception:
        return 0
    finally:
        conn.close()

    fixed = 0
    for row in rows:
        sid = int(row["id"])
        prog = get_progress(sid)
        if prog and (time.time() - prog.get("updated_at", 0)) < grace_seconds:
            continue
        try:
            conn = db.connect()
            try:
                conn.execute(
                    "UPDATE scans SET status = 'failed', finished_at = datetime('now'), notes = ? "
                    "WHERE id = ?",
                    (json.dumps({
                        "error": "Interrupted: the server restarted while this scan was running. Run it again.",
                        "reconciled": True,
                    }), sid),
                )
                conn.commit()
            finally:
                conn.close()
            fixed += 1
        except Exception:
            pass
    return fixed


def start_background(scan_id: int, targets: List[str], port_spec: str,
                     engine: str, actor_id: Optional[int]) -> threading.Thread:
    thread = threading.Thread(
        target=execute,
        args=(scan_id, targets, port_spec, engine, actor_id),
        daemon=True,
        name=f"portwatch-scan-{scan_id}",
    )
    thread.start()
    return thread