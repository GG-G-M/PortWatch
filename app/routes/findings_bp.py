from flask import Blueprint, render_template, request, redirect, url_for, flash, session

from app.auth import login_required, role_required, get_current_user, safe_next
from app.paging import build_pager, clean_page, clean_per_page, query_string, PER_PAGE_OPTIONS
from app.routes.allowlist_bp import expiry_from_days
from core import portinfo
from core.conformance import approved_pairs, display_verdict
from core.db import DB
from core.portscan import service_for
from config import Config

findings_bp = Blueprint('findings_bp', __name__)

CAN_TRIAGE = ('Administrator', 'Lab Technician / Security Analyst')
CAN_APPROVE = ('Administrator',)

SEVERITIES = ('high', 'medium', 'low')
STATUSES = ('open', 'acknowledged', 'closed')

# Severity first, then anything still open, then most recently seen. A stable
# tiebreak on id keeps the pages from shuffling between requests.
ORDER_BY = (
    " ORDER BY CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,"
    " CASE f.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,"
    " f.last_seen_at DESC, f.id DESC"
)


def _finding_id():
    raw = request.form.get('finding_id', '').strip()
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _back():
    """Where to send the browser after an action, keeping the current filters."""
    raw = (request.form.get('next') or '').strip()
    return safe_next(raw) if raw else url_for('findings_bp.findings')


def _filters():
    severity = request.args.get('severity', '').strip()
    if severity not in SEVERITIES:
        severity = ''
    status = request.args.get('status', '').strip()
    if status not in STATUSES:
        status = ''
    raw_device = request.args.get('device', '').strip()
    device_id = int(raw_device) if raw_device.isdigit() else None
    return severity, status, device_id


@findings_bp.route('/findings')
@login_required
def findings():
    severity, status, device_id = _filters()
    page = clean_page(request.args.get('page'))
    per_page = clean_per_page(request.args.get('per_page'))

    where = " WHERE 1=1"
    params = []
    if severity:
        where += " AND f.severity = ?"
        params.append(severity)
    if status:
        where += " AND f.status = ?"
        params.append(status)
    if device_id:
        where += " AND f.device_id = ?"
        params.append(device_id)

    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        total = conn.execute(
            "SELECT COUNT(*) AS c FROM findings f" + where, params
        ).fetchone()['c']
        rows = [dict(r) for r in conn.execute(
            "SELECT f.*, d.hostname, d.location, "
            "(SELECT sr.service FROM scan_results sr "
            " WHERE sr.device_id = f.device_id AND sr.port = f.port "
            " AND sr.protocol = f.protocol ORDER BY sr.id DESC LIMIT 1) AS service "
            "FROM findings f "
            "LEFT JOIN devices d ON d.id = f.device_id" + where + ORDER_BY +
            " LIMIT ? OFFSET ?",
            params + [per_page, (page - 1) * per_page],
        ).fetchall()]
        counts = conn.execute(
            "SELECT status, COUNT(*) AS c FROM findings GROUP BY status"
        ).fetchall()
        totals = {'open': 0, 'acknowledged': 0, 'closed': 0}
        for row in counts:
            totals[row['status']] = row['c']
        # Devices that actually have findings, for the filter dropdown.
        devices = [dict(r) for r in conn.execute(
            "SELECT DISTINCT d.id, d.ip_address, d.hostname FROM findings f "
            "JOIN devices d ON d.id = f.device_id ORDER BY d.ip_address"
        ).fetchall()]
        # Ports allowed *now*, so a finding whose port has since been approved
        # reads 'approved' - the same answer the device page shows.
        approved = approved_pairs(conn)
    finally:
        conn.close()

    # Resolve the service for each finding and attach the fact sheet the detail
    # sheet shows. The scanned name is preferred, and the port map fills the gap
    # for a finding whose scan row is no longer around.
    for row in rows:
        name = row.get("service") or service_for(row.get("port")) or "unknown"
        row["service"] = name
        row["info"] = portinfo.port_info(name, row.get("port"), row.get("protocol"))
        row["verdict"] = display_verdict(row, approved)

    page_info = build_pager(page, per_page, total, qs=query_string(
        severity=severity, status=status, device=device_id, per_page=per_page))

    role = session.get('role_name')
    return render_template(
        'findings.html', findings=rows, totals=totals, devices=devices,
        severity=severity, status=status, device_id=device_id,
        per_page=per_page, per_page_options=PER_PAGE_OPTIONS, page_info=page_info,
        back_qs=request.full_path,
        can_triage=role in CAN_TRIAGE,
        can_approve=role in CAN_APPROVE,
        user=get_current_user(),
    )


@findings_bp.route('/findings/ack', methods=['POST'])
@login_required
@role_required(*CAN_TRIAGE)
def ack_finding():
    fid = _finding_id()
    if fid is None:
        flash('That finding reference was not valid. Reload the page and try again.', 'danger')
        return redirect(_back())
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        cur = conn.execute("UPDATE findings SET status = 'acknowledged' WHERE id = ?", (fid,))
        conn.commit()
        changed = cur.rowcount
    finally:
        conn.close()
    if not changed:
        flash('No finding with that reference - it may have been deleted. Reload the list.', 'warning')
        return redirect(_back())
    db.log_audit('FINDING_ACK', actor_id=session.get('user_id'), details={'finding_id': fid})
    flash('Finding acknowledged. It stays in the list until it is closed.', 'success')
    return redirect(_back())


@findings_bp.route('/findings/close', methods=['POST'])
@login_required
@role_required(*CAN_TRIAGE)
def close_finding():
    fid = _finding_id()
    note = request.form.get('note', '').strip()
    if fid is None:
        flash('That finding reference was not valid. Reload the page and try again.', 'danger')
        return redirect(_back())
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        cur = conn.execute("UPDATE findings SET status = 'closed', note = ? WHERE id = ?", (note, fid))
        conn.commit()
        changed = cur.rowcount
    finally:
        conn.close()
    if not changed:
        flash('No finding with that reference - it may have been deleted. Reload the list.', 'warning')
        return redirect(_back())
    db.log_audit('FINDING_CLOSE', actor_id=session.get('user_id'),
                 details={'finding_id': fid, 'note': note})
    flash('Finding closed.', 'success')
    return redirect(_back())


@findings_bp.route('/findings/approve', methods=['POST'])
@login_required
@role_required(*CAN_APPROVE)
def approve_finding():
    """Resolve a finding by approving the port instead of excusing it.

    This is the same outcome as adding the row on the allowlist page, so the two
    places stay in step: approve here and the port shows up there, and the finding
    is closed with a note that names the approval.
    """
    fid = _finding_id()
    justification = request.form.get('justification', '').strip()
    expires_days = request.form.get('expires_days', '').strip()
    if fid is None:
        flash('That finding reference was not valid. Reload the page and try again.', 'danger')
        return redirect(_back())

    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        finding = conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
        if finding is None:
            flash('No finding with that reference - it may have been deleted. Reload the list.', 'warning')
            return redirect(_back())
        # Reuse whatever the last scan saw for this port, so the allowlist entry
        # carries the real service name rather than a blank.
        svc = conn.execute(
            "SELECT service FROM scan_results WHERE device_id = ? AND port = ? AND protocol = ? "
            "ORDER BY id DESC LIMIT 1",
            (finding['device_id'], finding['port'], finding['protocol']),
        ).fetchone()
    finally:
        conn.close()

    service = (svc['service'] if svc and svc['service'] else '')
    expires_at = expiry_from_days(expires_days)
    note = f"Approved {finding['port']}/{finding['protocol']}" + (
        f" - {justification}" if justification else '')

    db.add_allowlist_entry(
        finding['device_id'], finding['port'], finding['protocol'], service,
        allowed_by=session.get('username', ''),
        justification=justification or 'Approved from a finding',
        expires_at=expires_at,
    )
    conn = db.connect()
    try:
        conn.execute("UPDATE findings SET status = 'closed', note = ? WHERE id = ?", (note, fid))
        conn.commit()
    finally:
        conn.close()

    db.log_audit('FINDING_APPROVE', actor_id=session.get('user_id'),
                 details={'finding_id': fid, 'device_id': finding['device_id'],
                          'port': finding['port'], 'protocol': finding['protocol'],
                          'justification': justification, 'expires_at': expires_at})
    flash(f"Port {finding['port']}/{finding['protocol']} approved and the finding closed.", 'success')
    return redirect(_back())