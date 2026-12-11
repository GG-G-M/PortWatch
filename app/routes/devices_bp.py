import ipaddress
from datetime import datetime, timedelta, timezone

from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.auth import login_required, role_required, get_current_user
from core.db import DB
from config import Config

devices_bp = Blueprint('devices_bp', __name__)


def _expiry(days):
    """Authorization expiry timestamp. Empty/0 means no expiry."""
    try:
        days_i = int(days or 0)
    except (TypeError, ValueError):
        days_i = 0
    if days_i <= 0:
        return '2099-12-31T23:59:59Z'
    return (datetime.now(timezone.utc) + timedelta(days=days_i)).isoformat().replace('+00:00', 'Z')


def _auth_state(device):
    if not device.get('authorization_count'):
        return 'none'
    expires = device.get('expires_at')
    if not expires:
        return 'authorized'
    try:
        exp = datetime.fromisoformat(str(expires).replace('Z', '+00:00'))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return 'expired' if exp < datetime.now(timezone.utc) else 'authorized'
    except ValueError:
        return 'authorized'


def _sparkline(values, width=280, height=52, pad=6):
    """Turn a list of counts into an SVG polyline (server-rendered, no JS).

    Returns a dict the template can draw directly. A flat or empty series is
    handled explicitly so the chart never divides by zero.
    """
    values = [int(v or 0) for v in values]
    if not values:
        return {"points": "", "width": width, "height": height, "max": 0,
                "min": 0, "last": 0, "n": 0, "values": []}
    lo, hi = min(values), max(values)
    span = hi - lo
    n = len(values)
    inner_w = width - 2 * pad
    inner_h = height - 2 * pad
    points = []
    for i, value in enumerate(values):
        x = pad + (inner_w * (i / (n - 1)) if n > 1 else inner_w / 2)
        if span == 0:
            y = pad + inner_h / 2
        else:
            y = pad + inner_h * (1 - (value - lo) / span)
        points.append(f"{x:.1f},{y:.1f}")
    return {"points": " ".join(points), "width": width, "height": height,
            "max": hi, "min": lo, "last": values[-1], "n": n, "values": values}


@devices_bp.route('/devices')
@login_required
def devices():
    db = DB(Config.DATABASE)
    rows = db.list_devices()
    for row in rows:
        row['auth_state'] = _auth_state(row)
        # 2099 is our "no expiry" marker; do not print it as a real date.
        if str(row.get('expires_at') or '')[:4] >= '2099':
            row['expires_at'] = None
    try:
        denylist = db.list_denylist()
    except Exception:
        denylist = []
    return render_template('devices.html', devices=rows, denylist=denylist,
                           user=get_current_user(),
                           can_manage=session.get('role_name') == 'Administrator')


@devices_bp.route('/devices/<int:device_id>')
@login_required
def host_detail(device_id):
    """Per-device page: latest open ports, findings, and an open-port trend.

    The sparkline is the count of open ports per scan for this device across
    its last twelve scans, so drift (a port appearing) is visible at a glance.
    """
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        device_row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not device_row:
            flash('Device not found.', 'danger')
            return redirect(url_for('devices_bp.devices'))
        device = dict(device_row)

        latest = [dict(r) for r in conn.execute(
            "SELECT * FROM scan_results WHERE device_id = ? AND scan_id = "
            "(SELECT MAX(scan_id) FROM scan_results WHERE device_id = ?) "
            "ORDER BY port",
            (device_id, device_id),
        ).fetchall()]

        allow = [dict(r) for r in conn.execute(
            "SELECT * FROM allowlist WHERE device_id = ? ORDER BY port", (device_id,)).fetchall()]

        findings = [dict(r) for r in conn.execute(
            "SELECT * FROM findings WHERE device_id = ? AND status = 'open' "
            "ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, port",
            (device_id,)).fetchall()]

        auth_row = conn.execute(
            "SELECT COUNT(*) AS c, MAX(expires_at) AS exp FROM authorizations "
            "WHERE device_id = ? AND revoked = 0", (device_id,)).fetchone()

        history = [dict(r) for r in reversed(conn.execute(
            "SELECT scan_id, COUNT(*) AS open_ports FROM scan_results "
            "WHERE device_id = ? GROUP BY scan_id ORDER BY scan_id DESC LIMIT 12",
            (device_id,)).fetchall())]

        last_scan = conn.execute(
            "SELECT id, started_at, finished_at, status FROM scans WHERE id IN "
            "(SELECT DISTINCT scan_id FROM scan_results WHERE device_id = ?) "
            "ORDER BY id DESC LIMIT 1", (device_id,)).fetchone()
    finally:
        conn.close()

    device['authorization_count'] = auth_row['c'] if auth_row else 0
    device['expires_at'] = auth_row['exp'] if auth_row else None
    auth_state = _auth_state(device)

    allow_ports = {(a['port'], a['protocol']) for a in allow}
    for row in latest:
        row['approved'] = (row['port'], row.get('protocol') or 'tcp') in allow_ports

    spark = _sparkline([h['open_ports'] for h in history])
    sev = {'high': 0, 'medium': 0, 'low': 0}
    for f in findings:
        sev[f['severity']] = sev.get(f['severity'], 0) + 1

    return render_template(
        'host_detail.html',
        device=device, latest=latest, allow=allow, findings=findings,
        auth_state=auth_state, spark=spark, history=history, sev=sev,
        last_scan=dict(last_scan) if last_scan else None,
        user=get_current_user(),
        can_manage=session.get('role_name') == 'Administrator',
    )


@devices_bp.route('/devices/add', methods=['POST'])
@login_required
@role_required('Administrator')
def add_device():
    ip = request.form.get('ip_address', '').strip()
    hostname = request.form.get('hostname', '').strip()
    location = request.form.get('location', '').strip()
    mac = request.form.get('mac_address', '').strip()
    asset_tag = request.form.get('asset_tag', '').strip()
    owner = request.form.get('owner', '').strip()
    criticality = request.form.get('criticality', '1')
    if not ip:
        flash('IP address is required.', 'danger')
        return redirect(url_for('devices_bp.devices'))
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        flash(f"'{ip}' is not a valid IP address.", 'danger')
        return redirect(url_for('devices_bp.devices'))
    try:
        criticality_i = max(1, min(3, int(criticality)))
    except ValueError:
        criticality_i = 1

    db = DB(Config.DATABASE)
    device_id = db.add_device(ip, hostname=hostname, location=location,
                              criticality=criticality_i, mac_address=mac,
                              asset_tag=asset_tag, owner=owner)
    if request.form.get('authorize'):
        db.add_authorization(device_id, authorized_by=session.get('username', ''),
                             reason=request.form.get('reason', '').strip() or 'Registered in PortWatch',
                             expires_at=_expiry(request.form.get('days')))
    db.log_audit('DEVICE_ADD', target_ip=ip, actor_id=session.get('user_id'),
                 details={'device_id': device_id, 'authorized': bool(request.form.get('authorize'))})
    flash(f'{ip} added.' + (' Authorization granted.' if request.form.get('authorize') else ''), 'success')
    return redirect(url_for('devices_bp.devices'))


@devices_bp.route('/devices/<int:device_id>/edit', methods=['POST'])
@login_required
@role_required('Administrator')
def edit_device(device_id):
    """Edit a registered device's descriptive fields.

    The IP address is the device's identity and is deliberately not editable
    here. Notes are not on the form, so they are carried through unchanged.
    """
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        row = conn.execute('SELECT * FROM devices WHERE id = ?', (device_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        flash('Device not found.', 'danger')
        return redirect(url_for('devices_bp.devices'))

    try:
        criticality = max(1, min(3, int(request.form.get('criticality', '1'))))
    except ValueError:
        criticality = 1

    db.update_device(
        device_id,
        hostname=request.form.get('hostname', '').strip(),
        location=request.form.get('location', '').strip(),
        criticality=criticality,
        notes=row['notes'] or '',
        mac_address=request.form.get('mac_address', '').strip(),
        asset_tag=request.form.get('asset_tag', '').strip(),
        owner=request.form.get('owner', '').strip(),
    )
    db.log_audit('DEVICE_UPDATE', target_ip=row['ip_address'], actor_id=session.get('user_id'),
                 details={'device_id': device_id})
    flash(f"{row['ip_address']} updated.", 'success')
    return redirect(url_for('devices_bp.devices'))


@devices_bp.route('/devices/<int:device_id>/authorize', methods=['POST'])
@login_required
@role_required('Administrator')
def authorize_device(device_id):
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        row = conn.execute('SELECT * FROM devices WHERE id = ?', (device_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        flash('Device not found.', 'danger')
        return redirect(url_for('devices_bp.devices'))
    db.add_authorization(device_id, authorized_by=session.get('username', ''),
                         reason=request.form.get('reason', '').strip() or 'Authorized by administrator',
                         expires_at=_expiry(request.form.get('days')))
    db.log_audit('AUTHORIZATION_GRANT', target_ip=row['ip_address'], actor_id=session.get('user_id'),
                 details={'device_id': device_id, 'days': request.form.get('days')})
    flash(f"{row['ip_address']} authorized for scanning.", 'success')
    return redirect(url_for('devices_bp.devices'))


@devices_bp.route('/devices/<int:device_id>/revoke', methods=['POST'])
@login_required
@role_required('Administrator')
def revoke_device(device_id):
    db = DB(Config.DATABASE)
    db.revoke_authorizations(device_id)
    db.log_audit('AUTHORIZATION_REVOKE', actor_id=session.get('user_id'),
                 details={'device_id': device_id})
    flash('Authorization revoked. The gate will block this device from now on.', 'warning')
    return redirect(url_for('devices_bp.devices'))


@devices_bp.route('/devices/<int:device_id>/delete', methods=['POST'])
@login_required
@role_required('Administrator')
def delete_device(device_id):
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        row = conn.execute('SELECT ip_address FROM devices WHERE id = ?', (device_id,)).fetchone()
    finally:
        conn.close()
    db.delete_device(device_id)
    db.log_audit('DEVICE_DELETE', target_ip=row['ip_address'] if row else '',
                 actor_id=session.get('user_id'), details={'device_id': device_id})
    flash('Device removed, with its authorizations, allowlist and findings.', 'info')
    return redirect(url_for('devices_bp.devices'))


# --------------------------------------------------------------------------
# Global denylist (FR-05)
# --------------------------------------------------------------------------
@devices_bp.route('/denylist/add', methods=['POST'])
@login_required
@role_required('Administrator')
def add_denylist():
    ip = request.form.get('ip_address', '').strip()
    reason = request.form.get('reason', '').strip()
    if not ip:
        flash('An address is required.', 'danger')
        return redirect(url_for('devices_bp.devices'))
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        flash(f"'{ip}' is not a valid IP address.", 'danger')
        return redirect(url_for('devices_bp.devices'))
    db = DB(Config.DATABASE)
    db.add_denylist_entry(ip, reason=reason, created_by=session.get('username', ''))
    db.log_audit('DENYLIST_ADD', target_ip=ip, actor_id=session.get('user_id'),
                 details={'reason': reason})
    flash(f'{ip} added to the denylist. The gate will refuse it from now on.', 'success')
    return redirect(url_for('devices_bp.devices'))


@devices_bp.route('/denylist/<int:entry_id>/delete', methods=['POST'])
@login_required
@role_required('Administrator')
def delete_denylist(entry_id):
    db = DB(Config.DATABASE)
    db.delete_denylist_entry(entry_id)
    db.log_audit('DENYLIST_DELETE', actor_id=session.get('user_id'),
                 details={'entry_id': entry_id})
    flash('Address removed from the denylist.', 'info')
    return redirect(url_for('devices_bp.devices'))