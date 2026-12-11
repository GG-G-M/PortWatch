import csv
import io
import json
import re

from flask import (Blueprint, render_template, request, redirect, url_for, flash,
                   session, jsonify, send_file)
from app.auth import login_required, role_required, get_current_user
from core import discovery, portscan, scan_service
from core.db import DB
from core.gate import GateError, GATE_REJECTIONS
from config import Config

scans_bp = Blueprint('scans_bp', __name__)

CAN_SCAN = ('Administrator', 'Lab Technician / Security Analyst')

PRESET_LABELS = [
    ("quick", "Quick - 30 service ports"),
    ("web", "Web only - 80, 443, 8080..."),
    ("common", "Common - top 1024 + extras"),
    ("top1000", "Nmap top 1000"),
    ("full", "Full - all 65535 (slow)"),
]


def friendly_label(raw: str) -> str:
    """Turn the stored scan label into something a person can read."""
    if not raw:
        return '-'
    if '·' in raw:
        return raw
    match = re.match(r'engine=(\S+)\s+ports=(\S+)\s+targets=(\S+)', raw)
    if match:
        engine, ports, targets = match.groups()
        return f"engine {engine} · {ports} ports · {targets} target(s)"
    return raw


def _baseline_diff(db, scan_id, results):
    """Compare this scan to the previous completed one, by host/port set."""
    conn = db.connect()
    try:
        prev = conn.execute(
            "SELECT id FROM scans WHERE id < ? AND status = 'completed' ORDER BY id DESC LIMIT 1",
            (scan_id,)).fetchone()
        if not prev:
            return None
        prev_rows = conn.execute(
            "SELECT ip_address, port, protocol FROM scan_results WHERE scan_id = ?",
            (prev['id'],)).fetchall()
    finally:
        conn.close()
    prev_set = {(r['ip_address'], r['port'], r['protocol']) for r in prev_rows}
    cur_set = {(r['ip_address'], r['port'], r['protocol']) for r in results}
    new = sorted(cur_set - prev_set)
    gone = sorted(prev_set - cur_set)
    return {'prev_id': prev['id'], 'new': new, 'gone': gone}


@scans_bp.route('/scans')
@login_required
def scans():
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        rows = conn.execute(
            """
            SELECT s.*, u.username,
                   (SELECT COUNT(*) FROM scan_results r WHERE r.scan_id = s.id) AS open_ports,
                   (SELECT COUNT(DISTINCT r.ip_address) FROM scan_results r WHERE r.scan_id = s.id) AS hosts_found
            FROM scans s LEFT JOIN users u ON u.id = s.requested_by
            ORDER BY s.id DESC LIMIT 100
            """
        ).fetchall()
        scans = [dict(r) for r in rows]
        for row in scans:
            row['label'] = friendly_label(row.get('nmap_args'))
        try:
            schedules = [dict(r) for r in conn.execute(
                "SELECT * FROM schedules ORDER BY id DESC").fetchall()]
        except Exception:
            schedules = []
    finally:
        conn.close()

    return render_template(
        'scans.html', scans=scans, devices=db.list_devices(),
        presets=PRESET_LABELS, nmap=discovery.nmap_path(),
        schedules=schedules,
        user=get_current_user(), can_scan=session.get('role_name') in CAN_SCAN,
        host_limit=Config.HOST_LIMIT,
    )


@scans_bp.route('/scans/trigger', methods=['POST'])
@login_required
@role_required(*CAN_SCAN)
def trigger_scan():
    target = request.form.get('target', '').strip()
    scope = request.form.get('scope', 'target')
    port_spec = request.form.get('port_spec', 'quick').strip() or 'quick'
    custom_ports = request.form.get('custom_ports', '').strip()
    engine = request.form.get('engine', 'auto')

    if port_spec == 'custom':
        port_spec = custom_ports
        if not port_spec:
            flash('Enter at least one port, for example 22,80,443 or 1-1024.', 'danger')
            return redirect(url_for('scans_bp.scans'))

    if scope == 'all':
        devices = DB(Config.DATABASE).list_devices()
        targets = [d['ip_address'] for d in devices]
        if not targets:
            flash('No devices registered yet. Add one first, or run discovery.', 'warning')
            return redirect(url_for('scans_bp.scans'))
    else:
        if not target:
            flash('Enter a target address, a comma-separated list, or a subnet like 192.168.1.0/24.', 'danger')
            return redirect(url_for('scans_bp.scans'))
        try:
            targets = scan_service.expand_targets(target)
        except ValueError:
            flash(f"'{target}' is not an IP address or subnet.", 'danger')
            return redirect(url_for('scans_bp.scans'))

    if not targets:
        flash('That range has no usable host addresses.', 'danger')
        return redirect(url_for('scans_bp.scans'))
    if len(targets) >= Config.HOST_LIMIT:
        flash(f'That range was capped at {Config.HOST_LIMIT} hosts. '
              f'PortWatch scans one /24 at a time - narrow the target.', 'warning')

    try:
        portscan.parse_port_spec(port_spec)
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('scans_bp.scans'))

    # Check the gate here, not only in the worker. Before this, every request
    # flashed "Scan #N started" and the refusal only showed up on the scan page
    # a moment later, which reads like a bug. Now a scan that cannot run is
    # refused before a row is created.
    allowed, rejected = scan_service.gate_targets(targets)
    if not allowed:
        codes = sorted({r['code_name'] for r in rejected})
        flash('Nothing to scan: every target was refused by the authorization '
              f'gate ({", ".join(codes)}). Register and authorize the device '
              'first, and check the deny list.', 'danger')
        DB(Config.DATABASE).log_audit(
            'SCAN_REFUSED', actor_id=session.get('user_id'),
            details={'targets': targets[:20], 'codes': codes})
        return redirect(url_for('scans_bp.scans'))
    if rejected:
        codes = sorted({r['code_name'] for r in rejected})
        flash(f'{len(rejected)} of {len(targets)} target(s) will be skipped by '
              f'the gate ({", ".join(codes)}); the rest will be scanned.', 'warning')

    actor = session.get('user_id')
    db = DB(Config.DATABASE)
    label = f"engine {engine} · {portscan.describe_spec(port_spec)} · {len(targets)} target(s)"
    scan_id = db.create_scan(requested_by=actor, nmap_args=label)
    scan_service.start_background(scan_id, targets, port_spec, engine, actor)
    db.log_audit('SCAN_TRIGGER', actor_id=actor,
                 details={'scan_id': scan_id, 'targets': targets[:50],
                          'ports': port_spec, 'engine': engine})
    flash(f"Scan #{scan_id} started for {len(targets)} target(s).", 'success')
    return redirect(url_for('scans_bp.scan_detail', scan_id=scan_id))


@scans_bp.route('/scans/<int:scan_id>')
@login_required
def scan_detail(scan_id):
    db = DB(Config.DATABASE)
    scan = db.get_scan(scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('scans_bp.scans'))
    results = db.list_scan_results(scan_id)
    summary = {}
    if scan.get('notes'):
        try:
            summary = json.loads(scan['notes'])
        except (ValueError, TypeError):
            summary = {}
    from core import portinfo
    from core.classifier import classify_severity
    hosts = {}
    for row in results:
        row['severity'] = classify_severity(row.get('service', ''))
        row['info'] = portinfo.port_info(row.get('service') or 'unknown',
                                         row.get('port'), row.get('protocol', 'tcp'))
        hosts.setdefault(row['ip_address'], []).append(row)
    diff = _baseline_diff(db, scan_id, results)
    scan['label'] = friendly_label(scan.get('nmap_args'))
    return render_template(
        'scan_detail.html', scan=scan, results=results, summary=summary,
        hosts=hosts, progress=scan_service.get_progress(scan_id),
        diff=diff,
        user=get_current_user(),
        can_scan=session.get('role_name') in CAN_SCAN,
    )


@scans_bp.route('/scans/<int:scan_id>/status.json')
@login_required
def scan_status(scan_id):
    db = DB(Config.DATABASE)
    scan = db.get_scan(scan_id)
    if not scan:
        return jsonify({'error': 'not found'}), 404
    progress = scan_service.get_progress(scan_id)
    summary = {}
    if scan.get('notes'):
        try:
            summary = json.loads(scan['notes'])
        except (ValueError, TypeError):
            summary = {}
    conn = db.connect()
    try:
        counts = conn.execute(
            "SELECT COUNT(*) AS ports, COUNT(DISTINCT ip_address) AS hosts "
            "FROM scan_results WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    finally:
        conn.close()
    return jsonify({
        'status': scan['status'],
        'finished_at': scan['finished_at'],
        'progress': progress,
        'summary': summary,
        'open_ports': counts['ports'] if counts else 0,
        'hosts_found': counts['hosts'] if counts else 0,
    })


@scans_bp.route('/scans/<int:scan_id>/cancel', methods=['POST'])
@login_required
@role_required(*CAN_SCAN)
def cancel_scan(scan_id):
    db = DB(Config.DATABASE)
    scan = db.get_scan(scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('scans_bp.scans'))
    if scan['status'] not in ('running', 'pending'):
        flash('That scan has already finished.', 'info')
        return redirect(url_for('scans_bp.scan_detail', scan_id=scan_id))
    scan_service.request_cancel(scan_id)
    db.log_audit('SCAN_CANCEL_REQUEST', actor_id=session.get('user_id'),
                 details={'scan_id': scan_id})
    flash(f'Scan #{scan_id} is stopping. Results collected so far are kept.', 'warning')
    return redirect(url_for('scans_bp.scan_detail', scan_id=scan_id))


@scans_bp.route('/scans/<int:scan_id>/results.csv')
@login_required
def scan_results_csv(scan_id):
    db = DB(Config.DATABASE)
    scan = db.get_scan(scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('scans_bp.scans'))
    results = db.list_scan_results(scan_id)
    fieldnames = ['ip_address', 'port', 'protocol', 'state', 'service',
                  'product', 'version', 'extrainfo']
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    for row in results:
        writer.writerow(row)
    data = io.BytesIO(buffer.getvalue().encode('utf-8'))
    return send_file(data, mimetype='text/csv', as_attachment=True,
                     download_name=f'PortWatch_scan_{scan_id}.csv')


@scans_bp.route('/scans/<int:scan_id>/print')
@login_required
def scan_print(scan_id):
    db = DB(Config.DATABASE)
    scan = db.get_scan(scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('scans_bp.scans'))
    results = db.list_scan_results(scan_id)
    summary = {}
    if scan.get('notes'):
        try:
            summary = json.loads(scan['notes'])
        except (ValueError, TypeError):
            summary = {}
    from core.classifier import classify_severity
    for row in results:
        row['severity'] = classify_severity(row.get('service', ''))
    return render_template('scan_print.html', scan=scan, results=results,
                           summary=summary, user=get_current_user(),
                           label=friendly_label(scan.get('nmap_args')))


@scans_bp.route('/discover', methods=['GET', 'POST'])
@login_required
def discover():
    db = DB(Config.DATABASE)
    registered = {d['ip_address']: d for d in db.list_devices()}
    context = {
        'user': get_current_user(),
        'registered': registered,
        'result': None,
        'network_input': request.form.get('network', '').strip() or None,
        'info': discovery.netinfo.interface_info(),
        'nmap': discovery.nmap_path(),
        'can_scan': session.get('role_name') in CAN_SCAN,
        'can_admin': session.get('role_name') == 'Administrator',
    }

    if request.method == 'POST':
        if session.get('role_name') not in CAN_SCAN:
            flash('Your role can view discovery results but cannot send live probes. '
                  'Sign in as an Administrator or Lab Technician to run discovery.', 'warning')
            return redirect(url_for('scans_bp.discover'))
        try:
            result = discovery.discover(context['network_input'])
        except Exception as exc:  # never let a network quirk break the page
            flash(f'Discovery failed: {exc}', 'danger')
            return render_template('discover.html', **context)
        for host in result.get('hosts', []):
            host['registered'] = host['ip'] in registered
            host['authorized'] = host['registered'] and bool(
                registered[host['ip']].get('authorization_count')
            )
        context['result'] = result
        db.log_audit('DISCOVERY_RUN', actor_id=session.get('user_id'),
                     details={'network': result.get('network'),
                              'hosts': len(result.get('hosts', [])),
                              'engines': result.get('engines')})

    return render_template('discover.html', **context)


@scans_bp.route('/discover/register', methods=['POST'])
@login_required
@role_required('Administrator')
def register_discovered():
    ip = request.form.get('ip_address', '').strip()
    mac = request.form.get('mac_address', '').strip()
    hostname = request.form.get('hostname', '').strip()
    if not ip:
        flash('Missing address.', 'danger')
        return redirect(url_for('scans_bp.discover'))
    db = DB(Config.DATABASE)
    device_id = db.add_device(ip, hostname=hostname, location='discovered', mac_address=mac)
    if request.form.get('authorize'):
        db.add_authorization(device_id, authorized_by=session.get('username', ''),
                             reason='Registered from discovery', expires_at='2099-12-31T23:59:59Z')
    db.log_audit('DEVICE_REGISTER', target_ip=ip, actor_id=session.get('user_id'),
                 details={'device_id': device_id, 'source': 'discovery'})
    flash(f'{ip} registered{" and authorized" if request.form.get("authorize") else ""}.', 'success')
    return redirect(url_for('scans_bp.discover'))


@scans_bp.route('/discover/register-bulk', methods=['POST'])
@login_required
@role_required('Administrator')
def register_discovered_bulk():
    """Register + authorize every host ticked on the discover page.

    The single-row button posts one host; this takes the whole selection so a
    sweep that finds twenty devices is one action instead of twenty. Registering
    is idempotent (``add_device`` is INSERT OR IGNORE), and a host that already
    has a live authorization is skipped rather than authorized twice.
    """
    ips = request.form.getlist('selected')
    if not ips:
        flash('Nothing selected - tick the hosts you want to register.', 'warning')
        return redirect(url_for('scans_bp.discover'))

    db = DB(Config.DATABASE)
    registered = {d['ip_address']: d for d in db.list_devices()}
    actor = session.get('user_id')
    fresh = already = 0
    handled = set()
    for raw_ip in ips:
        ip = raw_ip.strip()
        if not ip or ip in handled:
            continue
        handled.add(ip)
        existing = registered.get(ip)
        if existing and existing.get('authorization_count'):
            already += 1
            continue
        mac = request.form.get('mac__' + ip, '').strip()
        hostname = request.form.get('host__' + ip, '').strip()
        device_id = db.add_device(ip, hostname=hostname, location='discovered', mac_address=mac)
        db.add_authorization(device_id, authorized_by=session.get('username', ''),
                             reason='Registered from discovery', expires_at='2099-12-31T23:59:59Z')
        db.log_audit('DEVICE_REGISTER', target_ip=ip, actor_id=actor,
                     details={'device_id': device_id, 'source': 'discovery-bulk'})
        fresh += 1

    parts = []
    if fresh:
        parts.append(f'Registered and authorized {fresh} host{"s" if fresh != 1 else ""}')
    if already:
        parts.append(f'skipped {already} already authorized')
    flash(('; '.join(parts) or 'Nothing to do') + '.', 'success' if fresh else 'warning')
    return redirect(url_for('scans_bp.discover'))


# --------------------------------------------------------------------------
# saved / scheduled scans (FR-27)
# --------------------------------------------------------------------------
@scans_bp.route('/schedules/add', methods=['POST'])
@login_required
@role_required(*CAN_SCAN)
def add_schedule():
    target = request.form.get('target', '').strip()
    port_spec = request.form.get('port_spec', 'quick').strip() or 'quick'
    engine = request.form.get('engine', 'auto')
    try:
        interval = max(1, int(request.form.get('interval_minutes', '60')))
    except ValueError:
        interval = 60
    if not target:
        flash('A target is required for a saved scan.', 'danger')
        return redirect(url_for('scans_bp.scans'))
    try:
        scan_service.expand_targets(target)
        portscan.parse_port_spec(port_spec)
    except ValueError as exc:
        flash(f'Could not add the schedule: {exc}', 'danger')
        return redirect(url_for('scans_bp.scans'))
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        conn.execute(
            "INSERT INTO schedules (target, port_spec, engine, interval_minutes, enabled, created_by) "
            "VALUES (?, ?, ?, ?, 1, ?)",
            (target, port_spec, engine, interval, session.get('user_id')),
        )
        conn.commit()
    finally:
        conn.close()
    db.log_audit('SCHEDULE_ADD', actor_id=session.get('user_id'),
                 details={'target': target, 'interval_minutes': interval})
    flash(f'Saved scan added: {target} every {interval} minute(s).', 'success')
    return redirect(url_for('scans_bp.scans'))


@scans_bp.route('/schedules/<int:schedule_id>/toggle', methods=['POST'])
@login_required
@role_required(*CAN_SCAN)
def toggle_schedule(schedule_id):
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        row = conn.execute("SELECT enabled FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
        if row is None:
            flash('Saved scan not found.', 'danger')
            return redirect(url_for('scans_bp.scans'))
        enabled = 0 if row['enabled'] else 1
        conn.execute("UPDATE schedules SET enabled = ? WHERE id = ?", (enabled, schedule_id))
        conn.commit()
    finally:
        conn.close()
    db.log_audit('SCHEDULE_TOGGLE', actor_id=session.get('user_id'),
                 details={'schedule_id': schedule_id, 'enabled': enabled})
    flash('Saved scan ' + ('enabled.' if enabled else 'paused.'), 'success')
    return redirect(url_for('scans_bp.scans'))


@scans_bp.route('/schedules/<int:schedule_id>/delete', methods=['POST'])
@login_required
@role_required(*CAN_SCAN)
def delete_schedule(schedule_id):
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
        conn.commit()
    finally:
        conn.close()
    db.log_audit('SCHEDULE_DELETE', actor_id=session.get('user_id'),
                 details={'schedule_id': schedule_id})
    flash('Saved scan removed.', 'info')
    return redirect(url_for('scans_bp.scans'))