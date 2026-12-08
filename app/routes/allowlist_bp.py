from datetime import datetime, timedelta, timezone

from flask import Blueprint, render_template, request, redirect, url_for, flash, session

from app.auth import login_required, role_required, get_current_user, safe_next
from app.paging import build_pager, clean_page, clean_per_page, query_string, PER_PAGE_OPTIONS
from core import portinfo
from core.db import DB
from config import Config

allowlist_bp = Blueprint('allowlist_bp', __name__)

PROTOCOLS = ('tcp', 'udp')
STATES = ('active', 'expired')

# Ports people approve most often on a lab LAN. Offered in the picker so the
# common case is a click, with a number field still there for anything else.
COMMON_PORTS = [
    (22, 'SSH'), (53, 'DNS'), (80, 'HTTP'), (110, 'POP3'), (123, 'NTP'),
    (139, 'NetBIOS'), (143, 'IMAP'), (443, 'HTTPS'), (445, 'SMB'),
    (3306, 'MySQL'), (3389, 'RDP'), (5432, 'PostgreSQL'), (8080, 'HTTP alt'),
]

# Service names offered as suggestions in the approve form. The field stays a
# text input (via a datalist), so a service not in this list can still be typed.
COMMON_SERVICES = [
    'http', 'https', 'ssh', 'ftp', 'smtp', 'dns', 'dhcp', 'ntp', 'ldap',
    'smb', 'netbios-ssn', 'rdp', 'vnc', 'telnet', 'mysql', 'postgresql',
    'pop3', 'imap', 'ipp', 'snmp',
]


def expiry_from_days(raw):
    """Turn an optional day count into the ISO-8601 string the DB stores.

    Returns None for blank/invalid/zero, meaning "never expires".
    """
    raw = (raw or '').strip()
    if not raw:
        return None
    try:
        days = int(raw)
    except (TypeError, ValueError):
        return None
    if days <= 0:
        return None
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat().replace('+00:00', 'Z')


def _entry_expired(entry) -> bool:
    expires = entry.get('expires_at')
    if not expires:
        return False
    try:
        exp = datetime.fromisoformat(str(expires).replace('Z', '+00:00'))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return exp < datetime.now(timezone.utc)
    except ValueError:
        return False


def _ports_by_device(conn):
    """Most recent scan's ports per device, plus which are already approved.

    This is what lets the approve form offer the ports the device was actually
    seen listening on, instead of asking the operator to remember a number.
    """
    rows = conn.execute(
        """
        SELECT s.device_id, s.port, s.protocol, s.service
        FROM scan_results s
        JOIN (
            SELECT device_id, port, protocol, MAX(id) AS mid
            FROM scan_results WHERE device_id IS NOT NULL
            GROUP BY device_id, port, protocol
        ) m ON m.mid = s.id
        ORDER BY s.port
        """
    ).fetchall()
    allowed = {
        (r['device_id'], r['port'], (r['protocol'] or 'tcp').lower())
        for r in conn.execute("SELECT device_id, port, protocol FROM allowlist").fetchall()
    }
    mapping = {}
    for r in rows:
        protocol = (r['protocol'] or 'tcp').lower()
        mapping.setdefault(str(r['device_id']), []).append({
            'port': r['port'],
            'protocol': protocol,
            'service': r['service'] or '',
            'allowed': (r['device_id'], r['port'], protocol) in allowed,
        })
    return mapping


def _back():
    raw = (request.form.get('next') or '').strip()
    return safe_next(raw) if raw else url_for('allowlist_bp.allowlist')


@allowlist_bp.route('/allowlist')
@login_required
def allowlist():
    raw_device = request.args.get('device', '').strip()
    device_id = int(raw_device) if raw_device.isdigit() else None
    protocol = request.args.get('protocol', '').strip().lower()
    if protocol not in PROTOCOLS:
        protocol = ''
    state = request.args.get('state', '').strip()
    if state not in STATES:
        state = ''
    needle = request.args.get('q', '').strip()
    page = clean_page(request.args.get('page'))
    per_page = clean_per_page(request.args.get('per_page'))

    where = " WHERE 1=1"
    params = []
    if device_id:
        where += " AND a.device_id = ?"
        params.append(device_id)
    if protocol:
        where += " AND a.protocol = ?"
        params.append(protocol)

    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        entries = [dict(r) for r in conn.execute(
            """
            SELECT a.*, d.ip_address, d.hostname
            FROM allowlist a JOIN devices d ON d.id = a.device_id
            """ + where + " ORDER BY d.ip_address, a.port",
            params,
        ).fetchall()]
        ports_map = _ports_by_device(conn)
        all_devices = db.list_devices()
    finally:
        conn.close()

    # Expiry is computed in Python (the stored ISO string does not sort against
    # SQLite's space-separated datetime), and the free-text search spans a few
    # columns at once, so the state/q filters run here.
    for entry in entries:
        entry['expired'] = _entry_expired(entry)
    total_all = len(entries)
    expired_all = sum(1 for e in entries if e['expired'])

    if state == 'expired':
        entries = [e for e in entries if e['expired']]
    elif state == 'active':
        entries = [e for e in entries if not e['expired']]
    if needle:
        low = needle.lower()
        entries = [e for e in entries if low in ' '.join(str(e.get(k) or '') for k in (
            'ip_address', 'hostname', 'port', 'protocol', 'service',
            'justification', 'allowed_by')).lower()]

    total = len(entries)
    pages = max(1, -(-total // per_page)) if total else 1
    page = min(page, pages)
    start = (page - 1) * per_page
    page_rows = entries[start:start + per_page]

    page_info = build_pager(page, per_page, total, qs=query_string(
        device=device_id, protocol=protocol, state=state, q=needle, per_page=per_page))

    # Scanned devices first: those are the ones with known open ports to approve.
    scanned = set(ports_map.keys())
    devices = sorted(
        all_devices,
        key=lambda d: (str(d['id']) not in scanned, d['ip_address']),
    )
    for d in devices:
        d['observed'] = len(ports_map.get(str(d['id']), []))

    can_manage = session.get('role_name') == 'Administrator'
    return render_template(
        'allowlist.html', entries=page_rows, devices=devices,
        ports_by_device=ports_map, common_ports=COMMON_PORTS, protocols=PROTOCOLS,
        common_services=COMMON_SERVICES,
        # Facts for the live preview under the form. Only the Administrator sees
        # the form, so only they pay for the payload.
        port_facts=portinfo.preview_map() if can_manage else {},
        device_id=device_id, protocol=protocol, state=state, needle=needle,
        per_page=per_page, per_page_options=PER_PAGE_OPTIONS, page_info=page_info,
        total_all=total_all, expired_all=expired_all, filtered_total=total,
        back_qs=request.full_path,
        user=get_current_user(),
        can_manage=can_manage,
    )


@allowlist_bp.route('/allowlist/add', methods=['POST'])
@login_required
@role_required('Administrator')
def add_allowlist():
    device_id = request.form.get('device_id', '').strip()
    port = request.form.get('port', '').strip()
    if port in ('', '__other__'):
        port = request.form.get('port_manual', '').strip()
    protocol = (request.form.get('protocol', 'tcp') or 'tcp').strip().lower()
    if protocol not in PROTOCOLS:
        protocol = 'tcp'
    service = request.form.get('service', '').strip()
    justification = request.form.get('justification', '').strip()
    expires_days = request.form.get('expires_days', '').strip()
    if expires_days == '__custom__':
        expires_days = request.form.get('expires_days_custom', '').strip()

    if not device_id.isdigit() or not port:
        flash('Pick a device and a port to approve.', 'danger')
        return redirect(_back())
    try:
        port_i = int(port)
        if not 1 <= port_i <= 65535:
            raise ValueError
    except ValueError:
        flash('Port must be a number between 1 and 65535.', 'danger')
        return redirect(_back())

    expires_at = expiry_from_days(expires_days)

    db = DB(Config.DATABASE)
    # The form carries a device id captured when the page rendered. If that
    # device was deleted in another tab, the insert would fail on the foreign
    # key and show a 500. Check first and say something a person can act on.
    conn = db.connect()
    try:
        row = conn.execute("SELECT id FROM devices WHERE id = ?",
                           (int(device_id),)).fetchone()
    finally:
        conn.close()
    if row is None:
        flash('That device no longer exists. Reload the page and pick another.', 'danger')
        return redirect(_back())

    db.add_allowlist_entry(int(device_id), port_i, protocol, service,
                           allowed_by=session.get('username', ''),
                           justification=justification, expires_at=expires_at)
    db.log_audit('ALLOWLIST_ADD', actor_id=session.get('user_id'),
                 details={'device_id': device_id, 'port': port_i, 'protocol': protocol,
                          'justification': justification, 'expires_at': expires_at})
    flash(f'Port {port_i}/{protocol} approved for this device.', 'success')
    return redirect(_back())


@allowlist_bp.route('/allowlist/<int:entry_id>/delete', methods=['POST'])
@login_required
@role_required('Administrator')
def delete_allowlist(entry_id):
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        conn.execute("DELETE FROM allowlist WHERE id = ?", (entry_id,))
        conn.commit()
    finally:
        conn.close()
    db.log_audit('ALLOWLIST_DELETE', actor_id=session.get('user_id'),
                 details={'entry_id': entry_id})
    flash('Allowlist entry removed.', 'info')
    return redirect(_back())
