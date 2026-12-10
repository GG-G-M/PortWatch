# PortWatch seed script
"""First-run setup: roles, the admin account, and two useful demo targets.

Safe to run more than once: every insert is idempotent.
"""
import os
import socket

from core import netinfo
from core.db import init_db, DB
from app.auth import hash_password
from config import Config

PERMANENT = '2099-12-31T23:59:59Z'


def _authorize(db, device_id, reason):
    conn = db.connect()
    try:
        exists = conn.execute(
            "SELECT id FROM authorizations WHERE device_id = ? AND revoked = 0", (device_id,)
        ).fetchone()
        if exists:
            return
    finally:
        conn.close()
    db.add_authorization(device_id, authorized_by='seed', reason=reason, expires_at=PERMANENT)


def seed():
    os.makedirs(Config.INSTANCE_DIR, exist_ok=True)
    init_db()
    db = DB()

    # Roles
    db.upsert_role('Administrator', 'Full access')
    db.upsert_role('Lab Technician / Security Analyst', 'Scan and triage')
    db.upsert_role('Viewer', 'Read-only')

    conn = db.connect()
    try:
        roles = {r['name']: r['id'] for r in conn.execute("SELECT id, name FROM roles").fetchall()}
    finally:
        conn.close()

    # Admin user
    pw_hash, salt = hash_password(Config.DEFAULT_ADMIN_PASSWORD)
    conn = db.connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, salt, role_id, active) "
            "VALUES (?, ?, ?, ?, 1)",
            ('admin', pw_hash, salt, roles['Administrator']),
        )
        conn.commit()
    finally:
        conn.close()

    # Loopback demo target. The location is deliberately neutral: this row exists
    # on every profile, home or hotspot, so it must not claim to be a laboratory.
    loop = db.add_device('127.0.0.1', hostname='localhost', location='loopback')
    _authorize(db, loop, 'demo')
    db.add_allowlist_entry(loop, 22, 'tcp', 'ssh')
    db.add_allowlist_entry(loop, 80, 'tcp', 'http')
    db.add_allowlist_entry(loop, 5091, 'tcp', 'http-alt')

    # This machine on its real network, plus the router. Both are useful for a
    # first demonstration and both are private addresses on the local segment.
    info = netinfo.interface_info()
    if info['ip'] and info['ip'] != '127.0.0.1':
        host_id = db.add_device(info['ip'], hostname=socket.gethostname(),
                                location='this host')
        _authorize(db, host_id, 'PortWatch host')
        db.add_allowlist_entry(host_id, 5091, 'tcp', 'http-alt')
    if info['gateway']:
        gw_id = db.add_device(info['gateway'], hostname='gateway', location='network',
                              criticality=2)
        _authorize(db, gw_id, 'Local gateway')
        db.add_allowlist_entry(gw_id, 443, 'tcp', 'https')
        db.add_allowlist_entry(gw_id, 80, 'tcp', 'http')

    print('Seed complete.')
    print(f"  Login:    admin / {Config.DEFAULT_ADMIN_PASSWORD}")
    print(f"  This host: {info['ip']} ({info['subnet']})")
    if info['gateway']:
        print(f"  Gateway:   {info['gateway']}")
    print('  Open http://127.0.0.1:5091 and sign in.')
    print('  Change the password after first sign-in: Account -> Change password.')


if __name__ == '__main__':
    seed()
