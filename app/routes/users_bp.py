from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.auth import (login_required, role_required, get_current_user, hash_password,
                      password_problem)
from core.db import DB
from config import Config

users_bp = Blueprint('users_bp', __name__)


def _role_exists(db, role_id: int) -> bool:
    """True when the role id is real. The form's dropdown only offers real
    roles, so a miss means a stale page or a forged request, not a typo."""
    conn = db.connect()
    try:
        return conn.execute("SELECT 1 FROM roles WHERE id = ?", (role_id,)).fetchone() is not None
    finally:
        conn.close()


def _admin_role_id(db):
    conn = db.connect()
    try:
        row = conn.execute("SELECT id FROM roles WHERE name = 'Administrator'").fetchone()
        return row['id'] if row else None
    finally:
        conn.close()


def _active_admin_count(db):
    conn = db.connect()
    try:
        return conn.execute(
            "SELECT COUNT(*) AS c FROM users u JOIN roles r ON r.id = u.role_id "
            "WHERE r.name = 'Administrator' AND u.active = 1"
        ).fetchone()['c']
    finally:
        conn.close()


@users_bp.route('/users')
@login_required
@role_required('Administrator')
def users():
    db = DB(Config.DATABASE)
    return render_template('users.html', users=db.list_users(), roles=db.list_roles(),
                           user=get_current_user())


@users_bp.route('/users/add', methods=['POST'])
@login_required
@role_required('Administrator')
def add_user():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role_id = request.form.get('role_id', '')
    if not username or not password:
        flash('Username and password are required.', 'danger')
        return redirect(url_for('users_bp.users'))
    problem = password_problem(password, username)
    if problem:
        flash(problem, 'danger')
        return redirect(url_for('users_bp.users'))
    db = DB(Config.DATABASE)
    try:
        role_id_i = int(role_id)
    except (TypeError, ValueError):
        flash('Choose a role.', 'danger')
        return redirect(url_for('users_bp.users'))
    if not _role_exists(db, role_id_i):
        flash('That role no longer exists. Pick another.', 'danger')
        return redirect(url_for('users_bp.users'))

    pw_hash, salt = hash_password(password)
    conn = db.connect()
    try:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            flash(f"'{username}' already exists.", 'danger')
            return redirect(url_for('users_bp.users'))
        conn.execute(
            "INSERT INTO users (username, password_hash, salt, role_id, active, "
            "must_change_password) VALUES (?, ?, ?, ?, 1, 1)",
            (username, pw_hash, salt, role_id_i),
        )
        conn.commit()
    finally:
        conn.close()
    db.log_audit('USER_ADD', actor_id=session.get('user_id'),
                 details={'username': username, 'role_id': role_id_i})
    flash(f'User {username} created. They must set a new password at first sign-in.', 'success')
    return redirect(url_for('users_bp.users'))


@users_bp.route('/users/<int:user_id>/toggle', methods=['POST'])
@login_required
@role_required('Administrator')
def toggle_user(user_id):
    if user_id == session.get('user_id'):
        flash('You cannot deactivate your own account.', 'danger')
        return redirect(url_for('users_bp.users'))
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT u.active, r.name AS role_name FROM users u JOIN roles r ON r.id = u.role_id "
            "WHERE u.id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        flash('User not found.', 'danger')
        return redirect(url_for('users_bp.users'))
    if row['active'] and row['role_name'] == 'Administrator' and _active_admin_count(db) <= 1:
        flash('That is the last active administrator. Promote another account first.', 'danger')
        return redirect(url_for('users_bp.users'))
    db.set_user_active(user_id, not row['active'])
    db.log_audit('USER_TOGGLE', actor_id=session.get('user_id'),
                 details={'user_id': user_id, 'active': not row['active']})
    flash('Account ' + ('deactivated.' if row['active'] else 'reactivated.'), 'success')
    return redirect(url_for('users_bp.users'))


@users_bp.route('/users/<int:user_id>/role', methods=['POST'])
@login_required
@role_required('Administrator')
def change_role(user_id):
    db = DB(Config.DATABASE)
    try:
        role_id = int(request.form.get('role_id', ''))
    except (TypeError, ValueError):
        flash('Choose a role.', 'danger')
        return redirect(url_for('users_bp.users'))
    if not _role_exists(db, role_id):
        flash('That role no longer exists. Pick another.', 'danger')
        return redirect(url_for('users_bp.users'))
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT u.active, r.name AS role_name FROM users u JOIN roles r ON r.id = u.role_id "
            "WHERE u.id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        flash('User not found.', 'danger')
        return redirect(url_for('users_bp.users'))
    if (row['role_name'] == 'Administrator' and row['active']
            and _active_admin_count(db) <= 1
            and role_id != _admin_role_id(db)):
        flash('That is the last active administrator. Promote another account first.', 'danger')
        return redirect(url_for('users_bp.users'))
    db.set_user_role(user_id, role_id)
    db.log_audit('USER_ROLE', actor_id=session.get('user_id'),
                 details={'user_id': user_id, 'role_id': role_id})
    flash('Role updated.', 'success')
    return redirect(url_for('users_bp.users'))


@users_bp.route('/users/<int:user_id>/password', methods=['POST'])
@login_required
@role_required('Administrator')
def reset_password(user_id):
    password = request.form.get('password', '')
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        row = conn.execute("SELECT username FROM users WHERE id = ?",
                           (user_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        flash('User not found.', 'danger')
        return redirect(url_for('users_bp.users'))
    problem = password_problem(password, row['username'])
    if problem:
        flash(problem, 'danger')
        return redirect(url_for('users_bp.users'))
    pw_hash, salt = hash_password(password)
    db.set_user_password(user_id, pw_hash, salt)
    # An administrator set this password, so the user must replace it on their
    # next sign-in.
    db.set_user_must_change(user_id, True)
    db.log_audit('USER_PASSWORD_RESET', actor_id=session.get('user_id'),
                 details={'user_id': user_id})
    flash('Password reset. The user must change it at next sign-in.', 'success')
    return redirect(url_for('users_bp.users'))


# --------------------------------------------------------------------------
# Risk-table editor (D-31). Adjusts the service risk scores the severity
# classifier uses, without touching code.
# --------------------------------------------------------------------------
@users_bp.route('/risk')
@login_required
@role_required('Administrator')
def risk_table():
    from core import classifier, notify, portinfo
    db = DB(Config.DATABASE)
    overrides = db.list_risk_overrides()
    override_map = {o['service']: o for o in overrides}
    table = classifier.effective_risk_table()
    rows = []
    for service in sorted(table):
        override = override_map.get(service)
        rows.append({
            'service': service,
            'risk': table[service],
            'default': classifier.SERVICE_RISK.get(service),
            'overridden': override is not None,
            'updated_by': (override or {}).get('updated_by'),
            'updated_at': (override or {}).get('updated_at'),
            # What the service actually is, so a score is never set blind.
            'info': portinfo.port_info(service),
        })
    return render_template('risk.html', rows=rows, overrides=override_map,
                           threshold=notify.threshold(), user=get_current_user())


@users_bp.route('/risk/set', methods=['POST'])
@login_required
@role_required('Administrator')
def set_risk():
    from core import classifier
    service = request.form.get('service', '').strip().lower()
    raw = request.form.get('risk', '')
    if not service:
        flash('A service name is required.', 'danger')
        return redirect(url_for('users_bp.risk_table'))
    try:
        risk = int(raw)
    except (TypeError, ValueError):
        flash('The risk score must be a whole number from 0 to 10.', 'danger')
        return redirect(url_for('users_bp.risk_table'))
    if not 0 <= risk <= 10:
        flash('The risk score must be between 0 and 10.', 'danger')
        return redirect(url_for('users_bp.risk_table'))
    db = DB(Config.DATABASE)
    db.set_risk_override(service, risk, updated_by=session.get('username', ''))
    classifier.set_override(service, risk)
    classifier.reband_findings(Config.DATABASE)
    db.log_audit('RISK_OVERRIDE_SET', actor_id=session.get('user_id'),
                 details={'service': service, 'risk': risk})
    flash(f'Risk for "{service}" set to {risk}. Open findings were re-banded; the next scan uses it too.', 'success')
    return redirect(url_for('users_bp.risk_table'))


@users_bp.route('/risk/<service>/delete', methods=['POST'])
@login_required
@role_required('Administrator')
def delete_risk(service):
    from core import classifier
    db = DB(Config.DATABASE)
    db.delete_risk_override(service)
    classifier.clear_override(service)
    classifier.reband_findings(Config.DATABASE)
    db.log_audit('RISK_OVERRIDE_CLEARED', actor_id=session.get('user_id'),
                 details={'service': service})
    flash(f'Override for "{service}" removed; the built-in score applies again.', 'info')
    return redirect(url_for('users_bp.risk_table'))