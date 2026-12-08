import threading
import time

from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from core.db import DB
from app.auth import (verify_password, get_current_user, safe_next, hash_password,
                      password_problem)
from config import Config

auth_bp = Blueprint('auth_bp', __name__)

# Simple in-memory login throttle. Enough for a single-instance lab tool and
# keeps a demo from being trivially brute-forced.
_FAILS = {}
_FAILS_LOCK = threading.Lock()


def _throttle_key(username: str) -> str:
    """Key a failed sign-in on the account *and* the address it came from.

    Keying on the username alone is a denial-of-service hole: anyone who can
    reach the login page could spend five wrong guesses on `admin` and lock the
    real owner out for the whole lockout window, repeatedly, from anywhere. With
    the address in the key an attacker can only lock themselves out, while a
    single machine still cannot hammer one account.
    """
    name = (username or '').strip().lower() or '-'
    return "%s@%s" % (name, request.remote_addr or 'unknown')


def _locked_for(key: str) -> int:
    with _FAILS_LOCK:
        entry = _FAILS.get(key)
        if not entry:
            return 0
        count, first = entry
        if count < Config.LOGIN_MAX_ATTEMPTS:
            return 0
        remaining = int(Config.LOGIN_LOCKOUT_SECONDS - (time.time() - first))
        if remaining <= 0:
            _FAILS.pop(key, None)
            return 0
        return remaining


def _record_failure(key: str) -> None:
    with _FAILS_LOCK:
        count, first = _FAILS.get(key, (0, time.time()))
        if time.time() - first > Config.LOGIN_LOCKOUT_SECONDS:
            count, first = 0, time.time()
        _FAILS[key] = (count + 1, first)


def _clear_failures(key: str) -> None:
    with _FAILS_LOCK:
        _FAILS.pop(key, None)


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        db = DB(Config.DATABASE)
        key = _throttle_key(username)

        locked = _locked_for(key)
        if locked:
            db.log_audit('LOGIN_THROTTLED', details={'username': username,
                                                     'source_ip': request.remote_addr})
            flash(f'Too many failed attempts. Try again in {locked} second(s).', 'danger')
            response = render_template('login.html')
            return response, 429, {'Retry-After': str(locked)}

        conn = db.connect()
        try:
            cur = conn.execute(
                "SELECT id, username, password_hash, salt, role_id, active, "
                "must_change_password FROM users WHERE username = ?", (username,))
            user = cur.fetchone()
            bad = (user is None or not user['active']
                   or not verify_password(password, user['password_hash'], user['salt']))
            if bad:
                _record_failure(key)
                # Failed sign-ins belong in the audit trail of a scanning tool.
                db.log_audit('LOGIN_FAILED', details={'username': username,
                                                      'source_ip': request.remote_addr})
                flash('Invalid credentials.', 'danger')
                return render_template('login.html')

            cur2 = conn.execute("SELECT name FROM roles WHERE id = ?", (user['role_id'],))
            role = cur2.fetchone()
            # Keep the CSRF token across the session reset, otherwise the first
            # POST after signing in would be refused.
            keep_csrf = session.get('_csrf')
            session.clear()
            if keep_csrf:
                session['_csrf'] = keep_csrf
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role_name'] = role['name'] if role else ''
            session['must_change'] = bool(user['must_change_password'])
            # "Remember me" keeps the cookie past a browser restart (bounded by
            # PERMANENT_SESSION_LIFETIME). Left unchecked, the cookie is a plain
            # browser-session cookie that dies when the browser closes.
            session.permanent = request.form.get('remember') == '1'
            _clear_failures(key)
            db.log_audit('LOGIN', actor_id=user['id'],
                         details={'username': user['username'],
                                  'role': session['role_name'],
                                  'source_ip': request.remote_addr})
            flash('Logged in successfully.', 'success')
            if session['must_change']:
                return redirect(url_for('auth_bp.change_password'))
            return redirect(safe_next(request.args.get('next')))
        finally:
            conn.close()
    return render_template('login.html')


@auth_bp.route('/logout')
def logout():
    if session.get('user_id'):
        DB(Config.DATABASE).log_audit('LOGOUT', actor_id=session.get('user_id'),
                                      details={'username': session.get('username')})
    session.clear()
    flash('Logged out.', 'info')
    return redirect(url_for('auth_bp.login'))


@auth_bp.route('/account/password', methods=['GET', 'POST'])
def change_password():
    if 'user_id' not in session:
        flash('Please log in to continue.', 'warning')
        return redirect(url_for('auth_bp.login', next=request.url))

    if request.method == 'POST':
        current = request.form.get('current_password', '')
        new = request.form.get('new_password', '')
        confirm = request.form.get('confirm_password', '')
        db = DB(Config.DATABASE)
        conn = db.connect()
        try:
            row = conn.execute(
                "SELECT password_hash, salt FROM users WHERE id = ?",
                (session['user_id'],)).fetchone()
        finally:
            conn.close()

        if row is None or not verify_password(current, row['password_hash'], row['salt']):
            flash('Your current password is not correct.', 'danger')
        elif new != confirm:
            flash('The two new passwords do not match.', 'danger')
        elif password_problem(new, session.get('username', '')):
            flash(password_problem(new, session.get('username', '')), 'danger')
        elif verify_password(new, row['password_hash'], row['salt']):
            flash('That is already your password. Choose a different one.', 'danger')
        else:
            new_hash, new_salt = hash_password(new)
            db.set_user_password(session['user_id'], new_hash, new_salt)
            db.set_user_must_change(session['user_id'], False)
            session['must_change'] = False
            db.log_audit('PASSWORD_CHANGED', actor_id=session['user_id'],
                         details={'username': session.get('username')})
            flash('Password changed.', 'success')
            return redirect(url_for('dashboard_bp.dashboard'))

    return render_template('account.html', user=get_current_user())