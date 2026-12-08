import os
import hashlib
import hmac
from functools import wraps
from flask import session, redirect, url_for, flash, request, render_template

from core.db import DB


def hash_password(password: str, salt: bytes = None) -> tuple:
    if salt is None:
        salt = os.urandom(16)
    elif isinstance(salt, str):
        salt = salt.encode('utf-8')
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 310000)
    return dk.hex(), salt.hex()


def verify_password(password: str, password_hash_hex: str, salt_hex: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        dk_check, _ = hash_password(password, salt)
        return hmac.compare_digest(dk_check, password_hash_hex)
    except Exception:
        return False


def password_problem(password: str, username: str = "") -> str:
    """Return why a password is unacceptable, or "" when it is fine.

    One rule for every place that sets a password (own change, admin add, admin
    reset), so the policy can never drift between them. The bar is deliberately
    modest: long enough to matter, not the username, and two character classes.
    """
    if len(password) < 8:
        return "The password must be at least 8 characters."
    if username and password.strip().lower() == username.strip().lower():
        return "The password cannot be the same as the username."
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        return "The password must contain at least one letter and one digit."
    return ""


def safe_next(raw: str) -> str:
    """Only ever redirect to a path inside this app.

    Rejects absolute URLs, protocol-relative URLs (`//host`) and the
    backslash trick (`/\\evil.com`) that browsers treat as `//evil.com`.
    """
    default = url_for('dashboard_bp.dashboard')
    if not raw:
        return default
    raw = raw.strip()
    if not raw.startswith('/'):
        return default
    if raw.startswith('//') or raw.startswith('/\\') or '\\' in raw:
        return default
    if '://' in raw:
        return default
    return raw


def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to continue.', 'warning')
            return redirect(url_for('auth_bp.login', next=request.url))
        return f(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """Gate a route by role.

    A missing login redirects to the sign-in page. A wrong role gets a real 403
    page (with the sidebar intact), not a bare abort that throws the flashed
    message away.
    """
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if 'user_id' not in session:
                flash('Please log in to continue.', 'warning')
                return redirect(url_for('auth_bp.login', next=request.url))
            user_role = session.get('role_name', '')
            if roles and user_role not in roles:
                return render_template(
                    'error.html',
                    code=403,
                    title='Not allowed',
                    message=('Your role (%s) cannot do that. Ask an Administrator '
                             'to grant access or switch accounts.' % (user_role or 'unknown')),
                ), 403
            return f(*args, **kwargs)
        return wrapped
    return decorator


def get_current_user(db_path: str = None):
    if 'user_id' not in session:
        return None
    db = DB(db_path)
    conn = db.connect()
    try:
        cur = conn.execute("""
            SELECT u.id, u.username, u.active, r.name as role_name, r.id as role_id
            FROM users u
            JOIN roles r ON r.id = u.role_id
            WHERE u.id = ?
        """, (session['user_id'],))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()