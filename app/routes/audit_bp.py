import json

from flask import Blueprint, render_template, request
from app.auth import login_required, role_required, get_current_user
from core.db import DB
from config import Config

audit_bp = Blueprint('audit_bp', __name__)


@audit_bp.route('/audit')
@login_required
@role_required('Administrator')
def audit():
    action = request.args.get('action', '').strip()
    query = "SELECT a.*, u.username FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id"
    params = []
    if action:
        query += " WHERE a.action = ?"
        params.append(action)
    query += " ORDER BY a.id DESC LIMIT 300"

    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        logs = []
        for row in conn.execute(query, params).fetchall():
            item = dict(row)
            try:
                item['details'] = json.loads(item.get('details_json') or '{}')
            except (ValueError, TypeError):
                item['details'] = {}
            logs.append(item)
        actions = [r['action'] for r in conn.execute(
            "SELECT DISTINCT action FROM audit_log ORDER BY action"
        ).fetchall()]
    finally:
        conn.close()

    return render_template('audit.html', logs=logs, actions=actions, action=action,
                           user=get_current_user())
