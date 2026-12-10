import csv
import io
import json
from datetime import datetime

from flask import Blueprint, render_template, send_file, flash, redirect, url_for, session
from app.auth import login_required, role_required, get_current_user
from core.conformance import approved_pairs, display_verdict
from core.db import DB
from config import Config

reports_bp = Blueprint('reports_bp', __name__)


@reports_bp.route('/reports')
@login_required
def reports():
    user = get_current_user()
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        counts = {
            'devices': conn.execute("SELECT COUNT(*) AS c FROM devices").fetchone()['c'],
            'scans': conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()['c'],
            'findings': conn.execute("SELECT COUNT(*) AS c FROM findings").fetchone()['c'],
        }
    finally:
        conn.close()
    return render_template('reports.html', user=user, counts=counts)


@reports_bp.route('/reports/findings.csv')
@login_required
@role_required('Administrator', 'Lab Technician / Security Analyst')
def findings_csv():
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        cur = conn.execute("SELECT * FROM findings ORDER BY id DESC")
        findings = [dict(r) for r in cur.fetchall()]
        approved = approved_pairs(conn)
    finally:
        conn.close()

    # Show the live verdict: a finding whose port is on the allowlist now reads
    # 'approved', matching the findings page and the device page.
    for item in findings:
        item["verdict"] = display_verdict(item, approved)

    fieldnames = ["id", "ip_address", "port", "protocol", "severity", "verdict",
                  "finding_type", "reason", "status", "occurrence_count",
                  "first_seen_at", "last_seen_at"]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    for item in findings:
        writer.writerow({k: item.get(k, '') for k in fieldnames})
    data = io.BytesIO(buffer.getvalue().encode('utf-8'))
    return send_file(data, mimetype='text/csv', as_attachment=True,
                     download_name='PortWatch_findings.csv')


@reports_bp.route('/reports/print')
@login_required
def print_report():
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        cur = conn.execute("SELECT * FROM findings ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id DESC")
        findings = [dict(r) for r in cur.fetchall()]
        approved = approved_pairs(conn)
        cur2 = conn.execute("SELECT * FROM devices ORDER BY ip_address")
        devices = [dict(r) for r in cur2.fetchall()]
    finally:
        conn.close()

    for item in findings:
        item["verdict"] = display_verdict(item, approved)

    user = get_current_user()
    return render_template('report_print.html', findings=findings, devices=devices,
                           user=user, now=datetime.now().strftime('%Y-%m-%d %H:%M'))