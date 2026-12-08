from flask import Blueprint, render_template
from app.auth import login_required, get_current_user
from core import discovery
from core.db import DB
from config import Config

dashboard_bp = Blueprint('dashboard_bp', __name__)


def _trend_chart(trend, width=640, height=210, pl=44, pr=18, pt=18, pb=32):
    """Server-rendered geometry for the two-line "open ports / findings" chart.

    No chart library and no browser JS: the route returns plain coordinates and
    the template draws an SVG. Two series share one Y scale so the lines can be
    compared directly. Returns None when there is nothing to plot.
    """
    n = len(trend)
    if n == 0:
        return None

    ports = [int(t.get('open_ports') or 0) for t in trend]
    finds = [int(t.get('findings') or 0) for t in trend]
    y_max = max(1, max(ports + finds))
    inner_w = width - pl - pr
    inner_h = height - pt - pb

    def x(i):
        return pl + (inner_w * i / (n - 1) if n > 1 else inner_w / 2)

    def y(v):
        return pt + inner_h * (1 - (v / y_max))

    def line(values):
        return " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(values))

    # Y gridlines: zero, the midpoint and the rounded top. Ticks are labelled
    # with whole numbers so the axis reads cleanly.
    mid = y_max / 2
    ticks = [
        {"v": 0, "y": round(y(0), 1)},
        {"v": round(mid), "y": round(y(mid), 1)},
        {"v": y_max, "y": round(y(y_max), 1)},
    ]

    dots = []
    for i, t in enumerate(trend):
        dots.append({
            "i": i, "id": t["id"],
            "x": round(x(i), 1),
            "yp": round(y(ports[i]), 1),
            "yf": round(y(finds[i]), 1),
            "ports": ports[i], "findings": finds[i],
        })

    labels = [{"x": round(x(i), 1), "text": f"#{t['id']}"} for i, t in enumerate(trend)]

    return {
        "width": width, "height": height, "pl": pl, "pr": pr, "pt": pt, "pb": pb,
        "right": width - pr, "bottom": height - pb,
        "ports": line(ports), "findings": line(finds),
        "dots": dots, "ticks": ticks, "labels": labels, "y_max": y_max,
        "last_ports": ports[-1], "last_findings": finds[-1], "n": n,
        "max_findings": max(finds),
    }


@dashboard_bp.route('/')
@dashboard_bp.route('/dashboard')
@login_required
def dashboard():
    db = DB(Config.DATABASE)
    conn = db.connect()
    try:
        devices = conn.execute("SELECT COUNT(*) AS c FROM devices").fetchone()['c']
        authorized = conn.execute(
            "SELECT COUNT(DISTINCT device_id) AS c FROM authorizations WHERE revoked = 0"
        ).fetchone()['c']
        open_findings = conn.execute(
            "SELECT COUNT(*) AS c FROM findings WHERE status = 'open'"
        ).fetchone()['c']
        scans_total = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()['c']
        last_scan = conn.execute(
            "SELECT id, status, started_at, finished_at FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()

        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) AS c FROM findings WHERE status = 'open' GROUP BY severity"
        ).fetchall()
        severity = {'high': 0, 'medium': 0, 'low': 0}
        for row in severity_rows:
            severity[row['severity']] = row['c']

        findings = [dict(r) for r in conn.execute(
            """
            SELECT f.*, d.hostname FROM findings f
            LEFT JOIN devices d ON d.id = f.device_id
            WHERE f.status = 'open'
            ORDER BY CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
                     f.last_seen_at DESC LIMIT 8
            """
        ).fetchall()]

        recent_scans = [dict(r) for r in conn.execute(
            """
            SELECT s.*, u.username,
                   (SELECT COUNT(*) FROM scan_results r WHERE r.scan_id = s.id) AS open_ports
            FROM scans s LEFT JOIN users u ON u.id = s.requested_by
            ORDER BY s.id DESC LIMIT 5
            """
        ).fetchall()]

        # Trend: open ports + new findings for the last twelve finished runs.
        trend_rows = [dict(r) for r in conn.execute(
            """
            SELECT s.id, s.status,
                   (SELECT COUNT(*) FROM scan_results r WHERE r.scan_id = s.id) AS open_ports,
                   (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS findings
            FROM scans s ORDER BY s.id DESC LIMIT 12
            """
        ).fetchall()]
        trend = list(reversed(trend_rows))
    finally:
        conn.close()

    for row in recent_scans:
        from app.routes.scans_bp import friendly_label
        row['label'] = friendly_label(row.get('nmap_args'))

    # Alert banner (FR-08). Counts open findings at or above the configured
    # floor, so it and the email always agree.
    from core import notify
    alert_floor = notify.threshold()
    alert_count = sum(severity[s] for s in ('low', 'medium', 'high')
                      if notify.is_at_or_above(s, alert_floor))

    max_ports = max([1] + [t['open_ports'] for t in trend])
    network = discovery.netinfo.interface_info()
    return render_template(
        'dashboard.html',
        devices_count=devices,
        authorized_count=authorized,
        open_findings=open_findings,
        scans_count=scans_total,
        severity=severity,
        total_severity=max(1, sum(severity.values())),
        last_scan=dict(last_scan) if last_scan else None,
        findings=findings,
        recent_scans=recent_scans,
        trend=trend,
        trend_max=max_ports,
        chart=_trend_chart(trend),
        first_run=devices == 0,
        network=network,
        nmap=discovery.nmap_path(),
        user=get_current_user(),
        alert_count=alert_count,
        alert_floor=alert_floor,
        alert_email=notify.email_configured(),
    )


@dashboard_bp.route('/glossary')
@dashboard_bp.route('/guide')
@dashboard_bp.route('/help')
@login_required
def help_page():
    return render_template('help.html', user=get_current_user(),
                           nmap=discovery.nmap_path())