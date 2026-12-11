import os
import secrets
import sys
import threading
import time

from flask import Flask, session, request, render_template, redirect, url_for, flash

from config import Config

_NET_CACHE = {"ts": 0.0, "value": None}
_SCHEDULER_STARTED = False


def _app_dir() -> str:
    """Where this package's templates and static files live.

    PyInstaller sets sys._MEIPASS to the temporary unpack folder for a frozen
    onefile build, and the package is placed under <_MEIPASS>\\app. Spelling
    the folder out here means Flask finds the templates in both a source run
    and inside the .exe, instead of relying on how __file__ is rewritten.
    """
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        return os.path.join(bundle, "app")
    return os.path.dirname(os.path.abspath(__file__))


def _testing() -> bool:
    return bool(os.environ.get("PYTEST_CURRENT_TEST"))


def _network_context():
    """Interface details for the header chip. Cached: ipconfig is not free."""
    from core import netinfo

    now = time.time()
    if not _NET_CACHE["value"] or now - _NET_CACHE["ts"] > 60:
        try:
            _NET_CACHE["value"] = netinfo.interface_info()
        except Exception:
            _NET_CACHE["value"] = {"ip": "127.0.0.1", "subnet": "127.0.0.0/8",
                                   "gateway": "", "adapter": "", "platform": ""}
        _NET_CACHE["ts"] = now
    return _NET_CACHE["value"]


def _site_context():
    """Which network's database the app is serving.

    The launcher picks a profile folder per network (see core/sites.py) and
    writes site.json into it. Reading that file here lets every page show which
    network is being watched - without it, two different databases look
    identical on screen, which is exactly the confusion this design removes.
    """
    try:
        from core import sites
    except Exception:
        return None
    try:
        meta = sites.read_meta(Config.INSTANCE_DIR)
    except Exception:
        meta = None
    if not meta:
        return None
    name = meta.get("name") or "Custom folder"
    return {
        "name": name,
        "fingerprint": meta.get("fingerprint") or {},
        "description": sites.describe(meta) if meta.get("fingerprint") else "",
        "folder": os.path.basename(Config.INSTANCE_DIR),
    }


def _share_context():
    """The address a phone should open, for the topbar Share / QR dialog.

    Built from the machine's own LAN address rather than the browser's host, so
    the QR still points somewhere reachable when the admin is looking at
    127.0.0.1. ``lan`` is False when the server is bound to localhost only -
    the honest answer to "why can't my phone reach it".
    """
    net = _network_context() or {}
    ip = (net.get("ip") or "").strip()
    try:
        port = int(request.environ.get("SERVER_PORT") or Config.BIND_PORT)
    except (TypeError, ValueError):
        port = Config.BIND_PORT
    host = (Config.BIND_HOST or "").strip().lower()
    # A phone can only reach a real local address. A loopback or missing
    # address would encode a code that goes nowhere, so treat it as not
    # shareable even when the socket is bound to 0.0.0.0.
    reachable = bool(ip) and not ip.startswith("127.") and ip != "::1"
    lan = reachable and host not in ("", "127.0.0.1", "localhost", "::1")
    tail = "" if port == 80 else f":{port}"
    return {"ip": ip, "port": port,
            "url": f"http://{ip}{tail}" if reachable else "", "lan": lan}


def _start_scheduler(app):
    global _SCHEDULER_STARTED
    if _SCHEDULER_STARTED or _testing():
        return
    _SCHEDULER_STARTED = True

    def loop():
        from core import scheduler
        scheduler.run_forever(app)

    thread = threading.Thread(target=loop, daemon=True, name="portwatch-scheduler")
    thread.start()


def create_app(config_class=Config):
    app = Flask(
        __name__,
        template_folder=os.path.join(_app_dir(), "templates"),
        static_folder=os.path.join(_app_dir(), "static"),
    )
    app.config.from_object(config_class)
    os.makedirs(app.config["INSTANCE_DIR"], exist_ok=True)

    # Keep the schema current on every start. CREATE TABLE IF NOT EXISTS plus
    # the ALTER-based MIGRATIONS make this safe to repeat, and it is what adds
    # tables/columns introduced after this instance was first seeded.
    try:
        from core.db import init_db
        init_db(app.config["DATABASE"])
    except Exception:
        pass

    # Load the operator's risk-table overrides into the classifier's memory
    # cache, so the first scan of the session already honours them.
    try:
        from core.classifier import load_overrides, reband_findings
        load_overrides(app.config["DATABASE"])
        # Severity is derived, so a changed table must reach findings that are
        # still open - otherwise the list shows an old band beside a new score.
        if not _testing():
            reband_findings(app.config["DATABASE"])
    except Exception:
        pass

    from app.routes.auth_bp import auth_bp
    from app.routes.dashboard_bp import dashboard_bp
    from app.routes.devices_bp import devices_bp
    from app.routes.allowlist_bp import allowlist_bp
    from app.routes.scans_bp import scans_bp
    from app.routes.findings_bp import findings_bp
    from app.routes.audit_bp import audit_bp
    from app.routes.reports_bp import reports_bp
    from app.routes.users_bp import users_bp
    from app.routes.port_reference_bp import port_reference_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(devices_bp)
    app.register_blueprint(allowlist_bp)
    app.register_blueprint(scans_bp)
    app.register_blueprint(findings_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(port_reference_bp)

    # ------------------------------------------------------------------
    # Session identity refresh. The cookie records the role at sign-in, so a
    # demoted or deactivated account would otherwise keep its old rights for
    # the life of the session. Re-read the account on every request so a role
    # change, a deactivation or an admin password reset takes effect on the
    # very next click instead of eight hours later.
    # ------------------------------------------------------------------
    @app.before_request
    def _refresh_identity():
        if "user_id" not in session or request.endpoint == "static":
            return None
        from core.db import DB
        conn = DB(app.config["DATABASE"]).connect()
        try:
            row = conn.execute(
                "SELECT u.username, u.active, u.must_change_password, r.name AS role_name "
                "FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = ?",
                (session["user_id"],),
            ).fetchone()
        finally:
            conn.close()
        if row is None or not row["active"]:
            session.clear()
            flash("Your account is no longer active. Sign in again or ask an administrator.",
                  "warning")
            return redirect(url_for("auth_bp.login"))
        session["username"] = row["username"]
        session["role_name"] = row["role_name"]
        session["must_change"] = bool(row["must_change_password"])
        return None

    # ------------------------------------------------------------------
    # CSRF token helpers. Forms carry it; the tiny script in base.html also
    # injects it into any form that forgot, so no POST is left uncovered.
    # ------------------------------------------------------------------
    def csrf_token() -> str:
        token = session.get("_csrf")
        if not token:
            token = secrets.token_hex(16)
            session["_csrf"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.globals["app_version"] = "v1.1"

    @app.before_request
    def _csrf_protect():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return None
        expected = session.get("_csrf")
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
        # A POST must carry the token issued to this session. If the session has
        # none (no page was ever rendered for it), the request is refused too:
        # that is exactly the cross-site case we are guarding against.
        if not expected or sent != expected:
            return render_template(
                "error.html", code=400, title="Session expired",
                message="Your form session expired or the request came from another site. "
                        "Reload the page and try again.",
            ), 400
        return None

    @app.context_processor
    def inject_globals():
        return {"network": _network_context(), "site": _site_context(),
                "share": _share_context()}

    # ------------------------------------------------------------------
    # Forced password change. A user flagged must_change_password can only
    # reach the change-password page (and logout) until the flag clears. This
    # covers the first sign-in of an admin-created account and any admin reset.
    # ------------------------------------------------------------------
    @app.before_request
    def _force_password_change():
        if not session.get("must_change"):
            return None
        if request.endpoint in ("auth_bp.change_password", "auth_bp.logout", "static"):
            return None
        flash("Set a new password before continuing.", "warning")
        return redirect(url_for("auth_bp.change_password"))

    # ------------------------------------------------------------------
    # Field-length guard. MAX_CONTENT_LENGTH stops a huge upload (413), but
    # nothing stopped a single 1 MB text field from being stored and rendered.
    # One blanket cap on every submitted value keeps the database and the page
    # sane without a rule per form.
    # ------------------------------------------------------------------
    MAX_FIELD = 500

    @app.before_request
    def _limit_field_length():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return None
        for value in request.form.values():
            if len(value) > MAX_FIELD:
                return render_template(
                    "error.html", code=400, title="Field too long",
                    message=f"One of the fields is longer than {MAX_FIELD} characters. "
                            "Shorten it and try again.",
                ), 400
        return None

    @app.after_request
    def security_headers(response):
        if response.mimetype == "text/html":
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
            response.headers.setdefault("Referrer-Policy", "same-origin")
            # Everything is served from this app: no CDN, no web fonts, no
            # remote script. 'unsafe-inline' is needed because the tour and the
            # CSRF shim are inline in base.html; there is no eval anywhere.
            response.headers.setdefault("Content-Security-Policy", (
                "default-src 'self'; img-src 'self' data:; "
                "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                "font-src 'self'; connect-src 'self'; form-action 'self'; "
                "frame-ancestors 'self'; base-uri 'self'"
            ))
        return response

    # ------------------------------------------------------------------
    # Friendly error pages (no raw tracebacks to a panel)
    # ------------------------------------------------------------------
    @app.errorhandler(400)
    def _bad_request(error):
        return render_template("error.html", code=400, title="Bad request",
                               message="The request could not be understood. Reload and try again."), 400

    @app.errorhandler(403)
    def _forbidden(error):
        return render_template("error.html", code=403, title="Not allowed",
                               message="Your account does not have access to that page."), 403

    @app.errorhandler(404)
    def _not_found(error):
        return render_template("error.html", code=404, title="Page not found",
                               message="That page does not exist. Use the menu to get back."), 404

    @app.errorhandler(500)
    def _server_error(error):
        return render_template("error.html", code=500, title="Something went wrong",
                               message="PortWatch hit an unexpected error. The details were logged; "
                                       "go back and try again."), 500

    # ------------------------------------------------------------------
    # Startup housekeeping
    # ------------------------------------------------------------------
    if not _testing():
        try:
            from core import scan_service
            scan_service.reconcile_running_scans()
        except Exception:
            pass

    if app.config.get("ENABLE_SCHEDULER", True):
        _start_scheduler(app)

    return app


app = create_app()