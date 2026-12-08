# PortWatch config
import os
import secrets
import sys


def _base_dir() -> str:
    """The folder PortWatch treats as "home".

    Running from source this is the folder holding config.py (the project
    root). Frozen into an .exe it must instead be the folder holding the
    executable: a PyInstaller onefile bundle is unpacked to a temporary
    folder that is deleted on exit, so the database, the persisted secret
    and the portable Nmap folder have to sit next to the .exe, not inside
    the bundle. Getting this wrong means the database silently resets on
    every launch.
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.abspath(os.path.dirname(__file__))


BASE_DIR = _base_dir()
# The launcher sets PORTWATCH_DATA_DIR to the profile folder for the network it
# detected (see core/sites.py). Without it - the test suite, or running the app
# directly with Python - the legacy instance folder is used, exactly as before.
INSTANCE_DIR = os.environ.get("PORTWATCH_DATA_DIR") or os.path.join(BASE_DIR, "instance")


def _persisted_secret() -> str:
    """A real, per-install secret key.

    The old default was the literal string "dev-change-me", which means anyone
    could forge a session cookie. We generate a random key once and keep it in
    instance/secret_key, so sessions survive a restart without ever shipping a
    known key. SECRET_KEY in the environment still wins.
    """
    env = os.environ.get("SECRET_KEY")
    if env:
        return env
    path = os.path.join(INSTANCE_DIR, "secret_key")
    try:
        os.makedirs(INSTANCE_DIR, exist_ok=True)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                value = fh.read().strip()
            if value:
                return value
        value = secrets.token_hex(32)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(value)
        return value
    except OSError:
        return secrets.token_hex(32)


class Config:
    SECRET_KEY = _persisted_secret()
    BASE_DIR = BASE_DIR
    INSTANCE_DIR = INSTANCE_DIR
    DATABASE = os.path.join(INSTANCE_DIR, "portwatch.db")
    NMAP_TIMEOUT = 300
    SCAN_PREFIXES = ["127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    LOG_LEVEL = "INFO"

    # Scanning limits. One /24 at a time keeps a typo from turning into a
    # 16-million-address scan that stalls the whole app.
    HOST_LIMIT = 254

    # Session hardening.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("PORTWATCH_SECURE_COOKIES", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 8 * 60 * 60
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024

    # Login throttling.
    LOGIN_MAX_ATTEMPTS = 5
    LOGIN_LOCKOUT_SECONDS = 300

    # Background scheduler for saved scans.
    ENABLE_SCHEDULER = os.environ.get("PORTWATCH_SCHEDULER", "1") != "0"

    # ------------------------------------------------------------------
    # Alerts (FR-08). Severity threshold drives both the dashboard banner and
    # the optional email. Default "high" so a demo is quiet unless there is a
    # real problem; set PORTWATCH_ALERT_SEVERITY=medium/low/off to widen or
    # silence it. Email is a no-op unless SMTP host + recipient are set.
    # ------------------------------------------------------------------
    ALERT_SEVERITY = os.environ.get("PORTWATCH_ALERT_SEVERITY", "high").lower()
    ALERT_TO = os.environ.get("PORTWATCH_ALERT_TO", "")
    ALERT_FROM = os.environ.get("PORTWATCH_ALERT_FROM", os.environ.get("PORTWATCH_SMTP_USER", ""))
    SMTP_HOST = os.environ.get("PORTWATCH_SMTP_HOST", "")
    SMTP_PORT = int(os.environ.get("PORTWATCH_SMTP_PORT", "587"))
    SMTP_USER = os.environ.get("PORTWATCH_SMTP_USER", "")
    SMTP_PASSWORD = os.environ.get("PORTWATCH_SMTP_PASSWORD", "")
    SMTP_USE_TLS = os.environ.get("PORTWATCH_SMTP_TLS", "1") != "0"

    # Binding. Default is localhost only; set BIND_HOST=0.0.0.0 to demo on LAN.
    BIND_HOST = os.environ.get("BIND_HOST", "127.0.0.1")
    BIND_PORT = int(os.environ.get("BIND_PORT", "5091"))

    # Seed password. Override with PORTWATCH_ADMIN_PASSWORD on a shared machine.
    DEFAULT_ADMIN_PASSWORD = os.environ.get("PORTWATCH_ADMIN_PASSWORD", "admin123")