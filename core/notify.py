# PortWatch alerting (FR-08)
"""One place that decides whether a set of findings deserves attention.

Two consumers share the same threshold (`PORTWATCH_ALERT_SEVERITY`):
  * the dashboard banner, which always works with no configuration, and
  * this module's email, which is a deliberate no-op until SMTP is set.

Nothing here ever raises into a scan: a scan must finish even if the mail
server is down. Every failure is logged to the audit trail by the caller or
swallowed and reported in the returned dict.
"""
import smtplib
from email.message import EmailMessage
from typing import Dict, List, Optional

from config import Config

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


def threshold() -> str:
    """The configured floor, normalised. 'off' disables alerts entirely."""
    value = (Config.ALERT_SEVERITY or "high").lower().strip()
    return value if value in ("low", "medium", "high") else "off"


def alerts_enabled() -> bool:
    return threshold() != "off"


def is_at_or_above(severity: str, floor: Optional[str] = None) -> bool:
    floor = floor or threshold()
    if floor == "off":
        return False
    return SEVERITY_ORDER.get((severity or "").lower(), 0) >= SEVERITY_ORDER.get(floor, 99)


def select(findings: List[Dict], floor: Optional[str] = None) -> List[Dict]:
    """Rows whose severity meets the configured floor, highest first."""
    hits = [f for f in findings if is_at_or_above(f.get("severity", ""), floor)]
    return sorted(hits, key=lambda f: -SEVERITY_ORDER.get((f.get("severity") or "").lower(), 0))


def email_configured() -> bool:
    """The email path needs a host and a recipient; user/password are optional.

    An internal relay often needs no auth, so only host + recipient gate it.
    """
    return bool(Config.SMTP_HOST and Config.ALERT_TO)


def _body(findings: List[Dict], scan: Dict) -> str:
    lines = [
        "PortWatch found open ports at or above the alert severity "
        f"'{threshold()}'.",
        "",
        f"Scan: #{scan.get('scan_id', '?')}  engine: {scan.get('engine', '?')}  "
        f"hosts scanned: {scan.get('hosts_scanned', '?')}",
        f"Time: {scan.get('finished_at', '')}",
        "",
        f"{len(findings)} finding(s):",
        "",
    ]
    for f in findings:
        lines.append(
            f"  [{str(f.get('severity', '')).upper():6}] "
            f"{f.get('ip_address', '?')}:{f.get('port', '?')}/{f.get('protocol', 'tcp')} "
            f"{f.get('service') or f.get('finding_type', '')}"
        )
        if f.get("reason"):
            lines.append(f"           {f['reason']}")
    lines += [
        "",
        "This is an automated message from PortWatch. Review the Findings page "
        "and either approve the port or close it on the host.",
    ]
    return "\n".join(lines)


def send_email(findings: List[Dict], scan: Dict) -> Dict:
    """Send one alert email. No-op (ok=False, reason) when not configured."""
    if not alerts_enabled():
        return {"ok": False, "sent": False, "reason": "alerts disabled"}
    hits = select(findings)
    if not hits:
        return {"ok": True, "sent": False, "reason": "nothing at or above threshold"}
    if not email_configured():
        return {"ok": False, "sent": False, "reason": "SMTP not configured"}

    count = len(hits)
    subject = (f"[PortWatch] {count} {threshold()}-severity finding"
               f"{'s' if count != 1 else ''} on scan #{scan.get('scan_id', '?')}")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = Config.ALERT_FROM or Config.SMTP_USER or "portwatch@localhost"
    msg["To"] = Config.ALERT_TO
    msg.set_content(_body(hits, scan))

    try:
        if Config.SMTP_PORT == 465:
            with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as smtp:
                if Config.SMTP_USER:
                    smtp.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as smtp:
                if Config.SMTP_USE_TLS:
                    smtp.starttls()
                if Config.SMTP_USER:
                    smtp.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                smtp.send_message(msg)
        return {"ok": True, "sent": True, "recipients": Config.ALERT_TO, "count": count}
    except Exception as exc:  # a mail failure must never break the scan
        return {"ok": False, "sent": False, "reason": str(exc)[:200]}
