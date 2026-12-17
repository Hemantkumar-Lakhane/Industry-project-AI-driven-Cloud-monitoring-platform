"""
Email Alert Engine
Sends real email alerts via SMTP (Gmail/Outlook) or falls back to console log.
Configure via environment variables:
  ALERT_EMAIL_FROM    = sender email
  ALERT_EMAIL_PASS    = app password (Gmail: 16-char app password)
  ALERT_EMAIL_TO      = SOC/admin recipient email
  SMTP_HOST           = smtp.gmail.com (default)
  SMTP_PORT           = 587 (default)
"""
import smtplib
import os
import re
import time
import html as html_lib
import threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timezone
from engines.db import log_alert, get_notification_settings

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", 587))
EMAIL_FROM = os.environ.get("ALERT_EMAIL_FROM", "")
EMAIL_PASS = os.environ.get("ALERT_EMAIL_PASS", "")
EMAIL_TO   = os.environ.get("ALERT_EMAIL_TO", "")

_EMAIL_RE = re.compile(r"^[^@\s\r\n]+@[^@\s\r\n]+\.[^@\s\r\n]+$")
_RATE_LOCK = threading.Lock()
_EMAIL_HISTORY = {}      # org_id -> list[float timestamps]
_GLOBAL_EMAIL_HISTORY = []
_DEDUP_CACHE = {}        # (org_id, recipient, subject) -> last_sent_ts
_MAX_EMAILS_PER_HOUR = 15
_GLOBAL_MAX_EMAILS_PER_HOUR = 50
_DEDUP_COOLDOWN_SEC = 300


def _sanitize_header(val: str) -> str:
    return re.sub(r"[\r\n]+", " ", str(val or "")).strip()


def _check_email_rate_limit(org_key: str, to_addr: str, subject: str, is_test: bool = False):
    """Prevent runaway loops or multi-account spam from exhausting Gmail quota."""
    now = time.time()
    with _RATE_LOCK:
        # 1. Deduplication cooldown for automated alerts (skip for explicit manual tests)
        if not is_test:
            dedup_key = (org_key, to_addr.lower(), subject)
            last_ts = _DEDUP_CACHE.get(dedup_key, 0.0)
            if now - last_ts < _DEDUP_COOLDOWN_SEC:
                return False, f"Duplicate alert suppressed (cooldown {_DEDUP_COOLDOWN_SEC}s)"

        # 2. Global server-wide hourly cap (protects sender Gmail across all workspaces)
        _GLOBAL_EMAIL_HISTORY[:] = [ts for ts in _GLOBAL_EMAIL_HISTORY if now - ts < 3600.0]
        if len(_GLOBAL_EMAIL_HISTORY) >= _GLOBAL_MAX_EMAILS_PER_HOUR:
            return False, "Global hourly email quota reached; try again later"

        # 3. Per-workspace hourly cap
        recent = [ts for ts in _EMAIL_HISTORY.get(org_key, []) if now - ts < 3600.0]
        if len(recent) >= _MAX_EMAILS_PER_HOUR:
            _EMAIL_HISTORY[org_key] = recent
            return False, f"Hourly email limit reached ({_MAX_EMAILS_PER_HOUR}/hr per workspace)"

        recent.append(now)
        _EMAIL_HISTORY[org_key] = recent
        _GLOBAL_EMAIL_HISTORY.append(now)
        if not is_test:
            _DEDUP_CACHE[(org_key, to_addr.lower(), subject)] = now
        return True, None


def _send_webhook(webhook_url: str, subject: str, body: str, severity: str = "high") -> dict:
    """Send a free instant alert to Discord, Slack, or a generic webhook URL."""
    if not webhook_url:
        return {"sent": False, "reason": "No webhook configured"}
    try:
        import requests
        color = 15158332 if severity in ("critical", "high") else 15105570
        lower_url = webhook_url.lower()
        if "discord.com/api/webhooks" in lower_url or "discordapp.com/api/webhooks" in lower_url:
            payload = {
                "username": "RAM Antivirus Alerts",
                "embeds": [{
                    "title": f"[RAM Antivirus] {subject}",
                    "description": body[:1800],
                    "color": color,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }]
            }
        else:
            # Works for Slack incoming webhooks & generic JSON webhooks
            payload = {
                "text": f"*[RAM Antivirus]* {subject}\n{body}",
                "subject": subject,
                "body": body,
                "severity": severity,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
        resp = requests.post(webhook_url, json=payload, timeout=8)
        if resp.status_code >= 400:
            return {"sent": False, "reason": f"Webhook HTTP {resp.status_code}"}
        return {"sent": True, "channel": "webhook"}
    except Exception as e:
        return {"sent": False, "reason": str(e)}


def _send_telegram(bot_token: str, chat_id: str, subject: str, body: str) -> dict:
    """Send a free instant push alert via Telegram Bot API."""
    if not (bot_token and chat_id):
        return {"sent": False, "reason": "Telegram not configured"}
    try:
        import requests
        resp = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            json={
                "chat_id": chat_id,
                "text": f"RAM Antivirus Alert\n\n{subject}\n\n{body[:3000]}"
            },
            timeout=8,
        )
        if resp.status_code >= 400:
            return {"sent": False, "reason": f"Telegram HTTP {resp.status_code}"}
        return {"sent": True, "channel": "telegram"}
    except Exception as e:
        return {"sent": False, "reason": str(e)}


def send_alert_email(
    subject: str,
    body: str,
    recipient: str = "",
    org_id: str = None,
    is_test: bool = False,
    severity: str = "high",
    details: dict = None,
    recommendation: str = "",
) -> dict:
    """
    Send a well-formatted security alert email via Gmail/SMTP with rate-limiting,
    deduplication, header-injection protection, and HTML escaping.
    """
    env_from = os.environ.get("ALERT_EMAIL_FROM", EMAIL_FROM)
    env_pass = os.environ.get("ALERT_EMAIL_PASS", EMAIL_PASS)
    env_to = os.environ.get("ALERT_EMAIL_TO", EMAIL_TO)
    smtp_host = os.environ.get("SMTP_HOST", SMTP_HOST) or "smtp.gmail.com"
    smtp_port = int(os.environ.get("SMTP_PORT", SMTP_PORT) or 587)
    console_url = os.environ.get("RAM_FRONTEND_URL", "https://d3sa9ma9swl1ef.cloudfront.net").strip()

    safe_subject = _sanitize_header(subject)[:200]
    cfg = get_notification_settings(org_id) if org_id else None
    email_enabled = True if not cfg else bool(cfg.get("email_enabled", 1))
    to_addr = _sanitize_header(recipient or (cfg.get("email_to") if cfg else "") or env_to)
    app_pass = ((cfg.get("smtp_app_password") if cfg else "") or env_pass).replace(" ", "").strip()
    from_addr = _sanitize_header((cfg.get("smtp_from") if cfg else "") or env_from or to_addr)

    if not email_enabled:
        return {"sent": False, "reason": "Email alerts disabled in Workspace Settings", "subject": safe_subject}

    if not (from_addr and app_pass and to_addr):
        print(f"[ALERT — no SMTP configured] {safe_subject}: {body}")
        return {
            "sent": False,
            "reason": "Gmail sender/App Password not configured — set ALERT_EMAIL_FROM & ALERT_EMAIL_PASS on server",
            "subject": safe_subject
        }

    if not _EMAIL_RE.match(to_addr) or not _EMAIL_RE.match(from_addr):
        return {"sent": False, "reason": "Invalid email address format", "subject": safe_subject}

    allowed, limit_reason = _check_email_rate_limit(org_id or "org_default", to_addr, safe_subject, is_test=is_test)
    if not allowed:
        return {"sent": False, "reason": limit_reason, "subject": safe_subject}

    # Log to DB
    log_alert(
        alert_type="email_alert",
        severity=severity,
        message=f"{safe_subject} | {body[:200]}",
        email_sent=True,
        recipient=to_addr
    )

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[RAM Antivirus] {safe_subject}"
        msg["From"] = f"RAM Antivirus Security <{from_addr}>"
        msg["To"] = to_addr

        sev_upper = str(severity or "high").upper()
        sev_colors = {
            "CRITICAL": ("#dc2626", "#fef2f2", "#fecaca"),
            "HIGH": ("#ea580c", "#fff7ed", "#fed7aa"),
            "MEDIUM": ("#d97706", "#fffbeb", "#fde68a"),
            "INFO": ("#2563eb", "#eff6ff", "#bfdbfe"),
        }
        badge_fg, badge_bg, badge_border = sev_colors.get(sev_upper, sev_colors["HIGH"])
        ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        # Parse Key: Value lines or use structured details dict
        rows_html = ""
        parsed_rows = []
        if details:
            parsed_rows = [(str(k), str(v)) for k, v in details.items() if v not in (None, "")]
        else:
            for line in str(body or "").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip() and v.strip():
                        parsed_rows.append((k.strip(), v.strip()))

        if parsed_rows:
            row_items = []
            for k, v in parsed_rows:
                row_items.append(
                    f"<tr>"
                    f"<td style='padding:8px 12px;border-bottom:1px solid #e2e8f0;color:#64748b;font-size:13px;font-weight:600;width:36%;'>{html_lib.escape(k)}</td>"
                    f"<td style='padding:8px 12px;border-bottom:1px solid #e2e8f0;color:#0f172a;font-size:13px;word-break:break-word;'>{html_lib.escape(v)}</td>"
                    f"</tr>"
                )
            rows_html = (
                "<table role='presentation' width='100%' cellspacing='0' cellpadding='0' "
                "style='border:1px solid #e2e8f0;border-radius:8px;border-collapse:collapse;margin:16px 0;background:#f8fafc;'>"
                + "".join(row_items)
                + "</table>"
            )

        rec_text = recommendation or (
            "Open the RAM Antivirus console to review the affected resource, inspect the activity timeline, and apply a guided fix."
        )

        # Plain-text fallback
        plain_text = (
            f"RAM Antivirus Security Alert [{sev_upper}]\n"
            f"{safe_subject}\n\n"
            f"{body}\n\n"
            f"Recommended action: {rec_text}\n"
            f"Console: {console_url}\n"
            f"Time: {ts_str}\n"
        )
        msg.attach(MIMEText(plain_text, "plain"))

        esc_subject = html_lib.escape(safe_subject)
        esc_body = html_lib.escape(str(body or ""))
        esc_rec = html_lib.escape(rec_text)
        esc_url = html_lib.escape(console_url)

        html_content = f"""
        <html><body style="margin:0;padding:24px;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;">
          <div style="max-width:600px;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #e2e8f0;overflow:hidden;">
            <div style="padding:18px 24px;border-bottom:1px solid #e2e8f0;display:flex;align-items:center;justify-content:space-between;background:#ffffff;">
              <span style="font-size:16px;font-weight:700;color:#0f172a;">RAM Antivirus</span>
              <span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;color:{badge_fg};background:{badge_bg};border:1px solid {badge_border};">{sev_upper}</span>
            </div>
            <div style="padding:24px;">
              <h2 style="margin:0 0 10px;font-size:19px;line-height:1.35;color:#0f172a;">{esc_subject}</h2>
              {'' if rows_html else f"<p style='margin:0 0 16px;font-size:14px;line-height:1.6;color:#334155;white-space:pre-wrap;'>{esc_body}</p>"}
              {rows_html}
              <div style="padding:12px 14px;border-radius:8px;background:#fff7ed;border:1px solid #fed7aa;margin:16px 0;">
                <div style="font-size:12px;font-weight:700;color:#c2410c;margin-bottom:4px;">Recommended Next Step</div>
                <div style="font-size:13px;line-height:1.5;color:#334155;">{esc_rec}</div>
              </div>
              <div style="margin-top:20px;">
                <a href="{esc_url}" style="display:inline-block;padding:10px 18px;border-radius:8px;background:#f06a1a;color:#ffffff;text-decoration:none;font-size:13.5px;font-weight:600;">Open Security Console</a>
              </div>
            </div>
            <div style="padding:14px 24px;background:#f8fafc;border-top:1px solid #e2e8f0;font-size:12px;color:#64748b;">
              Sent to {html_lib.escape(to_addr)} &middot; {ts_str} &middot; Manage alerts in Workspace Settings
            </div>
          </div>
        </body></html>
        """
        msg.attach(MIMEText(html_content, "html"))

        with smtplib.SMTP(smtp_host, smtp_port, timeout=12) as server:
            server.starttls()
            server.login(from_addr, app_pass)
            server.sendmail(from_addr, to_addr, msg.as_string())

        return {"sent": True, "recipient": to_addr, "subject": safe_subject}

    except Exception as e:
        print(f"[ALERT EMAIL FAILED] {e}")
        return {"sent": False, "reason": str(e), "subject": safe_subject}


def dispatch_notification(
    subject: str,
    body: str,
    severity: str = "high",
    org_id: str = None,
    recipient: str = "",
    is_test: bool = False,
    details: dict = None,
    recommendation: str = "",
) -> dict:
    """Dispatch alert across all configured free channels (Gmail, Discord/Slack Webhook, Telegram)."""
    cfg = get_notification_settings(org_id) if org_id else None
    email_res = send_alert_email(
        subject,
        body,
        recipient=recipient,
        org_id=org_id,
        is_test=is_test,
        severity=severity,
        details=details,
        recommendation=recommendation,
    )
    webhook_res = _send_webhook((cfg or {}).get("webhook_url", ""), subject, body, severity=severity)
    telegram_res = _send_telegram(
        (cfg or {}).get("telegram_bot_token", ""),
        (cfg or {}).get("telegram_chat_id", ""),
        subject,
        body,
    )
    return {
        "sent": bool(email_res.get("sent") or webhook_res.get("sent") or telegram_res.get("sent")),
        "email": email_res,
        "webhook": webhook_res,
        "telegram": telegram_res,
    }


def alert_soc(attack_type: str, event: dict, org_id: str = None) -> dict:
    """Send alert for a detected threat event."""
    clean_name = attack_type.replace("_", " ").title()
    subject = f"{clean_name} Detected in Your Cloud Workspace"
    details = {
        "Threat Type": clean_name,
        "Account / User": event.get("user") or "unknown",
        "Source IP": event.get("src_ip") or "unknown",
        "Cloud Service": event.get("service") or "unknown",
        "Summary": event.get("description") or "Suspicious activity flagged by RAM Antivirus.",
    }
    body = "\n".join(f"{k}: {v}" for k, v in details.items())
    return dispatch_notification(
        subject,
        body,
        severity="critical",
        org_id=org_id or event.get("org_id"),
        details=details,
        recommendation="Review this incident in Alerts & Incidents and verify whether the user and source IP are authorized.",
    )


def alert_remediation(playbook_name: str, status: str, steps_failed: int, org_id: str = None) -> dict:
    """Send alert when a remediation fix completes or partially fails."""
    subject = f"Fix {'Applied' if steps_failed == 0 else 'Needs Review'}: {playbook_name}"
    details = {
        "Action": playbook_name,
        "Status": status,
        "Failed Steps": str(steps_failed),
    }
    body = f"Action: {playbook_name}\nStatus: {status}\nFailed Steps: {steps_failed}"
    return dispatch_notification(
        subject,
        body,
        severity="info" if steps_failed == 0 else "high",
        org_id=org_id,
        details=details,
        recommendation="Open Remediation in the console to review the applied change or roll back if needed.",
    )
