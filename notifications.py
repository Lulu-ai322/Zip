"""
notifications.py — User-facing notifications (currently: "your JAR is ready" email).

Sends an email when a user successfully compiles Java code. Runs the actual
send in a daemon thread so the HTTP request returns immediately.

Behavior:
- Honors SMTP_ENABLED (from email_service.py) — if SMTP is disabled, send is
  a no-op and the result is logged.
- Honors NOTIFY_JAR_READY_ENABLED env var (default "1") as a master kill
  switch for this notification type.
- Respects per-user opt-out via db.get_user_notification_pref() — if the
  user has set jar_ready=False, no email is sent.
- Never raises into the caller — failures are logged but swallowed, because
  notifications must NEVER break the compile flow.
"""
from __future__ import annotations

import html
import os
import logging
import threading
from typing import Optional
from urllib.parse import quote

from email_service import EmailMessage, get_email_service

log = logging.getLogger("java-compiler")


def _truthy(val: Optional[str], default: str = "0") -> bool:
    if val is None:
        val = default
    return val.strip().lower() in ("1", "true", "yes", "on")


# Env-driven master switch for THIS notification type.
NOTIFY_JAR_READY_ENABLED = _truthy(os.environ.get("NOTIFY_JAR_READY_ENABLED", "1"))


# -----------------------------------------------------------------------------
# Templates
# -----------------------------------------------------------------------------
JAR_READY_SUBJECT = "✅ Your JAR is ready — {class_name}"

JAR_READY_HTML = """
<!DOCTYPE html>
<html>
  <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
               background:#f3f4f6; padding:24px; color:#111827;">
    <div style="max-width:560px; margin:0 auto; background:#ffffff;
                border-radius:12px; padding:32px; box-shadow:0 1px 3px rgba(0,0,0,0.08);">
      <div style="font-size:48px; text-align:center; margin-bottom:8px;">✅</div>
      <h1 style="text-align:center; color:#10b981; margin:0 0 8px;">Your JAR is ready</h1>
      <p style="text-align:center; color:#6b7280; margin:0 0 24px;">
        <strong>{class_name}.class</strong> compiled successfully.
      </p>

      <table style="width:100%; border-collapse:collapse; margin-bottom:24px;">
        <tr><td style="padding:8px 0; color:#6b7280;">Class</td>
            <td style="padding:8px 0; text-align:right; font-family:monospace;">{class_name}</td></tr>
        <tr><td style="padding:8px 0; color:#6b7280;">Source size</td>
            <td style="padding:8px 0; text-align:right;">{code_size_human}</td></tr>
        <tr><td style="padding:8px 0; color:#6b7280;">Compile time</td>
            <td style="padding:8px 0; text-align:right;">{duration_ms} ms</td></tr>
        <tr><td style="padding:8px 0; color:#6b7280;">Exit code</td>
            <td style="padding:8px 0; text-align:right; font-family:monospace;">{exit_code}</td></tr>
      </table>

      {jar_download_block}

      <hr style="border:none; border-top:1px solid #e5e7eb; margin:24px 0;">
      <p style="font-size:12px; color:#9ca3af; text-align:center; margin:0;">
        You're receiving this because you compiled code in AutoJava.
        <a href="{unsubscribe_url}" style="color:#6b7280;">Turn off JAR-ready emails</a>.
      </p>
    </div>
  </body>
</html>
"""

JAR_READY_TEXT = """\
Your JAR is ready — {class_name}

Class:        {class_name}
Source size:  {code_size_human}
Compile time: {duration_ms} ms
Exit code:    {exit_code}

{download_line}

— AutoJava Compiler
Manage notifications: {unsubscribe_url}
"""


def _human_size(num_bytes: int) -> str:
    for unit in ("B", "KB", "MB"):
        if num_bytes < 1024:
            return f"{num_bytes:.0f} {unit}" if unit == "B" else f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024
    return f"{num_bytes:.1f} GB"


# -----------------------------------------------------------------------------
# User preference lookup (with safe fallback)
# -----------------------------------------------------------------------------
def _user_wants_jar_ready(user_email: str) -> bool:
    """Check db for per-user pref. Defaults to True if unset / db lookup fails."""
    try:
        import db  # local import — avoid circular at module load
        pref = db.get_user_notification_pref(user_email, "jar_ready")
    except Exception as e:  # never let prefs block notifications
        log.warning("notification pref lookup failed for %s: %s", user_email, e)
        return True
    # None = unset (use default True); explicit False only if pref is literally False
    if pref is None:
        return True
    return bool(pref)


def _unsubscribe_url(user_email: str) -> str:
    base = os.environ.get("APP_BASE_URL", "http://localhost:5000").rstrip("/")
    # urlencode the email — it's user-controlled and may contain &, =, #, quotes
    # etc. that would break the query string or enable XSS in the email body.
    return f"{base}/account/notifications?email={quote(user_email, safe='')}"


def _safe_url(url: str) -> str:
    """Return the URL if it's http/https, else an empty string.

    Defense against attacker-controlled URLs that try to slip a `javascript:`
    or `data:` payload into the rendered email's <a href>.
    """
    if not url:
        return ""
    s = url.strip().lower()
    if s.startswith("http://") or s.startswith("https://"):
        return url
    return ""


# -----------------------------------------------------------------------------
# The send (async)
# -----------------------------------------------------------------------------
def _do_send(to_email: str, subject: str, text: str, html: str) -> None:
    """Actual SMTP call. Always runs in a worker thread."""
    try:
        svc = get_email_service()
        result = svc.send_quick(
            to=to_email,
            subject=subject,
            text=text,
            html=html,
        )
        if result.get("ok"):
            log.info("notification sent to %s: %s", to_email, subject)
        else:
            log.warning("notification send failed for %s: %s",
                        to_email, result.get("error"))
    except Exception:
        log.exception("notification dispatcher crashed for %s", to_email)


def notify_jar_ready(
    user_email: str,
    class_name: str,
    *,
    code_size: int = 0,
    duration_ms: int = 0,
    exit_code: int = 0,
    jar_download_url: Optional[str] = None,
) -> bool:
    """Queue a 'your JAR is ready' email.

    Returns True if a send was attempted, False if it was skipped (disabled,
    no email, opt-out, etc.). Never raises.
    """
    if not user_email:
        return False
    if not NOTIFY_JAR_READY_ENABLED:
        log.debug("JAR-ready notifications disabled (NOTIFY_JAR_READY_ENABLED=0)")
        return False
    if not _user_wants_jar_ready(user_email):
        log.info("user %s opted out of JAR-ready notifications", user_email)
        return False

    code_size_human = _human_size(code_size)
    unsubscribe_url = _unsubscribe_url(user_email)

    # HTML-escape user-controlled fields BEFORE they're dropped into the
    # template. class_name comes from Java source — an attacker who puts
    # `<script>...</script>` in their public class name would otherwise get
    # it injected verbatim into every recipient's email.
    safe_class_name = html.escape(str(class_name), quote=True)

    jar_download_block = ""
    download_line = ""
    if jar_download_url:
        # Validate the URL scheme and escape it for the href attribute. We
        # accept only http/https; javascript: / data: / vbscript: would let
        # a compromised APP_BASE_URL or session_id smuggle script into the
        # rendered email.
        safe_url = html.escape(_safe_url(jar_download_url), quote=True)
        jar_download_block = (
            f'<p style="text-align:center; margin:24px 0;">'
            f'<a href="{safe_url}" style="display:inline-block; '
            f'background:#10b981; color:#ffffff; padding:12px 24px; '
            f'border-radius:6px; text-decoration:none; font-weight:600;">'
            f'Download {safe_class_name}.jar</a></p>'
        )
        download_line = f"Download: {jar_download_url}"

    # Use the escaped class name in the subject too — it's the line most
    # mail clients render in the inbox list, and a <script> tag there would
    # still attempt execution depending on the client.
    # `unsubscribe_url` is already url-encoded in _unsubscribe_url, so it's
    # safe to drop into an href without re-escaping the quotes. But
    # html.escape(quote=True) is idempotent on already-safe chars, and
    # cheap insurance in case the env var APP_BASE_URL is set to something
    # nasty.
    safe_unsubscribe_url = html.escape(unsubscribe_url, quote=True)
    subject = JAR_READY_SUBJECT.format(class_name=safe_class_name)
    # Use the escaped class name and URL in the plaintext body too. Less
    # risky than HTML (most clients treat text/plain literally), but still
    # a class name with HTML metacharacters looks broken in mail readers
    # that auto-link the body, and an attacker-controlled APP_BASE_URL in
    # unsubscribe_url would otherwise pass through verbatim.
    text = JAR_READY_TEXT.format(
        class_name=safe_class_name,
        code_size_human=code_size_human,
        duration_ms=duration_ms,
        exit_code=exit_code,
        download_line=download_line,
        unsubscribe_url=safe_unsubscribe_url,
    )
    html_body = JAR_READY_HTML.format(
        class_name=safe_class_name,
        code_size_human=code_size_human,
        duration_ms=duration_ms,
        exit_code=exit_code,
        jar_download_block=jar_download_block,
        unsubscribe_url=safe_unsubscribe_url,
    )

    # Fire-and-forget — daemon thread so it doesn't keep the process alive.
    t = threading.Thread(
        target=_do_send,
        args=(user_email, subject, text, html_body),
        name=f"notify-jar-ready-{user_email}",
        daemon=True,
    )
    t.start()
    return True