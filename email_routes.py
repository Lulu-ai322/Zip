"""
email_routes.py — Flask blueprint exposing the SMTP wrapper as HTTP endpoints.

Two endpoints:

    GET  /api/email/status   → reports SMTP config state (no secrets leaked)
    POST /api/email/send     → sends an email; admin-only

Payload for POST /api/email/send (JSON body):
    {
        "to":       "user@example.com" | ["a@x", "b@y"],
        "subject":  "...",
        "text":     "plain text body",
        "html":     "<p>html body</p>",     # optional
        "cc":       [...],                   # optional
        "bcc":      [...],                   # optional
        "reply_to": "..."                    # optional
    }

    OR multipart/form-data with the same fields plus optional file uploads:
        attachments=<file> × N

Response: { "success": bool, "message_id": str|None, "error": str|None,
            "recipients": [...], "noop": bool }
"""
from __future__ import annotations

from flask import Blueprint, request, jsonify, current_app
from functools import wraps

from email_service import (
    EmailMessage,
    EmailService,
    get_email_service,
    load_config,
)


email_bp = Blueprint("email", __name__, url_prefix="/api/email")


# -----------------------------------------------------------------------------
# Local auth helpers — re-implement minimal checks instead of importing app
# helpers (to avoid circular imports).
# -----------------------------------------------------------------------------
def _require_login_api():
    """Return None if logged-in, else a 401 response."""
    from flask import session
    if "user" not in session or not session["user"].get("id"):
        return jsonify({"success": False, "error": "Authentication required"}), 401
    return None


def _require_admin_api():
    """Return None if admin, else a 404 response (don't leak existence)."""
    from flask import session, render_template
    import db
    err = _require_login_api()
    if err is not None:
        return err
    row = db.get_user(int(session["user"]["id"]))
    if not row or not row["is_admin"]:
        return render_template("not_found.html"), 404
    return None


def login_required_api(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        err = _require_login_api()
        if err is not None:
            return err
        return view(*args, **kwargs)
    return wrapped


def admin_required_api(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        err = _require_admin_api()
        if err is not None:
            return err
        return view(*args, **kwargs)
    return wrapped


# -----------------------------------------------------------------------------
# Routes
# -----------------------------------------------------------------------------
@email_bp.route("/status", methods=["GET"])
@login_required_api
def status():
    """Report SMTP configuration state. Never returns secrets."""
    cfg = load_config()
    return jsonify({
        "success": True,
        "config": {
            "enabled": cfg.enabled,
            "configured": cfg.is_configured,
            "host": cfg.host,
            "port": cfg.port,
            "username": cfg.username,
            "from_addr": cfg.from_addr,
            "from_name": cfg.from_name,
            "use_tls": cfg.use_tls,
            "use_ssl": cfg.use_ssl,
            "timeout": cfg.timeout,
            "debug": cfg.debug,
        },
    })


@email_bp.route("/send", methods=["POST"])
@admin_required_api
def send_email():
    """Send an email. Accepts JSON or multipart/form-data."""
    svc: EmailService = get_email_service()

    # ---- Parse body ----
    payload = {}
    attachments = []

    if request.content_type and "multipart/form-data" in request.content_type:
        payload = request.form.to_dict(flat=False)
        # Normalize single-value lists to scalars where appropriate.
        for k, v in list(payload.items()):
            if isinstance(v, list) and len(v) == 1:
                payload[k] = v[0]
        attachments = request.files.getlist("attachments")
    else:
        payload = request.get_json(silent=True) or {}

    # ---- Validate ----
    to = payload.get("to")
    subject = payload.get("subject")
    text = payload.get("text")
    html = payload.get("html")

    if not to or not subject or (not text and not html):
        return jsonify({
            "success": False,
            "error": "Missing required fields: 'to', 'subject', and one of 'text'/'html'",
        }), 400

    # ---- Build message ----
    msg = EmailMessage(
        to=to,
        subject=subject,
        text=text,
        html=html,
        cc=payload.get("cc"),
        bcc=payload.get("bcc"),
        reply_to=payload.get("reply_to"),
        from_addr=payload.get("from_addr"),
        from_name=payload.get("from_name"),
    )

    for f in attachments:
        filename = f.filename or "attachment"
        msg.attach(filename=filename, data=f.stream, mimetype=f.mimetype)

    # ---- Send ----
    result = svc.send(msg)
    status_code = 200 if result["ok"] else 500
    if result.get("noop"):
        status_code = 202  # accepted, but not actually delivered
    return jsonify({"success": result["ok"], **result}), status_code


# -----------------------------------------------------------------------------
# Programmatic helper — also expose send() for other modules to call without
# going through HTTP (e.g. from app.py after a user action).
# -----------------------------------------------------------------------------
def send_email_now(to, subject, text=None, html=None, **kwargs) -> dict:
    """Convenience function — uses the singleton EmailService."""
    return get_email_service().send_quick(
        to=to, subject=subject, text=text, html=html, **kwargs
    )