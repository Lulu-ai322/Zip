"""
email_service.py — SMTP wrapper with env-var driven configuration.

Configuration is loaded entirely from environment variables so the same code
runs unchanged in dev, staging, and prod. All keys are prefixed with SMTP_ for
easy grepping.

Required env vars (minimum to actually send mail):
    SMTP_HOST        e.g. smtp.gmail.com
    SMTP_PORT        e.g. 587 (TLS) or 465 (SSL)
    SMTP_USERNAME    e.g. noreply@yourdomain.com
    SMTP_PASSWORD    app password / SMTP credential
    SMTP_FROM        default From: address (defaults to SMTP_USERNAME)
    SMTP_FROM_NAME   default From: display name (optional)

Optional:
    SMTP_USE_TLS     "1" / "true" → use STARTTLS (default true when port 587)
    SMTP_USE_SSL     "1" / "true" → use SMTPS (default true when port 465)
    SMTP_TIMEOUT     seconds for socket operations (default 30)
    SMTP_DEBUG       "1" / "true" → enable smtplib debug logging
    SMTP_ENABLED     "1" / "true" → master switch; if "0" send() becomes a
                     no-op and logs (useful in tests / local dev without creds)
"""
from __future__ import annotations

import os
import smtplib
import ssl
import logging
import socket
from dataclasses import dataclass, field
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email.mime.image import MIMEImage
from email.mime.audio import MIMEAudio
from email.mime.application import MIMEApplication
from email.utils import formataddr, formatdate, make_msgid
from email import encoders
from typing import Iterable, Optional, Union, BinaryIO

log = logging.getLogger(__name__)


def _truthy(val: Optional[str]) -> bool:
    if val is None:
        return False
    return val.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class SMTPConfig:
    """Strongly-typed config loaded from environment variables."""
    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""
    from_addr: str = ""
    from_name: str = ""
    use_tls: bool = True
    use_ssl: bool = False
    timeout: int = 30
    debug: bool = False
    enabled: bool = True

    # Populated after load() — extra fields for compatibility.
    extra: dict = field(default_factory=dict)

    @property
    def is_configured(self) -> bool:
        """True when we have enough to actually open an SMTP connection."""
        return bool(self.host and self.username and self.password)


class SMTPConfigError(RuntimeError):
    """Raised when required SMTP env vars are missing or invalid."""


def load_config(env: Optional[dict] = None) -> SMTPConfig:
    """Read SMTP_* env vars and return an SMTPConfig.

    Args:
        env: optional dict to read from (defaults to os.environ). Handy for tests.
    """
    src = env if env is not None else os.environ

    host = (src.get("SMTP_HOST") or "").strip()
    port_str = (src.get("SMTP_PORT") or "587").strip()
    username = (src.get("SMTP_USERNAME") or "").strip()
    password = src.get("SMTP_PASSWORD") or ""
    from_addr = (src.get("SMTP_FROM") or username).strip()
    from_name = (src.get("SMTP_FROM_NAME") or "").strip()

    try:
        port = int(port_str)
    except ValueError:
        raise SMTPConfigError(f"SMTP_PORT must be an integer, got {port_str!r}")

    try:
        timeout = int((src.get("SMTP_TIMEOUT") or "30").strip())
    except ValueError:
        timeout = 30

    # Sensible defaults: 465 → SSL, 587 → STARTTLS, else respect explicit flags.
    use_ssl_default = (port == 465)
    use_tls_default = (port == 587)
    use_ssl = _truthy(src.get("SMTP_USE_SSL")) or use_ssl_default
    if use_ssl:
        use_tls = False
    else:
        use_tls = _truthy(src.get("SMTP_USE_TLS")) or use_tls_default

    return SMTPConfig(
        host=host,
        port=port,
        username=username,
        password=password,
        from_addr=from_addr,
        from_name=from_name,
        use_tls=use_tls,
        use_ssl=use_ssl,
        timeout=timeout,
        debug=_truthy(src.get("SMTP_DEBUG")),
        enabled=_truthy(src.get("SMTP_ENABLED", "1")),
    )


class EmailMessage:
    """Lightweight builder for MIME messages — plain text, HTML, attachments."""

    def __init__(
        self,
        to: Union[str, Iterable[str]],
        subject: str,
        text: Optional[str] = None,
        html: Optional[str] = None,
        from_addr: Optional[str] = None,
        from_name: Optional[str] = None,
        reply_to: Optional[str] = None,
        cc: Optional[Iterable[str]] = None,
        bcc: Optional[Iterable[str]] = None,
    ):
        if not subject:
            raise ValueError("subject is required")
        if not text and not html:
            raise ValueError("either text or html body is required")

        self.to = [to] if isinstance(to, str) else list(to)
        self.subject = subject
        self.text = text
        self.html = html
        self.from_addr = from_addr
        self.from_name = from_name
        self.reply_to = reply_to
        self.cc = list(cc) if cc else []
        self.bcc = list(bcc) if bcc else []
        self.attachments: list[tuple[str, bytes, str, str]] = []  # (filename, data, mimetype, subtype)

        self.msg: Optional[MIMEMultipart] = None  # built in build()

    def attach(
        self,
        filename: str,
        data: Union[bytes, BinaryIO],
        mimetype: Optional[str] = None,
    ) -> "EmailMessage":
        """Attach a file. `data` can be bytes or a binary file-like object."""
        import mimetypes as _mt
        if hasattr(data, "read"):
            data = data.read()  # type: ignore[union-attr]
        if not isinstance(data, bytes):
            raise TypeError("attachment data must be bytes or a binary file-like object")

        if mimetype is None:
            mimetype, _ = _mt.guess_type(filename)
            mimetype = mimetype or "application/octet-stream"
        maintype, _, subtype = mimetype.partition("/")
        if not subtype:
            subtype = "octet-stream"

        self.attachments.append((filename, data, maintype, subtype))
        return self

    def build(self, default_from_addr: str, default_from_name: str = "") -> MIMEMultipart:
        """Construct the MIME object. Called by EmailService.send()."""
        msg = MIMEMultipart("alternative" if (self.text and self.html) else "mixed")
        msg["Subject"] = self.subject
        msg["From"] = formataddr(
            (self.from_name or default_from_name, self.from_addr or default_from_addr)
        )
        msg["To"] = ", ".join(self.to)
        if self.cc:
            msg["Cc"] = ", ".join(self.cc)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=(self.from_addr or default_from_addr).split("@")[-1])
        if self.reply_to:
            msg["Reply-To"] = self.reply_to

        # Bodies — text first, then html (per RFC, readers pick last alternative).
        if self.text:
            msg.attach(MIMEText(self.text, "plain", "utf-8"))
        if self.html:
            msg.attach(MIMEText(self.html, "html", "utf-8"))

        # Attachments (must come after body parts).
        # NOTE: the specialized MIME classes (MIMEImage/MIMEAudio/MIMEApplication)
        # already set a properly Content-Transfer-Encoded payload in their
        # constructors. Calling .set_payload(data) afterwards wipes that
        # encoding but leaves the CTE header, so the receiver gets a base64
        # header over raw binary bytes → corrupted / rejected attachment.
        # We must NOT touch the payload for those classes.
        for filename, data, maintype, subtype in self.attachments:
            part_cls = {
                "image": MIMEImage,
                "audio": MIMEAudio,
                "application": MIMEApplication,
            }.get(maintype, MIMEBase)
            if part_cls is MIMEBase:
                # Generic path: build manually and base64-encode.
                part = MIMEBase(maintype, subtype)
                part.set_payload(data)
                encoders.encode_base64(part)
            else:
                # Specialized class: the constructor already did the right
                # thing (MIMEImage/MIMEAudio set 7bit/8bit headers as
                # appropriate; MIMEApplication sets base64 and encodes).
                part = part_cls(data, _subtype=subtype)
            part.add_header(
                "Content-Disposition",
                f'attachment; filename="{filename}"',
            )
            msg.attach(part)

        self.msg = msg
        return msg


class EmailService:
    """SMTP wrapper. Read config once, send many."""

    def __init__(self, config: Optional[SMTPConfig] = None):
        self.config = config or load_config()
        if not self.config.is_configured:
            log.warning(
                "SMTP not fully configured (SMTP_HOST/SMTP_USERNAME/SMTP_PASSWORD). "
                "send() will no-op unless enabled is also False."
            )

    # ---------- lifecycle helpers ----------
    def _connect(self):
        """Open an SMTP connection (SSL or plain+STARTTLS)."""
        cfg = self.config
        if cfg.use_ssl:
            context = ssl.create_default_context()
            server = smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=cfg.timeout, context=context)
        else:
            server = smtplib.SMTP(cfg.host, cfg.port, timeout=cfg.timeout)
        if cfg.debug:
            server.set_debuglevel(2)
        server.ehlo()
        if cfg.use_tls and not cfg.use_ssl:
            server.starttls(context=ssl.create_default_context())
            server.ehlo()
        if cfg.username:
            server.login(cfg.username, cfg.password)
        return server

    # ---------- public send API ----------
    def send(self, message: EmailMessage) -> dict:
        """Send an EmailMessage.

        Returns a dict: {"ok": bool, "message_id": str|None, "error": str|None,
        "recipients": [...], "noop": bool}
        """
        cfg = self.config

        if not cfg.enabled:
            log.info("SMTP disabled (SMTP_ENABLED=0) — skipping send to %s", message.to)
            return {"ok": True, "message_id": None, "error": None,
                    "recipients": message.to, "noop": True}

        if not cfg.is_configured:
            msg = "SMTP not configured: missing SMTP_HOST, SMTP_USERNAME, or SMTP_PASSWORD"
            log.error(msg)
            return {"ok": False, "message_id": None, "error": msg, "recipients": message.to, "noop": False}

        mime = message.build(cfg.from_addr, cfg.from_name)
        # Send to To + Cc; Bcc goes on the envelope but not the headers.
        envelope_to = list(message.to) + list(message.cc) + list(message.bcc)

        try:
            server = self._connect()
            try:
                server.sendmail(cfg.from_addr, envelope_to, mime.as_string())
            finally:
                try:
                    server.quit()
                except (smtplib.SMTPResponseException, smtplib.SMTPServerDisconnected, OSError):
                    pass
        except (smtplib.SMTPException, socket.error, ssl.SSLError) as exc:
            log.exception("SMTP send failed: %s", exc)
            return {"ok": False, "message_id": None, "error": str(exc),
                    "recipients": envelope_to, "noop": False}

        log.info("Sent email %s to %s", mime["Message-ID"], envelope_to)
        return {"ok": True, "message_id": mime["Message-ID"], "error": None,
                "recipients": envelope_to, "noop": False}

    def send_quick(
        self,
        to: Union[str, Iterable[str]],
        subject: str,
        text: Optional[str] = None,
        html: Optional[str] = None,
        **kwargs,
    ) -> dict:
        """One-shot helper for simple emails."""
        return self.send(EmailMessage(to=to, subject=subject, text=text, html=html, **kwargs))


# Module-level singleton — cheap to import, lazy init.
_service: Optional[EmailService] = None


def get_email_service() -> EmailService:
    """Return a process-wide EmailService singleton."""
    global _service
    if _service is None:
        _service = EmailService()
    return _service


def reset_email_service() -> None:
    """Reset the singleton (useful in tests after changing env vars)."""
    global _service
    _service = None