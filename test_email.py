"""
test_email.py — Smoke tests for email_service + email_routes.

Run:   python3 test_email.py
Uses a dummy env so no real SMTP connection is attempted.
"""
import os
import sys
import json

# Set fake env BEFORE importing the wrapper.
os.environ["SMTP_ENABLED"] = "1"
os.environ["SMTP_HOST"] = "smtp.test.invalid"
os.environ["SMTP_PORT"] = "587"
os.environ["SMTP_USERNAME"] = "noreply@test.invalid"
os.environ["SMTP_PASSWORD"] = "test-password"
os.environ["SMTP_FROM"] = "noreply@test.invalid"
os.environ["SMTP_FROM_NAME"] = "Test Sender"

from email_service import (
    SMTPConfig,
    load_config,
    EmailMessage,
    EmailService,
    SMTPConfigError,
    reset_email_service,
)


PASS = "\033[92mPASS\033[0m"
FAIL = "\033[91mFAIL\033[0m"


def check(name, cond, detail=""):
    status = PASS if cond else FAIL
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))
    return cond


def main():
    print("\n=== email_service tests ===\n")
    all_ok = True

    # 1. load_config reads env
    cfg = load_config()
    all_ok &= check(
        "load_config reads SMTP_HOST",
        cfg.host == "smtp.test.invalid",
        f"got {cfg.host!r}",
    )
    all_ok &= check(
        "load_config reads SMTP_PORT as int",
        cfg.port == 587 and isinstance(cfg.port, int),
        f"got {cfg.port!r}",
    )
    all_ok &= check(
        "load_config sets STARTTLS for port 587",
        cfg.use_tls is True and cfg.use_ssl is False,
    )
    all_ok &= check(
        "load_config sets SMTP_FROM_NAME",
        cfg.from_name == "Test Sender",
    )
    all_ok &= check(
        "load_config marks is_configured",
        cfg.is_configured is True,
    )

    # 2. Port 465 → SSL by default
    os.environ["SMTP_PORT"] = "465"
    cfg465 = load_config()
    all_ok &= check(
        "port 465 picks SSL by default",
        cfg465.use_ssl is True and cfg465.use_tls is False,
    )
    os.environ["SMTP_PORT"] = "587"  # reset

    # 3. Invalid port raises
    os.environ["SMTP_PORT"] = "not-a-number"
    try:
        load_config()
        all_ok &= check("invalid SMTP_PORT raises", False, "no exception")
    except SMTPConfigError:
        all_ok &= check("invalid SMTP_PORT raises", True)
    os.environ["SMTP_PORT"] = "587"

    # 4. EmailMessage validation
    try:
        EmailMessage(to="x@y.com", subject="", text="hi")
        all_ok &= check("empty subject rejected", False, "no exception")
    except ValueError:
        all_ok &= check("empty subject rejected", True)

    try:
        EmailMessage(to="x@y.com", subject="hi")
        all_ok &= check("no body rejected", False, "no exception")
    except ValueError:
        all_ok &= check("no body rejected", True)

    # 5. EmailMessage.build produces a MIME object
    msg = EmailMessage(
        to="user@example.com",
        subject="Hello",
        text="plain",
        html="<p>html</p>",
        from_name="Tester",
    )
    mime = msg.build("noreply@test.invalid", "Default Name")
    all_ok &= check(
        "build() returns MIMEMultipart",
        mime.is_multipart(),
    )
    all_ok &= check(
        "Subject header set",
        mime["Subject"] == "Hello",
    )
    all_ok &= check(
        "From header uses passed-in name",
        "Tester" in mime["From"],
    )
    all_ok &= check(
        "Message-ID header set",
        bool(mime["Message-ID"]),
    )
    # body parts (text + html) should be present
    payloads = [part.get_payload(decode=True) for part in mime.walk() if part.get_payload()]
    has_text = any(b == b"plain" for b in payloads)
    has_html = any(b == b"<p>html</p>" for b in payloads)
    all_ok &= check("text body attached", has_text)
    all_ok &= check("html body attached", has_html)

    # 6. EmailMessage.attach with bytes
    msg2 = EmailMessage(to="a@b.com", subject="with file", text="see attach")
    msg2.attach("hello.txt", b"hello world", "text/plain")
    mime2 = msg2.build("noreply@test.invalid")
    all_ok &= check(
        "attachment added",
        any(
            p.get_filename() == "hello.txt"
            for p in mime2.walk()
        ),
    )

    # 6b. Regression: application/* attachments must be properly base64
    #     encoded. Previously the build() method was overwriting the payload
    #     with raw bytes after MIMEApplication had already base64-encoded it,
    #     which left a base64 CTE header sitting over raw binary bytes —
    #     recipient MTA would reject the message as malformed.
    import base64
    binary_pdf = b"%PDF-1.4 binary data \x00\x01\x02 \xff\xfe"
    msg3 = EmailMessage(to="a@b.com", subject="pdf", text="see attach")
    msg3.attach("doc.pdf", binary_pdf, "application/pdf")
    mime3 = msg3.build("noreply@test.invalid")
    pdf_part = next(
        (p for p in mime3.walk() if p.get_filename() == "doc.pdf"),
        None,
    )
    all_ok &= check(
        "application/pdf part exists",
        pdf_part is not None,
    )
    if pdf_part is not None:
        cte = pdf_part.get("Content-Transfer-Encoding")
        all_ok &= check(
            "application/pdf CTE is base64",
            cte == "base64",
            f"got {cte!r}",
        )
        all_ok &= check(
            "application/pdf payload decodes back to original bytes",
            pdf_part.get_payload(decode=True) == binary_pdf,
        )
        # The on-wire payload must be valid base64 (no raw NULs/high bytes)
        # with NO Content-Transfer-Encoding mismatch.
        raw_payload = pdf_part.get_payload(decode=False)
        all_ok &= check(
            "application/pdf raw payload is valid base64 (no NUL bytes)",
            b"\x00" not in raw_payload.encode("ascii", errors="ignore"),
            f"raw={raw_payload!r}",
        )

    # 6c. Regression: image/png should also round-trip correctly
    binary_png = b"\x89PNG\r\n\x1a\n" + b"\x00\x01\x02\xff" * 4
    msg4 = EmailMessage(to="a@b.com", subject="img", text="see attach")
    msg4.attach("a.png", binary_png, "image/png")
    mime4 = msg4.build("noreply@test.invalid")
    png_part = next(
        (p for p in mime4.walk() if p.get_filename() == "a.png"),
        None,
    )
    all_ok &= check(
        "image/png part exists",
        png_part is not None,
    )
    if png_part is not None:
        all_ok &= check(
            "image/png payload decodes back to original bytes",
            png_part.get_payload(decode=True) == binary_png,
        )

    # 7. SMTP_ENABLED=0 → no-op send
    os.environ["SMTP_ENABLED"] = "0"
    reset_email_service()
    svc = EmailService()
    result = svc.send_quick("x@y.com", "test", text="hi")
    all_ok &= check(
        "SMTP_ENABLED=0 returns noop=True",
        result.get("noop") is True and result["ok"] is True,
    )
    os.environ["SMTP_ENABLED"] = "1"

    # 8. Unconfigured SMTP → send fails gracefully
    os.environ["SMTP_HOST"] = ""
    reset_email_service()
    svc2 = EmailService()
    result2 = svc2.send_quick("x@y.com", "test", text="hi")
    all_ok &= check(
        "missing SMTP_HOST → graceful failure",
        result2["ok"] is False and "not configured" in result2["error"].lower(),
        result2.get("error", ""),
    )
    os.environ["SMTP_HOST"] = "smtp.test.invalid"

    # 9. send() catches connection errors (we use an unreachable host on a
    #    bogus port so we get a connection error quickly).
    os.environ["SMTP_HOST"] = "127.0.0.1"
    os.environ["SMTP_PORT"] = "1"  # reserved port, nothing listens
    os.environ["SMTP_TIMEOUT"] = "2"
    reset_email_service()
    svc3 = EmailService()
    result3 = svc3.send_quick("x@y.com", "test", text="hi")
    all_ok &= check(
        "unreachable host → graceful failure (no traceback)",
        result3["ok"] is False and bool(result3.get("error")),
        result3.get("error", "")[:80],
    )
    # restore
    os.environ["SMTP_HOST"] = "smtp.test.invalid"
    os.environ["SMTP_PORT"] = "587"
    os.environ["SMTP_TIMEOUT"] = "30"

    # 10. Flask blueprint integration check
    print("\n=== app.py blueprint integration ===\n")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    try:
        import app as flask_app  # noqa: F401
        registered = any(
            bp.name == "email" for bp in flask_app.app.blueprints.values()
        )
        all_ok &= check(
            "email blueprint registered on Flask app",
            registered,
        )
    except Exception as e:
        all_ok &= check("app.py imports without error", False, str(e))

    print()
    if all_ok:
        print(f"[{PASS}] all tests passed")
        sys.exit(0)
    else:
        print(f"[{FAIL}] some tests failed")
        sys.exit(1)


if __name__ == "__main__":
    main()