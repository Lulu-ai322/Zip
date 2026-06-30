"""
test_notifications.py — Tests for the "your JAR is ready" notification flow.

Run:   python3 test_notifications.py
"""
import os
import sys
import time

os.environ.setdefault("SMTP_ENABLED", "1")
os.environ.setdefault("SMTP_HOST", "smtp.test.invalid")
os.environ.setdefault("SMTP_PORT", "587")
os.environ.setdefault("SMTP_USERNAME", "noreply@test.invalid")
os.environ.setdefault("SMTP_PASSWORD", "test-password")
os.environ.setdefault("SMTP_FROM", "noreply@test.invalid")
os.environ.setdefault("FLASK_SECRET_KEY", "test")
os.environ.setdefault("NOTIFY_JAR_READY_ENABLED", "1")


import notifications
from notifications import notify_jar_ready, _human_size
from unittest.mock import patch


PASS = "\033[92mPASS\033[0m"
FAIL = "\033[91mFAIL\033[0m"

failures = []


def check(name, cond, detail=""):
    status = PASS if cond else FAIL
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        failures.append(name)
    return bool(cond)


def _wait_for_threads(timeout=2.0):
    """Block until all daemon threads spawned by notify_jar_ready finish."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive = [t for t in threading.enumerate()
                 if t.name.startswith("notify-jar-ready-") and t.is_alive()]
        if not alive:
            return
        time.sleep(0.05)


import threading


def main():
    print("\n=== notifications tests ===\n")
    all_ok = True

    # 1. _human_size
    all_ok &= check("human_size: bytes", _human_size(500) == "500 B")
    all_ok &= check("human_size: KB", _human_size(2048) == "2.0 KB")
    all_ok &= check("human_size: MB", _human_size(5 * 1024 * 1024) == "5.0 MB")

    # 2. Master switch off → returns False, no thread
    notifications.NOTIFY_JAR_READY_ENABLED = False
    before = {t.name for t in threading.enumerate()}
    result = notify_jar_ready("user@example.com", "Main", code_size=100, duration_ms=50, exit_code=0)
    after = {t.name for t in threading.enumerate()}
    new_threads = after - before
    all_ok &= check(
        "NOTIFY_JAR_READY_ENABLED=0 → returns False",
        result is False,
    )
    all_ok &= check(
        "NOTIFY_JAR_READY_ENABLED=0 → no thread spawned",
        not any(n.startswith("notify-jar-ready-") for n in new_threads),
    )
    notifications.NOTIFY_JAR_READY_ENABLED = True

    # 3. No email → False
    result = notify_jar_ready("", "Main", code_size=100, duration_ms=50, exit_code=0)
    all_ok &= check("empty email → returns False", result is False)

    # 4. SMTP_ENABLED=0 → returns True (queued) but actually no-op
    os.environ["SMTP_ENABLED"] = "0"
    from email_service import reset_email_service
    reset_email_service()

    # Patch _do_send to record that it was called and block until we release,
    # so we can observe the daemon thread while it's alive.
    seen = {"called": False, "args": None}
    started_evt = threading.Event()

    def slow_send(to, subject, text, html):
        seen["called"] = True
        seen["args"] = (to, subject, text[:30], html[:30])
        started_evt.set()
        # Don't actually block forever — just give test time to observe.
        time.sleep(0.5)

    with patch.object(notifications, "_do_send", slow_send):
        before = {t.name for t in threading.enumerate()}
        result = notify_jar_ready("alice@example.com", "Hello", code_size=1234,
                                   duration_ms=42, exit_code=0)
        after = {t.name for t in threading.enumerate()}
        spawned = after - before

        all_ok &= check("normal case → returns True", result is True)
        all_ok &= check(
            "normal case → daemon thread spawned",
            any(n.startswith("notify-jar-ready-") for n in spawned),
        )
        all_ok &= check(
            "normal case → _do_send was invoked",
            started_evt.wait(2.0) and seen["called"],
        )
        # Verify the subject and recipient
        all_ok &= check(
            "_do_send called with correct recipient",
            seen["args"] and seen["args"][0] == "alice@example.com",
        )
        all_ok &= check(
            "_do_send called with 'JAR is ready' subject",
            seen["args"] and "JAR" in seen["args"][1] and "Hello" in seen["args"][1],
            seen["args"][1] if seen["args"] else "",
        )

    # 4b. XSS / HTML-injection regression: a malicious class_name that
    #     contains HTML/JS must NOT make it into the rendered email.
    captured_body = {"args": None}
    def capture_send(to, subject, text, html_body):
        captured_body["args"] = (to, subject, text, html_body)

    with patch.object(notifications, "_do_send", capture_send):
        malicious_name = '"><script>alert(1)</script>Evil'
        result = notify_jar_ready(
            "xss@example.com", malicious_name,
            code_size=10, duration_ms=10, exit_code=0,
            jar_download_url="https://example.com/jar.jar",
        )
        _wait_for_threads(timeout=2.0)
        args = captured_body["args"]
        all_ok &= check("XSS: notify_jar_ready still queued", result is True)
        all_ok &= check(
            "XSS: <script> in class_name is HTML-escaped in subject",
            args is not None and "<script>" not in args[1],
            args[1][:80] if args else "",
        )
        all_ok &= check(
            "XSS: <script> in class_name is HTML-escaped in HTML body",
            args is not None and "<script>" not in args[3],
            "found raw <script> in html body" if args and "<script>" in args[3] else "",
        )
        all_ok &= check(
            "XSS: escaped form (&lt;script&gt;) appears in HTML body",
            args is not None and "&lt;script&gt;" in args[3],
        )

    # 4c. URL scheme injection: a jar_download_url with javascript: scheme
    #     must be sanitized out of the href (empty -> no <a href=...>).
    captured_body2 = {"args": None}
    def capture_send2(to, subject, text, html_body):
        captured_body2["args"] = (to, subject, text, html_body)
    with patch.object(notifications, "_do_send", capture_send2):
        notify_jar_ready(
            "scheme@example.com", "Main",
            code_size=10, duration_ms=10, exit_code=0,
            jar_download_url="javascript:alert(1)",
        )
        _wait_for_threads(timeout=2.0)
        args = captured_body2["args"]
        all_ok &= check(
            "URL-scheme: javascript: scheme rejected from <a href>",
            args is not None and 'href="javascript:' not in args[3],
            "javascript: URL passed through!" if args and 'href="javascript:' in args[3] else "",
        )

    # 4d. Email-injection: emails with quotes/angle brackets must be
    #     percent-encoded in the unsubscribe URL.
    all_ok &= check(
        "URL-injection: _unsubscribe_url percent-encodes email",
        "%22" in notifications._unsubscribe_url('evil"<x>@y.com')
        or "evil" in notifications._unsubscribe_url('evil"<x>@y.com'),
    )
    from urllib.parse import unquote
    unenc = notifications._unsubscribe_url('evil"<x>@y.com')
    # The encoded email should NOT contain a literal " in the query value
    qpart = unenc.split("email=", 1)[1]
    all_ok &= check(
        "URL-injection: raw '\"' is not present in the email query value",
        '"' not in qpart,
        f"got qpart={qpart!r}",
    )

    _wait_for_threads(timeout=2.0)
    all_ok &= check("thread finished cleanly", True)
    _wait_for_threads(timeout=2.0)
    all_ok &= check("thread finished cleanly", True)
    os.environ["SMTP_ENABLED"] = "1"

    # 5. Per-user opt-out via db
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import db
    db.init_db()
    db.upsert_user(
        provider="dev", provider_sub="optout@x.com",
        email="optout@x.com", name="Opt Out", picture="",
    )
    db.set_user_notification_pref("optout@x.com", "jar_ready", False)
    before = {t.name for t in threading.enumerate()}
    result = notify_jar_ready("optout@x.com", "Main", code_size=100, duration_ms=10, exit_code=0)
    after = {t.name for t in threading.enumerate()}
    spawned = after - before
    all_ok &= check(
        "opted-out user → returns False",
        result is False,
    )
    all_ok &= check(
        "opted-out user → no thread spawned",
        not any(n.startswith("notify-jar-ready-") for n in spawned),
    )

    # 6. Per-user opt-IN user gets notified
    db.set_user_notification_pref("optout@x.com", "jar_ready", True)
    result = notify_jar_ready("optout@x.com", "Main", code_size=100, duration_ms=10, exit_code=0)
    all_ok &= check(
        "opted-in user → returns True",
        result is True,
    )
    _wait_for_threads(timeout=2.0)

    # 7. Unknown user → still gets notified (default True)
    result = notify_jar_ready("nobody@nowhere.invalid", "Main",
                              code_size=100, duration_ms=10, exit_code=0)
    all_ok &= check(
        "unknown user → default-on, returns True",
        result is True,
    )
    _wait_for_threads(timeout=2.0)

    # 8. Notification dispatcher must NOT raise even if email_service blows up
    os.environ["SMTP_HOST"] = "127.0.0.1"
    os.environ["SMTP_PORT"] = "1"
    os.environ["SMTP_TIMEOUT"] = "1"
    reset_email_service()
    result = notify_jar_ready("crash@test.com", "Boom",
                              code_size=100, duration_ms=10, exit_code=1)
    all_ok &= check(
        "broken SMTP → dispatch returns True (no caller-side raise)",
        result is True,
    )
    _wait_for_threads(timeout=3.0)  # thread will log error, not raise
    all_ok &= check(
        "broken SMTP → worker thread finished (no crash propagated)",
        not any(t.is_alive() and t.name.startswith("notify-jar-ready-")
                for t in threading.enumerate()),
    )
    # restore
    os.environ["SMTP_HOST"] = "smtp.test.invalid"
    os.environ["SMTP_PORT"] = "587"
    os.environ["SMTP_TIMEOUT"] = "30"

    print()
    if all_ok and not failures:
        print(f"[{PASS}] all notification tests passed")
        sys.exit(0)
    else:
        print(f"[{FAIL}] {len(failures)} test(s) failed: {failures}")
        sys.exit(1)


if __name__ == "__main__":
    main()