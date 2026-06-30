# Email Service (SMTP wrapper)

A clean SMTP wrapper that reads its entire configuration from environment
variables and exposes both a programmatic API and Flask HTTP endpoints.

## Files

| File                | Purpose                                                   |
|---------------------|-----------------------------------------------------------|
| `email_service.py`  | SMTP wrapper class, env-driven config, MIME builder      |
| `email_routes.py`   | Flask blueprint with `/api/email/status` and `/api/email/send` |
| `.env.example`      | All supported env vars + provider presets                |
| `test_email.py`     | Smoke tests (no real SMTP needed)                         |

## Environment variables

| Var               | Required | Default            | Notes                                       |
|-------------------|----------|--------------------|---------------------------------------------|
| `SMTP_HOST`       | yes      | —                  | e.g. `smtp.gmail.com`                       |
| `SMTP_PORT`       | yes      | `587`              | 465 → SSL, 587 → STARTTLS (auto)            |
| `SMTP_USERNAME`   | yes      | —                  |                                             |
| `SMTP_PASSWORD`   | yes      | —                  | use app passwords, never commit             |
| `SMTP_FROM`       | no       | `SMTP_USERNAME`    |                                             |
| `SMTP_FROM_NAME`  | no       | `""`               |                                             |
| `SMTP_USE_SSL`    | no       | auto from port     | force SSL                                   |
| `SMTP_USE_TLS`    | no       | auto from port     | force STARTTLS                              |
| `SMTP_TIMEOUT`    | no       | `30`               | seconds                                     |
| `SMTP_DEBUG`      | no       | `0`                | verbose smtplib output                      |
| `SMTP_ENABLED`    | no       | `1`                | master kill switch (`0` → no-op)            |

See `.env.example` for ready-to-paste provider presets (Gmail, Mailgun,
SendGrid, AWS SES).

## Programmatic usage

```python
from email_service import get_email_service

svc = get_email_service()                 # reads env once, reuses connection settings

# one-liner
result = svc.send_quick("user@example.com", "Hello", text="Plain body")
# → {"ok": True, "message_id": "...", "error": None, "recipients": [...], "noop": False}

# rich builder (HTML, attachments, CC/BCC)
from email_service import EmailMessage
msg = (
    EmailMessage(
        to=["alice@example.com", "bob@example.com"],
        subject="Weekly report",
        text="Plain fallback",
        html="<h1>Weekly report</h1><p>All good.</p>",
        cc=["manager@example.com"],
        reply_to="noreply@example.com",
    )
    .attach("report.csv", b"a,b\n1,2\n", "text/csv")
    .attach("logo.png", open("logo.png", "rb").read(), "image/png")
)
result = svc.send(msg)
```

## HTTP endpoints

### `GET /api/email/status` (authenticated)

Returns current SMTP config — **never includes the password**.

```bash
curl http://localhost:5000/api/email/status \
  -H "Cookie: session=..."
```

```json
{
  "success": true,
  "config": {
    "enabled": true,
    "configured": true,
    "host": "smtp.gmail.com",
    "port": 587,
    "username": "noreply@example.com",
    "from_addr": "noreply@example.com",
    "from_name": "My App",
    "use_tls": true,
    "use_ssl": false,
    "timeout": 30,
    "debug": false
  }
}
```

### `POST /api/email/send` (admin only)

**JSON body:**

```bash
curl -X POST http://localhost:5000/api/email/send \
  -H "Content-Type: application/json" \
  -H "Cookie: session=..." \
  -d '{
    "to": ["user@example.com"],
    "subject": "Welcome",
    "text": "Plain version",
    "html": "<h1>Welcome!</h1>",
    "cc": [],
    "bcc": [],
    "reply_to": "support@example.com"
  }'
```

**Multipart (with attachments):**

```bash
curl -X POST http://localhost:5000/api/email/send \
  -H "Cookie: session=..." \
  -F "to=user@example.com" \
  -F "subject=Files attached" \
  -F "text=See attached" \
  -F "attachments=@report.pdf" \
  -F "attachments=@chart.png"
```

**Response:**

```json
{
  "success": true,
  "ok": true,
  "message_id": "<...@gmail.com>",
  "error": null,
  "recipients": ["user@example.com"],
  "noop": false
}
```

Status codes:
- `200` — sent
- `202` — accepted, but `SMTP_ENABLED=0` so nothing was actually sent (no-op)
- `400` — missing fields
- `401` — not logged in
- `404` — not admin (or any other 404 — doesn't leak existence)
- `500` — SMTP failure

## Behavior & error handling

- **Graceful failure** — connection refused, auth failure, TLS errors, etc.
  are caught and returned as `{ok: false, error: "..."}`. No tracebacks to
  the client.
- **`SMTP_ENABLED=0`** turns `send()` into a no-op that returns
  `{ok: true, noop: true}` with HTTP 202. Useful in dev/CI without real creds.
- **Missing creds** → `send()` returns `{ok: false, error: "SMTP not
  configured: ..."}`.
- **Auto TLS/SSL** based on port (465 → SSL, 587 → STARTTLS). Override with
  `SMTP_USE_SSL` / `SMTP_USE_TLS`.
- **Attachments** auto-detect MIME type from filename if not provided.

## Local dev without real SMTP

```bash
export SMTP_ENABLED=0
export SMTP_HOST=smtp.gmail.com   # any placeholder works
export SMTP_USERNAME=noreply@example.com
export SMTP_PASSWORD=placeholder
python3 app.py
```

`/api/email/send` will accept requests and return 202 (noop) without
opening any network connection.

## Testing

```bash
python3 test_email.py
```

Runs in-process with fake env vars — no real SMTP needed. Verifies config
parsing, MIME construction, attachment handling, no-op mode, and graceful
failure on unreachable hosts.