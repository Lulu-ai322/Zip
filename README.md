# AutoJava Compiler — Multi-page

A Flask-based Java playground with a proper multi-page frontend: Home, Dashboard (editor), Uses, About, Docs.

## Pages

| Route | What's there |
|---|---|
| `/` | Landing page — hero, features, stats, CTA |
| `/dashboard` | Monaco editor + compile / run + ZIP-to-JAR modal |
| `/uses` | Who is this for? (students, teachers, interviewers, etc.) |
| `/about` | Project mission, stack, principles |
| `/docs` | HTTP API reference, security model, deploy guide, troubleshooting |
| anything else | Custom 404 |

## Folder layout

```
java-compiler-multipage/
├── app.py                          # Flask backend (5 routes + 4 API endpoints)
├── templates/
│   ├── base.html                   # Shared header / nav / footer / theme toggle
│   ├── home.html                   # Landing page
│   ├── dashboard.html              # Editor page (extends base)
│   ├── uses.html                   # Use cases
│   ├── about.html                  # About
│   ├── docs.html                   # API docs + deploy guide
│   └── not_found.html              # 404 page
├── static/
│   ├── css/
│   │   ├── app.css                 # Global styles (loaded on every page)
│   │   └── editor.css              # Monaco-specific styles (dashboard only)
│   └── js/
│       └── dashboard.js            # Editor logic (Monaco, files, run, ZIP)
├── requirements.txt                # flask + werkzeug + gunicorn
├── Dockerfile                      # Python 3.11 + OpenJDK 17 + gunicorn
├── Procfile                        # Fallback start command
├── railway.json                    # Railway config
├── runtime.txt                     # Python 3.11.9
└── README.md
```

## Local dev

```bash
pip install -r requirements.txt
python app.py
# → http://localhost:5000
```

## Deploy to Railway

```bash
git init && git add . && git commit -m "init"
# create empty repo on github, then:
git remote add origin git@github.com:YOU/REPO.git
git push -u origin main
```

Railway dashboard → **New Project** → **Deploy from GitHub** → pick repo.
Service → **Settings** → **Networking** → **Generate Domain**.

## Architecture notes

- **Shared layout via Jinja**: `base.html` defines `{% block content %}` and `{% block scripts %}`. Every page extends it.
- **Theme persistence**: `localStorage` stores user's light/dark choice; `base.html` reads it on load and restores. Dashboard's Monaco theme syncs via `window.__onThemeChange`.
- **Active nav highlighting**: `request.endpoint == endpoint` check in `base.html` adds the blue accent to the current page's nav link.
- **Mobile menu**: hamburger toggle in `base.html`, hidden by default on desktop (`md:hidden`).
- **404 handler**: `@app.errorhandler(404)` renders `not_found.html`. `/api/*` paths still return JSON even on 500s.

## API (also documented in `/docs`)

- `POST /api/compile` — single Java file → compile + run **(requires login)**
- `POST /api/zip-to-jar` — upload zip → get JAR + run output **(requires login)**
- `GET  /api/download-jar/<session_id>` — download generated JAR
- `POST /api/run-jar/<session_id>` — re-run a previously generated JAR
- `GET  /api/me` — currently logged-in user JSON

## Google Login Setup

Compile & run endpoints are gated behind a Google sign-in. Set these env vars to enable real Google OAuth:

| Variable | What |
|---|---|
| `FLASK_SECRET_KEY` | Random secret used to sign session cookies. Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `GOOGLE_CLIENT_ID` | OAuth client ID from Google Cloud Console → APIs & Services → Credentials → Create OAuth client ID (Web application). |
| `GOOGLE_CLIENT_SECRET` | The matching client secret. |

Add `http://localhost:5000/auth/google/callback` (and your production URL) to the **Authorized redirect URIs** on the Google OAuth client.

## Discord Login Setup

Discord OAuth works alongside Google — configure either one, both, or none.

| Variable | What |
|---|---|
| `DISCORD_CLIENT_ID` | OAuth client ID from Discord Developer Portal → Applications → your app → OAuth2. |
| `DISCORD_CLIENT_SECRET` | The matching client secret on the same page. |

Add `http://localhost:5000/auth/discord/callback` (and your production URL) to **Redirects** on the Discord OAuth2 page. The app requests the `identify email` scopes.

## Dev fallback

When **neither** Google nor Discord env vars are set, the app falls back to a local **dev login** form so you can test locally without spinning up real OAuth credentials. The dev login sets a session user with `provider=dev`; everything else behaves identically. As soon as you set any provider's env vars, that provider's button appears and the dev form hides itself.

Auth flow summary:

- `GET /login` → login page (Google + Discord buttons when configured, otherwise dev form)
- `GET /auth/google` → bounce to Google
- `GET /auth/google/callback` → set session, redirect to `/dashboard` (or `?next=`)
- `GET /auth/discord` → bounce to Discord
- `GET /auth/discord/callback` → fetch `/users/@me`, set session, redirect
- `GET /auth/dev-login` (dev only) → set session, redirect
- `GET /logout` → clear session
- `GET /api/me` → current user JSON (401 if not logged in)
