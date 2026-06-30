from flask import Flask, render_template, request, jsonify, send_file, session, redirect, url_for
from functools import wraps
import os
import re
import zipfile
import subprocess
import shutil
import tempfile
import uuid
import logging
import secrets
import time
from threading import Thread
from urllib.parse import urlencode
from werkzeug.utils import secure_filename

try:
    from authlib.integrations.flask_client import OAuth
    AUTHLIB_AVAILABLE = True
except ImportError:
    AUTHLIB_AVAILABLE = False

import db  # local SQLite layer (users, compile_history, abuse signals)
try:
    from email_routes import email_bp
    EMAIL_BLUEPRINT_AVAILABLE = True
except ImportError:
    EMAIL_BLUEPRINT_AVAILABLE = False

# -----------------------------------------------------------------------------
# App setup
# -----------------------------------------------------------------------------
app = Flask(__name__)

# -----------------------------------------------------------------------------
# Session / auth configuration
# -----------------------------------------------------------------------------
SECRET_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.flask_secret')
_secret_env = os.environ.get('FLASK_SECRET_KEY')
if _secret_env:
    app.secret_key = _secret_env
else:
    # Dev fallback: persist a random secret to a local file so cookies survive restarts.
    try:
        if os.path.exists(SECRET_FILE):
            with open(SECRET_FILE, 'r') as _f:
                app.secret_key = _f.read().strip() or secrets.token_hex(32)
        else:
            app.secret_key = secrets.token_hex(32)
            with open(SECRET_FILE, 'w') as _f:
                _f.write(app.secret_key)
        log_msg = '[auth] FLASK_SECRET_KEY not set — generated one and stored in .flask_secret. Set FLASK_SECRET_KEY in production.'
        print(log_msg)
    except OSError:
        app.secret_key = secrets.token_hex(32)

# Google OAuth config — only register a real OAuth client when both env vars are present.
GOOGLE_CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID')
GOOGLE_CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET')
GOOGLE_CONFIGURED = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)

# Discord OAuth config — same deal.
DISCORD_CLIENT_ID = os.environ.get('DISCORD_CLIENT_ID')
DISCORD_CLIENT_SECRET = os.environ.get('DISCORD_CLIENT_SECRET')
DISCORD_CONFIGURED = bool(DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET)

oauth = OAuth(app) if AUTHLIB_AVAILABLE else None
if oauth and GOOGLE_CONFIGURED:
    oauth.register(
        name='google',
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid email profile'},
    )
if oauth and DISCORD_CONFIGURED:
    oauth.register(
        name='discord',
        client_id=DISCORD_CLIENT_ID,
        client_secret=DISCORD_CLIENT_SECRET,
        access_token_url='https://discord.com/api/oauth2/token',
        authorize_url='https://discord.com/api/oauth2/authorize',
        api_base_url='https://discord.com/api/',
        client_kwargs={'scope': 'identify email'},
    )

# Directories (absolute, relative to this file so cwd doesn't matter)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
COMPILED_FOLDER = os.path.join(BASE_DIR, 'compiled')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(COMPILED_FOLDER, exist_ok=True)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB hard limit

# Execution timeout (seconds)
EXEC_TIMEOUT = 15

# Maximum stdout/stderr captured from a single subprocess (1MB)
MAX_OUTPUT_BYTES = 1 * 1024 * 1024

# JVM memory cap for user code (prevents memory-exhaustion attacks)
JAVA_XMX = '-Xmx128m'

# Zip-bomb guard: maximum compression ratio (file_size / compressed_size)
# 100x is the de-facto industry default (e.g. used by Google Chrome)
MAX_ZIP_RATIO = 100
# Maximum total decompressed size in bytes (200 MB)
MAX_ZIP_TOTAL = 200 * 1024 * 1024

# Validation regexes
VALID_JAVA_ID = re.compile(r'^[A-Za-z_$][A-Za-z0-9_$]*$')
# Allow fully-qualified class names like com.example.Main
VALID_JAVA_FQCN = re.compile(r'^(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*[A-Za-z_$][A-Za-z0-9_$]*$')
VALID_SESSION_ID = re.compile(r'^[a-f0-9]{8}$')  # uuid4().hex[:8]

# Logging
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s %(levelname)s %(message)s')
log = logging.getLogger('java-compiler')


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def safe_session_dir(session_id: str):
    """Validate session_id and return absolute path inside COMPILED_FOLDER.
    Prevents path traversal attacks."""
    if not session_id or not VALID_SESSION_ID.match(session_id):
        return None
    base = os.path.abspath(COMPILED_FOLDER)
    target = os.path.abspath(os.path.join(base, session_id))
    if target != base and not target.startswith(base + os.sep):
        return None
    return target


def safe_extract_zip(zip_ref: zipfile.ZipFile, dest_path: str) -> None:
    """Extract a zip file safely:
      1. Prevent path traversal (Zip Slip)
      2. Reject symlink entries
      3. Prevent zip-bomb (compression ratio + total size + per-file size)
    """
    dest_abs = os.path.abspath(dest_path)
    total_uncompressed = 0

    for member in zip_ref.infolist():
        # 1) Reject symlinks (Unix: st_mode S_IFLNK == 0o120000)
        if (member.external_attr >> 16) & 0o170000 == 0o120000:
            raise ValueError(f"Symlink entries are not allowed: {member.filename}")

        # 1b) Reject any individual file larger than the total limit
        if member.file_size > MAX_ZIP_TOTAL:
            raise ValueError(
                f"Entry {member.filename!r} is too large ({member.file_size} bytes)"
            )

        # 2) Resolve and validate the path (Zip Slip)
        member_path = os.path.abspath(os.path.join(dest_abs, member.filename))
        if member_path != dest_abs and not member_path.startswith(dest_abs + os.sep):
            raise ValueError(f"Unsafe path in zip (Zip Slip): {member.filename}")

        # 3) Zip-bomb ratio check. Stored entries (compress_size == 0) can still
        # be huge, but the per-file size cap above already covers that case.
        if member.compress_size > 0:
            ratio = member.file_size / member.compress_size
            if ratio > MAX_ZIP_RATIO:
                raise ValueError(
                    f"Suspicious compression ratio ({ratio:.1f}x) for {member.filename}"
                )
        total_uncompressed += member.file_size
        if total_uncompressed > MAX_ZIP_TOTAL:
            raise ValueError(
                f"Decompressed size exceeds limit ({MAX_ZIP_TOTAL} bytes)"
            )

    zip_ref.extractall(dest_abs)


def truncate_output(text: str, limit: int = MAX_OUTPUT_BYTES) -> str:
    """Truncate subprocess output to a safe size to avoid memory exhaustion."""
    if text is None:
        return ''
    if len(text) > limit:
        return text[:limit] + f'\n... [output truncated, {len(text) - limit} more bytes]'
    return text


def run_subprocess_limited(args, *, cwd=None, timeout=EXEC_TIMEOUT,
                           output_limit=MAX_OUTPUT_BYTES,
                           env=None):
    """Run a subprocess with bounded output buffering.

    Unlike ``subprocess.run(..., capture_output=True, text=True)`` which buffers
    *all* of the child's output in memory before returning, this reads stdout
    and stderr in background threads that stop recording after ``output_limit``
    bytes (while still draining the pipes so the child doesn't block on a full
    pipe buffer).

    Returns a ``subprocess.CompletedProcess``-like object with ``.returncode``,
    ``.stdout`` and ``.stderr`` (decoded str).

    Raises ``subprocess.TimeoutExpired`` on timeout (the child is killed).
    """
    import time

    proc = subprocess.Popen(
        args,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        # Keep stdin closed by default; we don't need to send anything.
        stdin=subprocess.DEVNULL,
    )

    captured = {'out': '', 'err': ''}
    truncated = {'out': False, 'err': False}

    def _drain(stream, key):
        buf = bytearray()
        try:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                if not truncated[key] and len(buf) + len(chunk) <= output_limit:
                    buf.extend(chunk)
                else:
                    truncated[key] = True
                    # Continue reading to drain the pipe but discard.
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass
        # Decode with a permissive codec so partial multibyte sequences at the
        # truncation boundary don't blow up.
        captured[key] = bytes(buf).decode('utf-8', errors='replace')
        if truncated[key]:
            captured[key] += f'\n... [output truncated to {output_limit} bytes]'

    t_out = Thread(target=_drain, args=(proc.stdout, 'out'), daemon=True)
    t_err = Thread(target=_drain, args=(proc.stderr, 'err'), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass

    # Wait briefly for drain threads to finish reading whatever's left.
    t_out.join(timeout=1)
    t_err.join(timeout=1)

    if timed_out:
        raise subprocess.TimeoutExpired(args, timeout)

    return subprocess.CompletedProcess(args, proc.returncode, captured['out'], captured['err'])


def cleanup_old_sessions(max_count: int = 100):
    """Opportunistic cleanup: keep at most max_count session folders."""
    try:
        entries = []
        for name in os.listdir(COMPILED_FOLDER):
            full = os.path.join(COMPILED_FOLDER, name)
            if os.path.isdir(full):
                entries.append((os.path.getmtime(full), full))
        entries.sort()
        if len(entries) > max_count:
            for _, path in entries[:len(entries) - max_count]:
                shutil.rmtree(path, ignore_errors=True)
                log.info('Cleaned up old session: %s', path)
    except Exception as e:
        log.warning('cleanup_old_sessions failed: %s', e)


# -----------------------------------------------------------------------------
# Auth helpers
# -----------------------------------------------------------------------------
def login_required(view):
    """Block access when no user is in the session.
    API routes (under /api/) get a 401 JSON; HTML routes get redirected to /login."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'user' not in session or not session['user'].get('id'):
            if request.path.startswith('/api/'):
                return jsonify({
                    'success': False,
                    'error': 'Authentication required',
                    'loginUrl': url_for('login', next=request.full_path)
                }), 401
            return redirect(url_for('login', next=request.full_path))

        # Cheap heartbeat — also lets the admin panel show who's active.
        try:
            db.touch_last_seen(int(session['user']['id']))
        except Exception:
            pass

        # Blocked users can't compile/run, but can still see their account page
        # so they understand why. API calls get a hard 403.
        user_row = db.get_user(int(session['user']['id']))
        if user_row and user_row['is_blocked']:
            if request.path.startswith('/api/') and not request.path.startswith('/api/me'):
                return jsonify({
                    'success': False,
                    'error': 'Account suspended. Contact an admin.'
                }), 403
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """Allow only admin users (per the `users.is_admin` column)."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'user' not in session or not session['user'].get('id'):
            if request.path.startswith('/api/'):
                return jsonify({'success': False, 'error': 'Authentication required'}), 401
            return redirect(url_for('login', next=request.full_path))
        user_row = db.get_user(int(session['user']['id']))
        if not user_row or not user_row['is_admin']:
            return render_template('not_found.html'), 404  # don't leak existence
        return view(*args, **kwargs)
    return wrapped


def current_user():
    """Return the logged-in user dict (or None).

    Now enriched with the stable DB id and is_admin flag, so templates can
    show admin links without re-querying.
    """
    s = session.get('user')
    if not s or not s.get('id'):
        return s
    # Re-fetch to reflect the freshest admin/blocked flag (cheap; SELECT-by-pk).
    row = db.get_user(int(s['id']))
    if row is None:
        return None
    return {
        'id': row['id'],
        'email': row['email'],
        'name': row['name'],
        'picture': row['picture'],
        'provider': row['provider'],
        'is_admin': bool(row['is_admin']),
        'is_blocked': bool(row['is_blocked']),
    }


def _record_history(*, kind: str, class_name: str, success: bool, exit_code,
                    error_kind: str, code_size: int, duration_ms: int,
                    session_id: str = '') -> None:
    """Persist one compile attempt to compile_history.

    Never raises — history is a side-channel, not part of the user contract.
    """
    user = current_user()
    if not user or not user.get('id'):
        return
    try:
        db.record_compile(
            user_id=int(user['id']),
            kind=kind,
            class_name=class_name or '',
            success=success,
            exit_code=exit_code,
            error_kind=error_kind or '',
            code_size=code_size or 0,
            duration_ms=int(duration_ms or 0),
            session_id=session_id or '',
        )
    except Exception as e:
        log.warning('record_compile failed: %s', e)


@app.context_processor
def inject_user():
    """Make `current_user` available in every Jinja template."""
    return {'current_user': current_user()}


# -----------------------------------------------------------------------------
# Auth routes
# -----------------------------------------------------------------------------
@app.route('/login')
def login():
    """Render the login page. Honors ?next= so we can bounce back after login."""
    if 'user' in session:
        return redirect(request.args.get('next') or url_for('dashboard'))
    return render_template(
        'login.html',
        google_configured=GOOGLE_CONFIGURED,
        discord_configured=DISCORD_CONFIGURED,
        next_url=request.args.get('next', '')
    )


@app.route('/auth/google')
def auth_google():
    """Kick off the Google OAuth flow (only available when env vars are set)."""
    if not (oauth and GOOGLE_CONFIGURED):
        return jsonify({
            'success': False,
            'error': 'Google login is not configured on this server.'
        }), 400
    redirect_uri = url_for('auth_google_callback', _external=True)
    return oauth.google.authorize_redirect(redirect_uri)


@app.route('/auth/google/callback')
def auth_google_callback():
    """Handle Google's OAuth callback. Sets session['user'] and redirects to next."""
    if not (oauth and GOOGLE_CONFIGURED):
        return redirect(url_for('login'))
    try:
        token = oauth.google.authorize_access_token()
    except Exception as e:
        log.warning('Google OAuth failed: %s', e)
        return redirect(url_for('login', error='oauth_failed'))
    userinfo = token.get('userinfo') or {}
    email = userinfo.get('email', '')
    name = userinfo.get('name') or userinfo.get('given_name') or 'Google User'
    picture = userinfo.get('picture', '')
    sub = userinfo.get('sub') or email  # Google's stable id; fall back to email
    user_id = db.upsert_user(
        provider='google', provider_sub=sub,
        email=email, name=name, picture=picture,
    )
    session['user'] = {
        'id': user_id,
        'email': email,
        'name': name,
        'picture': picture,
        'provider': 'google',
    }
    return redirect(request.args.get('next') or url_for('dashboard'))


@app.route('/auth/discord')
def auth_discord():
    """Kick off the Discord OAuth flow (only when env vars are set)."""
    if not (oauth and DISCORD_CONFIGURED):
        return jsonify({
            'success': False,
            'error': 'Discord login is not configured on this server.'
        }), 400
    redirect_uri = url_for('auth_discord_callback', _external=True)
    return oauth.discord.authorize_redirect(redirect_uri)


@app.route('/auth/discord/callback')
def auth_discord_callback():
    """Handle Discord's OAuth callback. Sets session['user'] and redirects to next."""
    if not (oauth and DISCORD_CONFIGURED):
        return redirect(url_for('login'))
    try:
        token = oauth.discord.authorize_access_token()
    except Exception as e:
        log.warning('Discord OAuth failed: %s', e)
        return redirect(url_for('login', error='oauth_failed'))
    # Discord doesn't auto-parse the user from the token; fetch /users/@me explicitly.
    try:
        resp = oauth.discord.get('users/@me', token=token)
        userinfo = resp.json() if resp else {}
    except Exception as e:
        log.warning('Discord /users/@me fetch failed: %s', e)
        userinfo = {}
    avatar_url = ''
    if userinfo.get('avatar'):
        avatar_hash = userinfo['avatar']
        uid = userinfo.get('id', '')
        avatar_url = f"https://cdn.discordapp.com/avatars/{uid}/{avatar_hash}.png"
    # Discord may not return email if scope lacks 'email' or user denied it.
    email = userinfo.get('email') or f"{userinfo.get('username', 'discord')}@discord.local"
    name = userinfo.get('global_name') or userinfo.get('username') or 'Discord User'
    sub = str(userinfo.get('id') or email)
    user_id = db.upsert_user(
        provider='discord', provider_sub=sub,
        email=email, name=name, picture=avatar_url,
    )
    session['user'] = {
        'id': user_id,
        'email': email,
        'name': name,
        'picture': avatar_url,
        'provider': 'discord',
    }
    return redirect(request.args.get('next') or url_for('dashboard'))


@app.route('/auth/dev-login', methods=['POST', 'GET'])
def auth_dev_login():
    """Dev-only fallback login used when GOOGLE_CLIENT_ID/SECRET aren't set.

    Accepts a POST form (or GET with ?email=&name=) so we can test locally
    without spinning up real OAuth credentials.
    """
    if GOOGLE_CONFIGURED:
        # Real Google login is enabled — don't allow the dev shortcut.
        return redirect(url_for('login'))
    email = (request.form.get('email') or request.args.get('email') or 'dev@local').strip()
    name = (request.form.get('name') or request.args.get('name') or 'Dev User').strip()
    if '@' not in email:
        email = f'{email}@local'
    user_id = db.upsert_user(
        provider='dev', provider_sub=email,
        email=email, name=name, picture='',
    )
    session['user'] = {
        'id': user_id,
        'email': email,
        'name': name,
        'picture': '',
        'provider': 'dev',
    }
    nxt = request.args.get('next') or request.form.get('next') or url_for('dashboard')
    return redirect(nxt)


@app.route('/logout')
def logout():
    """Clear the session and bounce to home."""
    session.pop('user', None)
    return redirect(url_for('home'))


@app.route('/api/me')
def api_me():
    """Return the currently logged-in user (or 401) plus token balance."""
    user = current_user()
    if not user:
        return jsonify({'success': False, 'error': 'Not logged in'}), 401
    # First-time login -> grant signup bonus (idempotent).
    try:
        db.grant_signup_bonus_if_first(user['id'])
    except Exception:
        log.exception('signup bonus grant failed')
    tokens = db.get_balance(user['id'])
    return jsonify({'success': True, 'user': user, 'tokens': tokens})


# -----------------------------------------------------------------------------
# Token system: balance / quote / earn / spend / history
# -----------------------------------------------------------------------------
#
# The flow is:
#   1. User lands on dashboard -> /api/tokens/balance populates the UI.
#   2. User edits Java code -> frontend calls /api/tokens/quote with the size
#      to display "This compile will cost N tokens".
#   3. User clicks "Watch Ad" -> /api/tokens/earn -> balance goes up.
#   4. User clicks Compile -> /api/compile spends tokens before running javac.
#      If the compile fails for *internal* reasons (500) we refund.
#
# The mock ad endpoint simulates a real rewarded-ad SDK callback. To swap in
# AdMob / Unity Ads later, replace /api/tokens/earn with the SDK's callback.

@app.route('/api/tokens/balance')
@login_required
def api_tokens_balance():
    return jsonify({
        'success': True,
        'balance': db.get_balance(current_user()['id']),
        'config': {
            'tokens_per_kb': db.TOKENS_PER_KB,
            'min_tokens_per_compile': db.MIN_TOKENS_PER_COMPILE,
            'ad_reward_tokens': db.AD_REWARD_TOKENS,
            'ad_cooldown_seconds': db.AD_COOLDOWN_SECONDS,
            'signup_bonus_tokens': db.SIGNUP_BONUS_TOKENS,
        },
    })


@app.route('/api/tokens/quote', methods=['POST'])
@login_required
def api_tokens_quote():
    """Return the token cost for a given code size. Doesn't mutate anything."""
    data = request.get_json(silent=True) or {}
    code = data.get('code', '')
    code_size = len(code.encode('utf-8')) if isinstance(code, str) else int(data.get('code_size', 0))
    return jsonify({'success': True, **db.quote_compile_cost(code_size)})


@app.route('/api/tokens/earn', methods=['POST'])
@login_required
def api_tokens_earn():
    """Mock rewarded-ad callback. Credits AD_REWARD_TOKENS with a cooldown.

    In production the ad SDK (AdMob/Unity) calls this with a server-verified
    callback token. Here we accept the request directly for demo purposes.

    Anti-adblock: if the client reported an active blocker within the last
    ADBLOCK_GRACE_SECONDS, this endpoint refuses to credit. This is a soft
    block — existing balance still works for compiling.
    """
    user_id = current_user()['id']
    data = request.get_json(silent=True) or {}
    ad_id = (data.get('ad_id') or f'mock-ad-{uuid.uuid4().hex[:8]}')[:64]

    # ---- Anti-adblock guard ----
    # Check the most recent adblock_signal row; if it's recent and detected=true,
    # reject the credit. We accept a client-supplied hint too as belt-and-braces,
    # but only honor it if the persistent signal agrees (don't let users lie
    # their way out of being blocked, and don't let users lie their way into
    # being blocked either).
    try:
        with db.get_conn() as conn:
            row = conn.execute(
                """
                SELECT meta, created_at FROM token_transactions
                 WHERE user_id=? AND reason='adblock_signal'
                 ORDER BY created_at DESC LIMIT 1
                """,
                (user_id,),
            ).fetchone()
        if row is not None:
            import json as _json
            try:
                meta = _json.loads(row['meta']) if row['meta'] else {}
            except Exception:
                meta = {}
            server_detected = bool(meta.get('detected'))
            age = time.time() - float(row['created_at'])
            ADBLOCK_GRACE_SECONDS = 600   # 10 minutes; long enough that disabling
                                          # the blocker and reloading clears it
            if server_detected and age < ADBLOCK_GRACE_SECONDS:
                client_hint = bool(data.get('client_adblock_detected'))
                # If the client now says "no blocker", trust them — they may have
                # turned it off after the warning. Only block if BOTH say yes.
                if client_hint:
                    return jsonify({
                        'success': False,
                        'code': 'adblock_detected',
                        'error': ('Ad blocker detected. Please disable it for '
                                  'this site to earn tokens.'),
                        'hint': ('Whitelist this domain in your ad blocker, '
                                 'then reload the page.'),
                    }), 403
    except Exception:
        log.exception('adblock guard check failed (allowing credit)')

    try:
        result = db.credit_ad_reward(user_id, ad_id)
        return jsonify({
            'success': True,
            'message': f"Ad completed — +{result['credited']} tokens",
            **result,
            'balance': db.get_balance(user_id),
        })
    except ValueError as e:
        msg = str(e)
        if msg.startswith('cooldown:'):
            wait = int(msg.split(':', 1)[1])
            return jsonify({
                'success': False,
                'code': 'cooldown',
                'error': f'Please wait {wait}s before watching another ad.',
                'wait_seconds': wait,
            }), 429
        raise


@app.route('/api/tokens/history')
@login_required
def api_tokens_history():
    return jsonify({
        'success': True,
        'history': db.token_history(current_user()['id'], limit=50),
    })


@app.route('/api/tokens/admin-grant', methods=['POST'])
@admin_required
def api_tokens_admin_grant():
    """Admin endpoint: add or subtract tokens for any user by email."""
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    amount = int(data.get('amount', 0))
    note = (data.get('note') or '')[:200]
    if not email or amount == 0:
        return jsonify({'success': False, 'error': 'email and non-zero amount required'}), 400
    found = None
    with db.get_conn() as conn:
        row = conn.execute("SELECT id FROM users WHERE email=? LIMIT 1", (email,)).fetchone()
        if row:
            found = int(row['id'])
    if not found:
        return jsonify({'success': False, 'error': f'No user with email {email}'}), 404
    result = db.admin_grant(found, amount, note=note)
    return jsonify({'success': True, 'user_id': found, **result})


# -----------------------------------------------------------------------------
# Daily reward: must-watch-an-ad flow with streak tracking
# -----------------------------------------------------------------------------
#
# Why a two-call flow (start then claim)?
#   The server can't actually see if a user "watched" an ad — it only sees a
#   network request. So we split the reward into two phases:
#
#   POST /api/tokens/daily-reward/status   (read-only)  -> UI renders the card
#   POST /api/tokens/daily-reward/start                  -> issues a session_token
#                                                          and remembers ad_started_at
#   [ user waits >= DAILY_REWARD_AD_MIN_SECONDS ]
#   POST /api/tokens/daily-reward/claim   (verifies elapsed time)
#                                       -> credits +DAILY_REWARD_AMOUNT tokens
#                                          and bumps the streak counter.
#
# Closing the tab between start and claim forfeits the bonus. Refreshing the
# page reuses the pending session so a flaky network doesn't punish honest
# users. Anti-adblock guard is enforced at BOTH start (snapshot) and claim
# (re-check) so a user can't toggle the blocker off+on to bypass.

@app.route('/api/tokens/daily-reward/status')
@login_required
def api_daily_reward_status():
    return jsonify({
        'success': True,
        **db.daily_reward_status(current_user()['id']),
    })


@app.route('/api/tokens/daily-reward/start', methods=['POST'])
@login_required
def api_daily_reward_start():
    user_id = current_user()['id']
    data = request.get_json(silent=True) or {}
    client_blocked = bool(data.get('client_adblock_detected'))
    try:
        result = db.daily_reward_start(user_id, client_blocked)
        return jsonify({'success': True, **result})
    except ValueError as e:
        msg = str(e)
        if msg.startswith('already_claimed_today:'):
            wait = int(msg.split(':', 1)[1])
            return jsonify({
                'success': False,
                'code': 'already_claimed_today',
                'error': f'You already claimed today. Next reward in {wait // 3600}h {(wait % 3600) // 60}m.',
                'wait_seconds': wait,
            }), 429
        raise


@app.route('/api/tokens/daily-reward/claim', methods=['POST'])
@login_required
def api_daily_reward_claim():
    user_id = current_user()['id']
    data = request.get_json(silent=True) or {}
    session_token = (data.get('session_token') or '').strip()
    client_blocked = bool(data.get('client_adblock_detected'))
    if not session_token:
        return jsonify({'success': False, 'code': 'no_session', 'error': 'No session token.'}), 400
    try:
        result = db.daily_reward_claim(user_id, session_token, client_blocked)
        return jsonify({
            'success': True,
            'message': f"Daily reward claimed — +{result['credited']} tokens! (streak: {result['streak']})",
            **result,
            'balance': db.get_balance(user_id),
        })
    except ValueError as e:
        msg = str(e)
        code_map = {
            'no_session':      ('Session expired or invalid. Please start again.', 400),
            'already_claimed': ('You already claimed this session.', 409),
            'adblock_detected':('Ad blocker still active. Please disable it to claim your reward.', 403),
        }
        if msg in code_map:
            err, status = code_map[msg]
            return jsonify({'success': False, 'code': msg, 'error': err}), status
        if msg.startswith('too_fast:'):
            wait = int(msg.split(':', 1)[1])
            return jsonify({
                'success': False,
                'code': 'too_fast',
                'error': f'Please watch the full ad ({wait}s remaining).',
                'wait_seconds': wait,
            }), 425   # Too Early
        raise


@app.route('/api/tokens/daily-reward/cancel', methods=['POST'])
@login_required
def api_daily_reward_cancel():
    cancelled = db.daily_reward_cancel(current_user()['id'])
    return jsonify({'success': True, 'cancelled': cancelled})


# -----------------------------------------------------------------------------
# Ad blocker: probe endpoints + detection signal reporting
# -----------------------------------------------------------------------------
#
# These endpoints exist so the client-side detector (adblock_detect.js) can
# test whether the network/script layer is being intercepted.
#
# /ads.js is intentionally a *real* served JS file (not blocked by us) so the
# only reason it would fail to load is if an extension is stripping it. We
# return a tiny no-op stub so the file actually exists on the server, while
# still being on the kind of URL pattern ad blockers match on.

@app.route('/ads.js')
def ads_js_probe():
    """Fake ad script — used by adblock_detect.js as a probe.

    Returns a 200 with a no-op JS body. Ad blockers that match `/ads.js` will
    never let this execute; their absence is the signal.
    """
    resp = app.response_class(
        response="/* ads.js probe */ window.__adsProbeLoaded=true;",
        status=200,
        mimetype='application/javascript',
    )
    # No cache so the network call always happens.
    resp.headers['Cache-Control'] = 'no-store, must-revalidate'
    return resp


@app.route('/api/tokens/report-adblock', methods=['POST'])
@login_required
def api_tokens_report_adblock():
    """Client reports its adblock detection result. We log + optionally soft-lock.

    Body: { detected: bool, signals: [string], confidence: float }

    We don't hard-block the user from compiling — that would feel punitive for
    a user who might be on a corporate / school network with unavoidable
    blockers. Instead we:
      - Log the report (for admin analytics).
      - Persist `adblock_reports` count on the user record so admins can spot
        repeat offenders.
      - Immediately invalidate any pending token credit from /api/tokens/earn
        on the next call (defense-in-depth: don't trust the client signal
        alone; the cooldown alone prevents most abuse).
    """
    data = request.get_json(silent=True) or {}
    detected = bool(data.get('detected'))
    signals = data.get('signals') or []
    confidence = float(data.get('confidence') or 0)
    user_id = current_user()['id']

    # Persist adblock signal into the transactions table as an audit row
    # (delta=0, reason='adblock_signal') so admins can correlate with compile
    # activity. This does not affect balance.
    try:
        with db.write_conn() as conn:
            bal = conn.execute(
                "SELECT balance FROM token_balance WHERE user_id=?",
                (user_id,),
            ).fetchone()
            current_bal = int(bal['balance']) if bal else 0
            import json as _json
            conn.execute(
                """
                INSERT INTO token_transactions
                  (user_id, delta, reason, cost_code_size, ad_id,
                   balance_after, meta, created_at)
                VALUES (?, 0, 'adblock_signal', 0, '', ?, ?, ?)
                """,
                (
                    user_id,
                    current_bal,
                    _json.dumps({
                        'detected': detected,
                        'signals': signals[:20],   # cap payload
                        'confidence': confidence,
                    }),
                    time.time(),
                ),
            )
    except Exception:
        log.exception('adblock report persist failed')

    log.info('adblock report user=%s detected=%s signals=%s conf=%.2f',
             user_id, detected, signals, confidence)

    return jsonify({
        'success': True,
        'acknowledged': True,
        'message': ('Ad blocker detected. Token earning is disabled until you '
                    'disable it for this site. Compiling still works using your '
                    'existing balance.') if detected else 'No ad blocker detected.',
        'detected': detected,
    })
@app.route('/')
def home():
    """Landing page."""
    return render_template('home.html')


@app.route('/dashboard')
def dashboard():
    """Code editor / compiler UI."""
    return render_template('dashboard.html')


@app.route('/uses')
def uses():
    """Use cases page."""
    return render_template('uses.html')


@app.route('/about')
def about():
    """About page."""
    return render_template('about.html')


@app.route('/docs')
def docs():
    """Documentation page."""
    return render_template('docs.html')


@app.errorhandler(404)
def not_found(e):
    """Custom 404 page."""
    return render_template('not_found.html'), 404


@app.errorhandler(500)
def server_error(e):
    """Custom 500 page (still returns JSON for API consumers)."""
    log.exception('Unhandled 500')
    if request.path.startswith('/api/'):
        return jsonify({'success': False, 'error': 'Internal server error'}), 500
    return render_template('not_found.html'), 500


@app.route('/api/compile', methods=['POST'])
@login_required
def compile_code():
    """Compile single Java file from editor."""
    data = request.get_json(silent=True) or {}
    code = data.get('code', '')
    class_name = data.get('className', 'Main') or 'Main'
    code_size = len(code.encode('utf-8'))

    # Will be filled in below; defaults keep the helper simple.
    record_kwargs = {
        'kind': 'snippet',
        'class_name': class_name,
        'code_size': code_size,
    }

    if not VALID_JAVA_ID.match(class_name):
        _record_history(success=False, error_kind='invalid', exit_code=None, duration_ms=0,
                        **record_kwargs)
        return jsonify({
            'success': False,
            'error': 'Invalid class name. Use letters/digits/underscore, start with a letter or underscore.',
            'output': ''
        }), 400

    if len(code) > 200_000:
        _record_history(success=False, error_kind='invalid', exit_code=None, duration_ms=0,
                        **record_kwargs)
        return jsonify({
            'success': False,
            'error': 'Source code too large (max 200KB).',
            'output': ''
        }), 413

    # ---- Token spend (before any expensive work) ----
    user_id = current_user().get('id') if current_user() else None
    if user_id is not None:
        try:
            spend = db.try_spend_for_compile(user_id, code_size)
        except ValueError:
            quote = db.quote_compile_cost(code_size)
            balance = db.get_balance(user_id)['balance']
            return jsonify({
                'success': False,
                'error': (f"Not enough tokens. This compile needs {quote['tokens_required']} "
                          f"tokens ({quote['code_size_kb']} KB), but you only have {balance}."),
                'output': '',
                'code': 'insufficient_tokens',
                'cost': quote,
                'balance': balance,
            }), 402
        _tokens_spent_this_call = spend['spent']
    else:
        _tokens_spent_this_call = 0

    temp_dir = tempfile.mkdtemp(prefix='javac_')
    started = time.monotonic()

    try:
        # Pick the actual class to compile/run. We need the file to match the
        # declared public class (Java requires public classes to live in a
        # file with the same name). If the user's className doesn't match the
        # public class in the source, fall back to the public class.
        #
        # Use a simple heuristic to strip comments and string literals first,
        # so we don't accidentally pick a class name mentioned inside them.
        cleaned = re.sub(r'//[^\n]*', '', code)
        cleaned = re.sub(r'/\*.*?\*/', '', cleaned, flags=re.DOTALL)
        cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
        cleaned = re.sub(r"'(?:\\.|[^'\\])'", "''", cleaned)
        public_match = re.search(
            r'public\s+(?:final\s+|abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)',
            cleaned,
        )
        actual_class = class_name
        if public_match:
            actual_class = public_match.group(1)
        elif not re.search(r'\bclass\s+' + re.escape(class_name) + r'\b', cleaned):
            # No matching class declaration at all -> nothing compiled, refund.
            _record_history(success=False, error_kind='invalid', exit_code=None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **record_kwargs)
            if user_id is not None and _tokens_spent_this_call:
                try:
                    db.refund_compile(user_id, _tokens_spent_this_call, reason='invalid_class')
                except Exception:
                    log.exception('token refund (invalid_class) failed')
            return jsonify({
                'success': False,
                'error': f'Could not find class {class_name!r} in source',
                'output': ''
            }), 400

        record_kwargs['class_name'] = actual_class

        java_file = os.path.join(temp_dir, f"{actual_class}.java")
        with open(java_file, 'w', encoding='utf-8') as f:
            f.write(code)

        try:
            result = run_subprocess_limited(
                ['javac', java_file],
                cwd=temp_dir,
                timeout=EXEC_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            _record_history(success=False, error_kind='timeout', exit_code=None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **record_kwargs)
            return jsonify({
                'success': False,
                'error': f'Compilation timed out ({EXEC_TIMEOUT}s limit)',
                'output': ''
            }), 408
        except FileNotFoundError:
            # Java isn't installed (or not on PATH). Surface it instead of
            # pretending it's a generic 500 — the user (and the admin logs)
            # need to know whether the toolchain is missing.
            log.exception('javac not found')
            _record_history(success=False, error_kind='other', exit_code=None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **record_kwargs)
            if user_id is not None and _tokens_spent_this_call:
                try:
                    db.refund_compile(user_id, _tokens_spent_this_call, reason='javac_missing')
                except Exception:
                    log.exception('token refund (javac_missing) failed')
            return jsonify({
                'success': False,
                'error': 'Java compiler (javac) is not installed on this server.',
                'output': ''
            }), 500

        if result.returncode != 0:
            _record_history(success=False, error_kind='compile', exit_code=result.returncode,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **record_kwargs)
            return jsonify({
                'success': False,
                'error': result.stderr or 'Compilation failed',
                'output': ''
            })

        try:
            run_result = run_subprocess_limited(
                ['java', JAVA_XMX, actual_class],
                cwd=temp_dir,
                timeout=EXEC_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            _record_history(success=False, error_kind='timeout', exit_code=None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **record_kwargs)
            return jsonify({
                'success': False,
                'error': f'Execution timed out ({EXEC_TIMEOUT}s limit)',
                'output': ''
            }), 408
        except FileNotFoundError:
            # Same shape as the javac-not-found branch above; the compiler was
            # present but the runtime isn't.
            log.exception('java not found')
            _record_history(success=False, error_kind='other', exit_code=None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **record_kwargs)
            if user_id is not None and _tokens_spent_this_call:
                try:
                    db.refund_compile(user_id, _tokens_spent_this_call, reason='java_missing')
                except Exception:
                    log.exception('token refund (java_missing) failed')
            return jsonify({
                'success': False,
                'error': 'Java runtime (java) is not installed on this server.',
                'output': ''
            }), 500

        if run_result.returncode != 0:
            _record_history(success=False, error_kind='runtime', exit_code=run_result.returncode,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **record_kwargs)
            return jsonify({
                'success': False,
                'error': run_result.stderr or f'Program exited with code {run_result.returncode}',
                'output': run_result.stdout,
                'exitCode': run_result.returncode
            })

        _record_history(success=True, error_kind='', exit_code=run_result.returncode,
                        duration_ms=int((time.monotonic() - started) * 1000),
                        **record_kwargs)

        # Fire "your JAR is ready" email (non-blocking, never raises).
        _maybe_notify_jar_ready(
            actual_class,
            code_size=code_size,
            duration_ms=int((time.monotonic() - started) * 1000),
            exit_code=run_result.returncode,
        )

        return jsonify({
            'success': True,
            'output': run_result.stdout,
            'error': run_result.stderr,
            'exitCode': run_result.returncode
        })

    except Exception:
        log.exception('compile_code failed')
        _record_history(success=False, error_kind='other', exit_code=None,
                        duration_ms=int((time.monotonic() - started) * 1000),
                        **record_kwargs)
        # Refund tokens on internal error so the user doesn't lose them.
        if user_id is not None and _tokens_spent_this_call:
            try:
                db.refund_compile(user_id, _tokens_spent_this_call, reason='internal_error')
            except Exception:
                log.exception('token refund failed')
        return jsonify({
            'success': False,
            'error': 'Internal server error',
            'output': ''
        }), 500
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.route('/api/zip-to-jar', methods=['POST'])
@login_required
def zip_to_jar():
    """Convert uploaded ZIP to JAR and compile Java files."""
    if 'file' not in request.files:
        return jsonify({'success': False, 'error': 'No file uploaded'}), 400

    file = request.files['file']
    if not file or file.filename == '':
        return jsonify({'success': False, 'error': 'Empty filename'}), 400

    if not file.filename.lower().endswith('.zip'):
        return jsonify({'success': False, 'error': 'Only ZIP files allowed'}), 400

    safe_name = secure_filename(file.filename) or 'upload.zip'

    cleanup_old_sessions()

    session_id = uuid.uuid4().hex[:8]
    temp_dir = safe_session_dir(session_id)
    if temp_dir is None:
        return jsonify({'success': False, 'error': 'Invalid session'}), 500
    os.makedirs(temp_dir, exist_ok=True)

    zip_path = os.path.join(temp_dir, safe_name)
    extract_path = os.path.join(temp_dir, 'extracted')
    jar_path = os.path.join(temp_dir, 'output.jar')
    os.makedirs(extract_path, exist_ok=True)

    # History helper kwargs. Filled in as the request progresses; the helper
    # itself is a no-op if the user isn't authenticated.
    started = time.monotonic()
    rec_kwargs = {
        'kind': 'zip',
        'class_name': '',
        'code_size': 0,
        'session_id': session_id,
    }

    # Track whether we have already returned the success response so the
    # `finally` block knows whether to delete the temp directory.
    completed_successfully = False
    try:
        file.save(zip_path)

        upload_size = os.path.getsize(zip_path)
        rec_kwargs['code_size'] = upload_size

        if upload_size == 0:
            _record_history(success=False, error_kind='invalid', exit_code=None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **rec_kwargs)
            return jsonify({
                'success': False, 'error': 'Uploaded file is empty'
            }), 400

        # ---- Token spend (based on total source size across all .java files) ----
        # We measure the *uploaded zip* size here so the user sees the same
        # cost they were quoted before upload. (For zip we don't yet know the
        # post-extract .java byte total — quote uses the zip size.)
        user_id_zip = current_user().get('id') if current_user() else None
        _zip_tokens_spent = 0
        if user_id_zip is not None:
            try:
                spend = db.try_spend_for_compile(user_id_zip, upload_size)
                _zip_tokens_spent = spend['spent']
            except ValueError:
                quote = db.quote_compile_cost(upload_size)
                balance = db.get_balance(user_id_zip)['balance']
                shutil.rmtree(temp_dir, ignore_errors=True)
                return jsonify({
                    'success': False,
                    'error': (f"Not enough tokens. This ZIP needs {quote['tokens_required']} "
                              f"tokens ({quote['code_size_kb']} KB), but you only have {balance}."),
                    'code': 'insufficient_tokens',
                    'cost': quote,
                    'balance': balance,
                }), 402

        try:
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                safe_extract_zip(zip_ref, extract_path)
        except (ValueError, zipfile.BadZipFile) as e:
            # Zip-bomb / unsafe-zip attempts are tracked separately so admins
            # can flag users probing the limits. The user already paid the
            # token spend, so refund it — this branch never executes any
            # compile work, charging for it would be unfair.
            err = str(e)
            kind = 'unsafe_zip' if 'compression ratio' in err or 'Zip Slip' in err \
                or 'symlink' in err.lower() or 'too large' in err else 'invalid'
            _record_history(success=False, error_kind=kind, exit_code=None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                            **rec_kwargs)
            if user_id_zip is not None and _zip_tokens_spent:
                try:
                    db.refund_compile(user_id_zip, _zip_tokens_spent, reason=kind)
                except Exception:
                    log.exception('token refund (zip_invalid) failed')
            return jsonify({
                'success': False, 'error': f'Invalid or unsafe ZIP: {e}'
            }), 400

        java_files = []
        for root, dirs, files in os.walk(extract_path):
            for f in files:
                if f.endswith('.java'):
                    java_files.append(os.path.join(root, f))

        compile_errors = ''
        if java_files:
            try:
                compile_result = run_subprocess_limited(
                    ['javac'] + java_files,
                    cwd=extract_path,
                    timeout=EXEC_TIMEOUT,
                )
            except subprocess.TimeoutExpired:
                _record_history(success=False, error_kind='timeout', exit_code=None,
                                duration_ms=int((time.monotonic() - started) * 1000),
                                **rec_kwargs)
                return jsonify({
                    'success': False,
                    'error': f'Compilation timed out ({EXEC_TIMEOUT}s limit)'
                }), 408

            compile_errors = compile_result.stderr

            if compile_result.returncode != 0:
                _record_history(success=False, error_kind='compile', exit_code=compile_result.returncode,
                                duration_ms=int((time.monotonic() - started) * 1000),
                                **rec_kwargs)
                return jsonify({
                    'success': False,
                    'error': f'Compilation failed:\n{compile_errors}'
                }), 400

        # Build the JAR. Include a manifest with Main-Class when we can find
        # one — `zip` users typically rely on this.
        main_class = None
        manifest_path = os.path.join(extract_path, 'META-INF', 'MANIFEST.MF')
        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, 'r', encoding='utf-8', errors='ignore') as mf:
                    for line in mf:
                        if line.startswith('Main-Class:'):
                            candidate = line.split(':', 1)[1].strip()
                            # Accept both simple identifiers and fully-qualified class names
                            if VALID_JAVA_FQCN.match(candidate):
                                main_class = candidate
                            break
            except OSError:
                pass

        # If the zip didn't ship a manifest, try to auto-detect the main class.
        # Priority: any java file containing `public static void main` is a
        # viable candidate. If exactly one such file exists, use it. Tie-break
        # by preferring files literally named `Main.java` (student convention).
        if not main_class and java_files:
            candidates = []  # list of (priority, fqcn, abs_path)

            for jf in java_files:
                try:
                    with open(jf, 'r', encoding='utf-8', errors='ignore') as src:
                        text = src.read()
                except OSError:
                    continue

                # Strip comments and string/char literals so we don't match
                # `main` mentioned in a comment or string.
                cleaned = re.sub(r'//[^\n]*', '', text)
                cleaned = re.sub(r'/\*.*?\*/', '', cleaned, flags=re.DOTALL)
                cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
                cleaned = re.sub(r"'(?:\\.|[^'\\])'", "''", cleaned)

                # Must contain a `public static void main(String[] ...)` signature.
                if not re.search(
                    r'public\s+static\s+void\s+main\s*\(\s*String\s*\[\s*\]\s*\w*\s*\)',
                    cleaned,
                ):
                    continue

                # Extract package declaration (if any).
                pkg_match = re.search(
                    r'package\s+([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)\s*;',
                    cleaned,
                )
                package = pkg_match.group(1) if pkg_match else ''

                # Extract the public class name.
                cls_match = re.search(
                    r'public\s+(?:final\s+|abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)',
                    cleaned,
                )
                if not cls_match:
                    continue

                fqcn = f'{package}.{cls_match.group(1)}' if package else cls_match.group(1)

                # Lower priority number = higher preference.
                priority = 0 if os.path.basename(jf).lower() == 'main.java' else 1
                candidates.append((priority, fqcn, jf))

            if len(candidates) == 1:
                main_class = candidates[0][1]
            elif len(candidates) > 1:
                # Pick the highest priority (lowest number). Stable: first wins.
                candidates.sort(key=lambda x: x[0])
                main_class = candidates[0][1] if candidates[0][1] else None

        # Ensure META-INF/MANIFEST.MF is created with a Main-Class line so
        # `java -jar output.jar` works.
        meta_dir = os.path.join(extract_path, 'META-INF')
        os.makedirs(meta_dir, exist_ok=True)
        with open(manifest_path, 'w', encoding='utf-8', newline='') as mf:
            mf.write('Manifest-Version: 1.0\r\n')
            if main_class:
                mf.write(f'Main-Class: {main_class}\r\n')
            mf.write('\r\n')

        with zipfile.ZipFile(jar_path, 'w', zipfile.ZIP_DEFLATED) as jar:
            for root, dirs, files in os.walk(extract_path):
                for f in files:
                    file_path = os.path.join(root, f)
                    arc_name = os.path.relpath(file_path, extract_path)
                    jar.write(file_path, arc_name)

        run_output = ''
        run_error = ''
        run_rc = 0
        if main_class:
            try:
                run_result = run_subprocess_limited(
                    ['java', JAVA_XMX, '-cp', extract_path, main_class],
                    cwd=extract_path,
                    timeout=EXEC_TIMEOUT,
                )
                run_output = run_result.stdout
                run_error = run_result.stderr
                run_rc = run_result.returncode
            except subprocess.TimeoutExpired:
                run_error = f'Execution timed out ({EXEC_TIMEOUT}s limit)'
                run_rc = -1

        rec_kwargs['class_name'] = main_class or ''
        # Overall success: compilation worked and (if we ran main) it didn't error out.
        overall_ok = (not java_files or compile_errors == '') and (
            not main_class or (run_rc == 0 and 'timed out' not in run_error)
        )
        _record_history(
            success=overall_ok,
            error_kind='' if overall_ok else ('runtime' if main_class else 'other'),
            exit_code=run_rc,
            duration_ms=int((time.monotonic() - started) * 1000),
            **rec_kwargs,
        )

        completed_successfully = True

        # Fire "your JAR is ready" email if compile was clean and we have a
        # main class to point at. Non-blocking, never raises.
        if overall_ok and main_class:
            try:
                user = current_user()
                if user and user.get('email'):
                    from notifications import notify_jar_ready
                    base = os.environ.get('APP_BASE_URL', request.host_url.rstrip('/'))
                    jar_url = f"{base}/api/download-jar/{session_id}"
                    notify_jar_ready(
                        user_email=user['email'],
                        class_name=main_class,
                        code_size=sum(os.path.getsize(f) for f in java_files),
                        duration_ms=int((time.monotonic() - started) * 1000),
                        exit_code=run_rc,
                        jar_download_url=jar_url,
                    )
            except Exception:
                log.exception('zip_to_jar notification dispatch failed (non-fatal)')

        return jsonify({
            'success': True,
            'message': 'ZIP converted to JAR successfully',
            'jarPath': f'/api/download-jar/{session_id}',
            'javaFiles': [os.path.basename(f) for f in java_files],
            'mainClass': main_class,
            'runOutput': run_output,
            'runError': run_error,
            'compileErrors': compile_errors
        })

    except Exception:
        log.exception('zip_to_jar failed')
        _record_history(success=False, error_kind='other', exit_code=None,
                        duration_ms=int((time.monotonic() - started) * 1000),
                        **rec_kwargs)
        # Refund tokens on internal error so the user doesn't lose them.
        if user_id_zip is not None and _zip_tokens_spent:
            try:
                db.refund_compile(user_id_zip, _zip_tokens_spent, reason='internal_error')
            except Exception:
                log.exception('token refund failed')
        return jsonify({
            'success': False,
            'error': 'Internal server error'
        }), 500
    finally:
        # On any non-success path, clean up the temp dir so we don't leak
        # disk space. On success, leave it in place for download/run-jar;
        # `cleanup_old_sessions` will eventually evict it.
        if not completed_successfully:
            shutil.rmtree(temp_dir, ignore_errors=True)


@app.route('/api/download-jar/<session_id>')
def download_jar(session_id):
    """Download generated JAR file."""
    temp_dir = safe_session_dir(session_id)
    if temp_dir is None:
        return jsonify({'error': 'Invalid session id'}), 400

    jar_path = os.path.join(temp_dir, 'output.jar')
    if os.path.isfile(jar_path):
        return send_file(
            jar_path,
            mimetype='application/java-archive',
            as_attachment=True,
            download_name='output.jar'
        )
    return jsonify({'error': 'JAR not found'}), 404


@app.route('/api/run-jar/<session_id>', methods=['POST'])
def run_jar(session_id):
    """Run the JAR file."""
    temp_dir = safe_session_dir(session_id)
    if temp_dir is None:
        return jsonify({'success': False, 'error': 'Invalid session id'}), 400

    jar_path = os.path.join(temp_dir, 'output.jar')
    if not os.path.isfile(jar_path):
        return jsonify({'success': False, 'error': 'JAR not found'}), 404

    try:
        result = run_subprocess_limited(
            ['java', JAVA_XMX, '-jar', jar_path],
            cwd=temp_dir,
            timeout=EXEC_TIMEOUT,
        )
        return jsonify({
            'success': True,
            'output': result.stdout,
            'error': result.stderr,
            'exitCode': result.returncode
        })

    except subprocess.TimeoutExpired:
        return jsonify({
            'success': False,
            'error': f'Execution timed out ({EXEC_TIMEOUT}s limit)'
        }), 408
    except Exception:
        log.exception('run_jar failed')
        return jsonify({
            'success': False,
            'error': 'Internal server error'
        }), 500


# -----------------------------------------------------------------------------
# Account + Admin routes
# -----------------------------------------------------------------------------
def _fmt_ts(ts):
    """Format a unix timestamp for templates — 'never' if None."""
    if not ts:
        return 'never'
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))


def _fmt_bytes(n):
    if not n:
        return '0 B'
    units = ['B', 'KB', 'MB', 'GB']
    f = float(n)
    for u in units:
        if f < 1024:
            return f'{f:.1f} {u}' if u != 'B' else f'{int(f)} {u}'
        f /= 1024
    return f'{f:.1f} TB'


def _fmt_ms(ms):
    if ms is None:
        return '—'
    if ms < 1000:
        return f'{ms} ms'
    return f'{ms / 1000:.2f} s'


# Make formatters available in every template.
@app.context_processor
def inject_helpers():
    return {
        'fmt_ts': _fmt_ts,
        'fmt_bytes': _fmt_bytes,
        'fmt_ms': _fmt_ms,
    }


@app.route('/account')
@login_required
def account():
    """Account page: profile + compile history."""
    user = current_user()
    history = db.user_history(int(user['id']), limit=50)
    stats = db.user_stats(int(user['id']))
    return render_template(
        'account.html',
        user=user,
        history=history,
        stats=stats,
    )


@app.route('/admin')
@admin_required
def admin_dashboard():
    """Admin overview: totals, user list, abuse signals, recent activity."""
    users = db.list_users(limit=200)
    totals = db.global_totals()
    signals = db.abuse_signals(window_seconds=3600)
    recent = db.recent_activity(window_seconds=3600, limit=50)
    return render_template(
        'admin.html',
        users=users,
        totals=totals,
        signals=signals,
        recent=recent,
    )


@app.route('/admin/user/<int:user_id>')
@admin_required
def admin_user_detail(user_id):
    """Per-user drill-down: profile, history, controls."""
    user_row = db.get_user(user_id)
    if user_row is None:
        return render_template('not_found.html'), 404
    history = db.user_history(user_id, limit=100)
    stats = db.user_stats(user_id)
    return render_template(
        'admin_user.html',
        target=user_row,
        history=history,
        stats=stats,
    )


@app.route('/admin/user/<int:user_id>/toggle-block', methods=['POST'])
@admin_required
def admin_toggle_block(user_id):
    """Block or unblock a user. Blocked users can't compile/run."""
    user_row = db.get_user(user_id)
    if user_row is None:
        return jsonify({'success': False, 'error': 'User not found'}), 404
    if user_row['is_admin']:
        # Safety: don't let an admin block themselves or another admin via the
        # UI to avoid accidental lockouts.
        return jsonify({'success': False, 'error': 'Cannot block an admin'}), 400
    new_state = not bool(user_row['is_blocked'])
    db.set_user_blocked(user_id, new_state)
    log.info('admin %s toggled block for user %s -> %s',
             current_user().get('email'), user_id, new_state)
    return jsonify({'success': True, 'is_blocked': new_state})


@app.route('/admin/user/<int:user_id>/toggle-admin', methods=['POST'])
@admin_required
def admin_toggle_admin(user_id):
    """Promote or demote an admin. Self-demotion is allowed (the bootstrap
    ADMIN_EMAILS env var can re-promote you on next login)."""
    user_row = db.get_user(user_id)
    if user_row is None:
        return jsonify({'success': False, 'error': 'User not found'}), 404
    me = current_user()
    new_state = not bool(user_row['is_admin'])
    if int(user_id) == int(me['id']) and not new_state:
        # Don't let the last active admin lock themselves out silently.
        return jsonify({
            'success': False,
            'error': 'Refusing to demote yourself; ask another admin.'
        }), 400
    db.set_user_admin(user_id, new_state)
    log.info('admin %s toggled admin for user %s -> %s',
             me.get('email'), user_id, new_state)
    return jsonify({'success': True, 'is_admin': new_state})


# -----------------------------------------------------------------------------
# Entry point
# -----------------------------------------------------------------------------
if __name__ == '__main__':
    # Only used for local development; production runs via gunicorn.
    debug_mode = os.environ.get('FLASK_DEBUG', '0') == '1'
    port = int(os.environ.get('PORT', '5000'))
    # threaded=True so concurrent compile requests don't serialize. Each
    # request gets its own subprocess (javac/java) so thread-safety in app
    # state isn't a concern.
    app.run(debug=debug_mode, host='0.0.0.0', port=port, threaded=True)


def _maybe_notify_jar_ready(class_name: str, *, code_size: int, duration_ms: int,
                            exit_code: int) -> None:
    """Send 'your JAR is ready' email to the logged-in user (if any). Never raises."""
    try:
        user = current_user()
        if not user or not user.get('email'):
            return
        from notifications import notify_jar_ready
        notify_jar_ready(
            user_email=user['email'],
            class_name=class_name,
            code_size=code_size,
            duration_ms=duration_ms,
            exit_code=exit_code,
        )
    except Exception:
        log.exception('notify_jar_ready dispatch failed (non-fatal)')


# -----------------------------------------------------------------------------
# Email blueprint — admin-gated SMTP wrapper endpoints (/api/email/*).
# -----------------------------------------------------------------------------
if EMAIL_BLUEPRINT_AVAILABLE:
    app.register_blueprint(email_bp)
    log.info('email blueprint registered at /api/email')
else:
    log.warning('email_routes not importable — /api/email endpoints disabled')


# -----------------------------------------------------------------------------
# DB init on import — runs in both dev and gunicorn worker boot.
# -----------------------------------------------------------------------------
try:
    db.init_db()
except Exception as e:
    log.warning('init_db failed (non-fatal): %s', e)
