"""SQLite layer for users + compile history + admin metrics.

Why SQLite: zero-config, single file, plenty fast for this app's traffic.
The schema is intentionally narrow — we only persist what's needed for the
account page, history view, and abuse monitoring on /admin.
"""
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Optional, Iterable

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("APP_DB_PATH", os.path.join(BASE_DIR, "app.db"))

# Allow tests / ephemeral environments to override.
if DB_PATH != ":memory:":
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)

# Serialize writes; SQLite handles concurrent reads fine but writes from
# threads need a lock. We use one connection per request via get_conn().
_write_lock = threading.Lock()


# ---------- connection helpers ----------

def get_conn() -> sqlite3.Connection:
    """Return a connection with row_factory=Row and FK enabled.

    Flask is multi-threaded; we use check_same_thread=False and serialize
    writes through _write_lock. Reads are still safe under SQLite's WAL mode.
    """
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def write_conn():
    """Acquire the write lock + a connection inside a transaction."""
    with _write_lock:
        conn = get_conn()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


# ---------- schema ----------

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    provider        TEXT    NOT NULL,           -- 'google' | 'discord' | 'dev'
    provider_sub    TEXT    NOT NULL,           -- provider's stable user id
    email           TEXT    NOT NULL DEFAULT '',
    name            TEXT    NOT NULL DEFAULT '',
    picture         TEXT    NOT NULL DEFAULT '',
    is_admin        INTEGER NOT NULL DEFAULT 0, -- 0/1
    is_blocked      INTEGER NOT NULL DEFAULT 0, -- 0/1; admins can flip
    created_at      REAL    NOT NULL,
    last_seen_at    REAL    NOT NULL,
    UNIQUE(provider, provider_sub)
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_last_seen ON users(last_seen_at);

CREATE TABLE IF NOT EXISTS compile_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL,
    kind            TEXT    NOT NULL,           -- 'snippet' | 'zip'
    class_name      TEXT    NOT NULL DEFAULT '',
    success         INTEGER NOT NULL,           -- 0/1
    exit_code       INTEGER,
    error_kind      TEXT    NOT NULL DEFAULT '',-- 'compile' | 'runtime' | 'timeout' | 'unsafe_zip' | 'invalid' | 'other'
    code_size       INTEGER NOT NULL DEFAULT 0, -- bytes of source the user submitted
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    session_id      TEXT    NOT NULL DEFAULT '',-- for zip downloads
    created_at      REAL    NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_history_user ON compile_history(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_history_created ON compile_history(created_at DESC);

CREATE TABLE IF NOT EXISTS user_notification_prefs (
    user_id     INTEGER NOT NULL,
    pref_key    TEXT    NOT NULL,           -- e.g. 'jar_ready'
    pref_value  INTEGER NOT NULL,           -- 0/1
    updated_at  REAL    NOT NULL,
    PRIMARY KEY (user_id, pref_key),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- ----------------------------------------------------------------------------
-- Token system: ad-watching earns tokens; compilation spends them based on
-- the size of the submitted source file. Balance is denormalised into
-- token_balance (one row per user) for O(1) reads; token_transactions keeps
-- the full audit trail (every earn / spend).
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS token_balance (
    user_id        INTEGER PRIMARY KEY,
    balance        INTEGER NOT NULL DEFAULT 0,
    lifetime_earned INTEGER NOT NULL DEFAULT 0,
    lifetime_spent  INTEGER NOT NULL DEFAULT 0,
    updated_at     REAL    NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS token_transactions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL,
    delta        INTEGER NOT NULL,         -- positive = earn, negative = spend
    reason       TEXT    NOT NULL,         -- 'ad_watch' | 'compile' | 'admin_grant' | 'signup_bonus'
    cost_code_size INTEGER NOT NULL DEFAULT 0,  -- bytes (for compile spends)
    ad_id        TEXT    NOT NULL DEFAULT '',   -- mock ad id (for earns)
    balance_after INTEGER NOT NULL,         -- snapshot after this txn
    meta         TEXT    NOT NULL DEFAULT '',   -- JSON blob for extra context
    created_at   REAL    NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_txn_user ON token_transactions(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_txn_reason ON token_transactions(reason, created_at DESC);

-- ----------------------------------------------------------------------------
-- Daily reward: one ad-watched claim per ~24h per user, with streak tracking.
-- ----------------------------------------------------------------------------
-- Two-phase flow to enforce the "must watch an ad" rule:
--   1. POST /api/tokens/daily-reward/start   -> creates a pending row, marks
--      that the user has *started* the reward flow, returns a session_token.
--   2. (Ad plays in browser for N seconds)
--   3. POST /api/tokens/daily-reward/claim  -> verifies the session is old
--      enough (DAILY_REWARD_AD_MIN_SECONDS), credits the bonus, and updates
--      the streak. Without step 3 the user gets no tokens — so closing the
--      tab / skipping the ad means they have to start over tomorrow.

CREATE TABLE IF NOT EXISTS daily_reward (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL,
    session_token     TEXT    NOT NULL,         -- random per-attempt token
    ad_started_at     REAL    NOT NULL,         -- when /start was called
    ad_completed_at   REAL    NOT NULL DEFAULT 0, -- when /claim verified
    reward_amount     INTEGER NOT NULL DEFAULT 0, -- 0 until claimed; else DAILY_REWARD_AMOUNT
    streak_day        INTEGER NOT NULL DEFAULT 0, -- consecutive-day count
    claimed           INTEGER NOT NULL DEFAULT 0, -- 0/1
    client_adblock_detected INTEGER NOT NULL DEFAULT 0, -- snapshot at start
    created_at        REAL    NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_daily_session ON daily_reward(session_token);
CREATE INDEX IF NOT EXISTS idx_daily_user ON daily_reward(user_id, ad_started_at DESC);
"""


def init_db() -> None:
    """Create tables if missing. Safe to call on every startup."""
    with write_conn() as conn:
        conn.executescript(SCHEMA)


# ---------- user upsert ----------

def _admin_emails() -> set[str]:
    raw = os.environ.get("ADMIN_EMAILS", "")
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


def upsert_user(
    *,
    provider: str,
    provider_sub: str,
    email: str,
    name: str,
    picture: str,
) -> int:
    """Insert or update a user record keyed by (provider, provider_sub).

    Returns the user's id. Promotes to admin on first login if the email
    matches ADMIN_EMAILS.
    """
    now = time.time()
    admin_set = _admin_emails()
    is_admin = 1 if (email or "").lower() in admin_set else 0

    with write_conn() as conn:
        row = conn.execute(
            "SELECT id, is_admin FROM users WHERE provider=? AND provider_sub=?",
            (provider, provider_sub),
        ).fetchone()

        if row is None:
            cur = conn.execute(
                """
                INSERT INTO users(provider, provider_sub, email, name, picture,
                                  is_admin, is_blocked, created_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (provider, provider_sub, email, name, picture, is_admin, now, now),
            )
            return int(cur.lastrowid)

        # Existing user: refresh profile, bump last_seen, promote admin if email
        # matches ADMIN_EMAILS now (handles the case where the env var was set
        # after the user first logged in).
        promote = 1 if (not row["is_admin"] and is_admin) else row["is_admin"]
        conn.execute(
            """
            UPDATE users
               SET email=?, name=?, picture=?, last_seen_at=?, is_admin=?
             WHERE id=?
            """,
            (email, name, picture, now, promote, row["id"]),
        )
        return int(row["id"])


def touch_last_seen(user_id: int) -> None:
    """Cheap heartbeat — call on every authenticated request."""
    with write_conn() as conn:
        conn.execute(
            "UPDATE users SET last_seen_at=? WHERE id=?",
            (time.time(), user_id),
        )


def get_user(user_id: int) -> Optional[sqlite3.Row]:
    with get_conn() as conn:
        return conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def get_user_by_identity(provider: str, provider_sub: str) -> Optional[sqlite3.Row]:
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE provider=? AND provider_sub=?",
            (provider, provider_sub),
        ).fetchone()


# ---------- compile history ----------

def record_compile(
    *,
    user_id: int,
    kind: str,
    class_name: str,
    success: bool,
    exit_code: Optional[int],
    error_kind: str,
    code_size: int,
    duration_ms: int,
    session_id: str = "",
) -> int:
    now = time.time()
    with write_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO compile_history(user_id, kind, class_name, success, exit_code,
                                        error_kind, code_size, duration_ms,
                                        session_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, kind, class_name, 1 if success else 0, exit_code,
             error_kind, code_size, duration_ms, session_id, now),
        )
        return int(cur.lastrowid)


def user_history(user_id: int, limit: int = 50) -> list[sqlite3.Row]:
    with get_conn() as conn:
        return list(conn.execute(
            """
            SELECT * FROM compile_history
             WHERE user_id=?
             ORDER BY created_at DESC
             LIMIT ?
            """,
            (user_id, limit),
        ))


def user_stats(user_id: int) -> dict:
    """Aggregate stats for one user — used by account page and admin user view."""
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*)                                                AS total,
                SUM(success)                                            AS successes,
                SUM(CASE WHEN success=0 THEN 1 ELSE 0 END)              AS failures,
                SUM(CASE WHEN error_kind='timeout' THEN 1 ELSE 0 END)   AS timeouts,
                SUM(CASE WHEN error_kind='unsafe_zip' THEN 1 ELSE 0 END)AS zip_abuses,
                MAX(created_at)                                         AS last_at,
                COALESCE(SUM(code_size), 0)                             AS total_bytes
              FROM compile_history
             WHERE user_id=?
            """,
            (user_id,),
        ).fetchone()
        first = conn.execute(
            "SELECT MIN(created_at) AS t FROM compile_history WHERE user_id=?",
            (user_id,),
        ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "successes": int(row["successes"] or 0),
            "failures": int(row["failures"] or 0),
            "timeouts": int(row["timeouts"] or 0),
            "zip_abuses": int(row["zip_abuses"] or 0),
            "last_at": row["last_at"],
            "first_at": first["t"] if first else None,
            "total_bytes": int(row["total_bytes"] or 0),
        }


# ---------- admin queries ----------

def list_users(limit: int = 200) -> list[sqlite3.Row]:
    """User list with compile counts. Sorted by most recent activity."""
    with get_conn() as conn:
        return list(conn.execute(
            """
            SELECT u.*,
                   COALESCE(s.total, 0)    AS compiles_total,
                   COALESCE(s.successes,0) AS compiles_success,
                   COALESCE(s.failures,0)  AS compiles_failure,
                   COALESCE(s.timeouts,0)  AS compiles_timeout
              FROM users u
         LEFT JOIN (
                SELECT user_id,
                       COUNT(*) AS total,
                       SUM(success) AS successes,
                       SUM(CASE WHEN success=0 THEN 1 ELSE 0 END) AS failures,
                       SUM(CASE WHEN error_kind='timeout' THEN 1 ELSE 0 END) AS timeouts
                  FROM compile_history
              GROUP BY user_id
               ) s ON s.user_id = u.id
             ORDER BY u.last_seen_at DESC
             LIMIT ?
            """,
            (limit,),
        ))


def set_user_blocked(user_id: int, blocked: bool) -> None:
    with write_conn() as conn:
        conn.execute(
            "UPDATE users SET is_blocked=? WHERE id=?",
            (1 if blocked else 0, user_id),
        )


def set_user_admin(user_id: int, is_admin: bool) -> None:
    with write_conn() as conn:
        conn.execute(
            "UPDATE users SET is_admin=? WHERE id=?",
            (1 if is_admin else 0, user_id),
        )


def recent_activity(window_seconds: int = 3600, limit: int = 100) -> list[sqlite3.Row]:
    """Most recent compile events across all users (for abuse monitoring feed)."""
    cutoff = time.time() - window_seconds
    with get_conn() as conn:
        return list(conn.execute(
            """
            SELECT h.*, u.email AS user_email, u.name AS user_name, u.provider AS user_provider
              FROM compile_history h
              JOIN users u ON u.id = h.user_id
             WHERE h.created_at >= ?
             ORDER BY h.created_at DESC
             LIMIT ?
            """,
            (cutoff, limit),
        ))


def abuse_signals(window_seconds: int = 3600) -> list[dict]:
    """Per-user rolling-window signals that might indicate abuse.

    Heuristics:
      - many compiles in a short window
      - high failure rate (compiles that never succeed)
      - many timeouts (likely DoS via long-running programs)
      - repeated unsafe_zip attempts (zip-bomb probing)
      - large cumulative code_size (source-grep / extraction abuse)

    Each signal is returned as a dict so the admin UI can render pills.
    """
    cutoff = time.time() - window_seconds
    with get_conn() as conn:
        rows = list(conn.execute(
            """
            SELECT u.id AS user_id,
                   u.email, u.name, u.provider, u.is_admin,
                   COUNT(*) AS n,
                   SUM(h.success) AS ok,
                   SUM(CASE WHEN h.success=0 THEN 1 ELSE 0 END) AS bad,
                   SUM(CASE WHEN h.error_kind='timeout' THEN 1 ELSE 0 END) AS timeouts,
                   SUM(CASE WHEN h.error_kind='unsafe_zip' THEN 1 ELSE 0 END) AS unsafe_zips,
                   COALESCE(SUM(h.code_size), 0) AS bytes_in
              FROM users u
              JOIN compile_history h ON h.user_id = u.id
             WHERE h.created_at >= ?
          GROUP BY u.id
            HAVING n >= 3
            """,
            (cutoff,),
        ))

    signals: list[dict] = []
    for r in rows:
        n = int(r["n"])
        bad = int(r["bad"] or 0)
        timeouts = int(r["timeouts"] or 0)
        unsafe = int(r["unsafe_zips"] or 0)
        bytes_in = int(r["bytes_in"] or 0)
        fail_rate = bad / n if n else 0.0

        reasons: list[str] = []
        if n >= 30:
            reasons.append(f"{n} compiles in last {window_seconds // 60 or 1}m")
        elif n >= 15:
            reasons.append(f"{n} compiles in window")
        if fail_rate >= 0.9 and n >= 5:
            reasons.append(f"{int(fail_rate * 100)}% failure rate")
        if timeouts >= 3:
            reasons.append(f"{timeouts} timeouts")
        if unsafe >= 1:
            reasons.append(f"{unsafe} unsafe-zip attempt(s)")
        if bytes_in >= 5_000_000:
            reasons.append(f"{bytes_in // 1024} KB submitted")

        if reasons:
            signals.append({
                "user_id": int(r["user_id"]),
                "email": r["email"],
                "name": r["name"],
                "provider": r["provider"],
                "is_admin": int(r["is_admin"]),
                "compiles": n,
                "failures": bad,
                "timeouts": timeouts,
                "unsafe_zips": unsafe,
                "bytes_in": bytes_in,
                "reasons": reasons,
                "severity": "high" if len(reasons) >= 2 or timeouts >= 5 or unsafe >= 1 else "medium",
            })

    # Sort: most-severe first.
    severity_rank = {"high": 2, "medium": 1}
    signals.sort(key=lambda s: (-severity_rank.get(s["severity"], 0), -s["compiles"]))
    return signals


def get_user_notification_pref(email: str, pref_key: str) -> Optional[bool]:
    """Look up a notification pref by user email + key. Returns True/False or None if unset."""
    try:
        with get_conn() as conn:
            row = conn.execute(
                """SELECT p.pref_value
                   FROM user_notification_prefs p
                   JOIN users u ON u.id = p.user_id
                   WHERE u.email = ? AND p.pref_key = ?""",
                (email, pref_key),
            ).fetchone()
        if row is None:
            return None
        return bool(row["pref_value"])
    except Exception:
        log.exception("get_user_notification_pref failed for %s/%s", email, pref_key)
        return None


def set_user_notification_pref(email: str, pref_key: str, value: bool) -> bool:
    """Set a notification pref. Returns True on success."""
    try:
        with write_conn() as conn:
            user = conn.execute(
                "SELECT id FROM users WHERE email = ?", (email,)
            ).fetchone()
            if user is None:
                return False
            conn.execute(
                """INSERT INTO user_notification_prefs (user_id, pref_key, pref_value, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(user_id, pref_key) DO UPDATE
                     SET pref_value = excluded.pref_value,
                         updated_at = excluded.updated_at""",
                (user["id"], pref_key, 1 if value else 0, time.time()),
            )
        return True
    except Exception:
        log.exception("set_user_notification_pref failed for %s/%s", email, pref_key)
        return False


def global_totals() -> dict:
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM users)                                            AS users,
                (SELECT COUNT(*) FROM compile_history)                                  AS compiles,
                (SELECT COUNT(*) FROM compile_history WHERE success=1)                  AS successes,
                (SELECT COUNT(*) FROM compile_history WHERE error_kind='timeout')       AS timeouts,
                (SELECT COUNT(*) FROM compile_history WHERE error_kind='unsafe_zip')    AS zip_abuses
            """
        ).fetchone()
        return {k: int(row[k] or 0) for k in row.keys()}

# ============================================================================
# Token system: earn (ads) / spend (compile) / balance
# ============================================================================
#
# Cost model (single source of truth):
#   tokens_required = ceil(code_size_bytes / 1024)
# That is, 1 token per KB of submitted source. File size is the only variable —
# no separate "complexity" or "duration" pricing, so the user sees exactly what
# they pay before they hit Compile.
#
# All mutations go through write_conn() so they share the app's write lock and
# roll back together on error. balance_after is recorded on every row for the
# account history view.

import math
import json as _json


# ---------- pricing ----------

TOKENS_PER_KB = 1                  # 1 token per KB
MIN_TOKENS_PER_COMPILE = 1         # even a 1-byte file costs at least 1
AD_REWARD_TOKENS = 10              # one full ad view = 10 tokens
AD_COOLDOWN_SECONDS = 30           # minimum seconds between ad rewards per user
SIGNUP_BONUS_TOKENS = 5            # welcome bonus for first-time users


def tokens_required_for_size(code_size_bytes: int) -> int:
    """Dynamic token cost based on submitted source size.

    Formula: ceil(bytes / 1024) clipped at >= MIN_TOKENS_PER_COMPILE.
    A 500-byte file -> 1 token. A 4 KB file -> 4 tokens. 10 KB -> 10 tokens.
    """
    if code_size_bytes <= 0:
        return MIN_TOKENS_PER_COMPILE
    kb = code_size_bytes / 1024.0
    return max(MIN_TOKENS_PER_COMPILE, math.ceil(kb))


def quote_compile_cost(code_size_bytes: int) -> dict:
    """Return a dict the frontend can show *before* the user clicks Compile."""
    cost = tokens_required_for_size(code_size_bytes)
    return {
        "code_size_bytes": int(code_size_bytes),
        "code_size_kb": round(code_size_bytes / 1024.0, 2),
        "tokens_required": int(cost),
        "formula": f"ceil({code_size_bytes} / 1024) = {cost} tokens",
    }


# ---------- balance read ----------

def get_balance(user_id: int) -> dict:
    """Return balance + lifetime stats. Auto-creates a row at 0 if missing."""
    ensure_balance_row(user_id)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT balance, lifetime_earned, lifetime_spent, updated_at "
            "FROM token_balance WHERE user_id=?",
            (user_id,),
        ).fetchone()
        return {
            "balance": int(row["balance"]),
            "lifetime_earned": int(row["lifetime_earned"]),
            "lifetime_spent": int(row["lifetime_spent"]),
            "updated_at": float(row["updated_at"]),
        }


def ensure_balance_row(user_id: int) -> None:
    """Idempotent: insert a 0-balance row if the user doesn't have one yet."""
    with write_conn() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO token_balance"
            "(user_id, balance, lifetime_earned, lifetime_spent, updated_at) "
            "VALUES (?, 0, 0, 0, ?)",
            (user_id, time.time()),
        )


def grant_signup_bonus_if_first(user_id: int) -> int:
    """Give SIGNUP_BONUS_TOKENS on the user's very first balance read.
    Returns the amount actually credited (0 if already granted)."""
    ensure_balance_row(user_id)
    with write_conn() as conn:
        row = conn.execute(
            "SELECT balance, lifetime_earned FROM token_balance WHERE user_id=?",
            (user_id,),
        ).fetchone()
        # If they already have any lifetime_earned, the bonus was already given.
        if row["lifetime_earned"] > 0:
            return 0
        new_balance = row["balance"] + SIGNUP_BONUS_TOKENS
        conn.execute(
            "UPDATE token_balance SET balance=?, lifetime_earned=?, updated_at=? "
            "WHERE user_id=?",
            (new_balance, SIGNUP_BONUS_TOKENS, time.time(), user_id),
        )
        conn.execute(
            """
            INSERT INTO token_transactions
              (user_id, delta, reason, cost_code_size, ad_id, balance_after, meta, created_at)
            VALUES (?, ?, 'signup_bonus', 0, '', ?, '{}', ?)
            """,
            (user_id, SIGNUP_BONUS_TOKENS, new_balance, time.time()),
        )
        return SIGNUP_BONUS_TOKENS


# ---------- ad cooldown (anti-fraud) ----------

def seconds_since_last_ad(user_id: int) -> float:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT created_at FROM token_transactions "
            "WHERE user_id=? AND reason='ad_watch' "
            "ORDER BY created_at DESC LIMIT 1",
            (user_id,),
        ).fetchone()
    if row is None:
        return float("inf")
    return time.time() - float(row["created_at"])


# ---------- earn (ad watched) ----------

def credit_ad_reward(user_id: int, ad_id: str) -> dict:
    """Credit AD_REWARD_TOKENS for completing an ad. Enforces cooldown.

    Raises ValueError("cooldown") if the user watched too recently.
    """
    since = seconds_since_last_ad(user_id)
    if since < AD_COOLDOWN_SECONDS:
        wait = int(AD_COOLDOWN_SECONDS - since) + 1
        raise ValueError(f"cooldown:{wait}")
    ensure_balance_row(user_id)
    now = time.time()
    with write_conn() as conn:
        row = conn.execute(
            "SELECT balance FROM token_balance WHERE user_id=?",
            (user_id,),
        ).fetchone()
        new_balance = int(row["balance"]) + AD_REWARD_TOKENS
        conn.execute(
            "UPDATE token_balance SET balance=?, lifetime_earned=lifetime_earned+?, "
            "updated_at=? WHERE user_id=?",
            (new_balance, AD_REWARD_TOKENS, now, user_id),
        )
        conn.execute(
            """
            INSERT INTO token_transactions
              (user_id, delta, reason, cost_code_size, ad_id, balance_after, meta, created_at)
            VALUES (?, ?, 'ad_watch', 0, ?, ?, '{}', ?)
            """,
            (user_id, AD_REWARD_TOKENS, ad_id, new_balance, now),
        )
    return {
        "credited": AD_REWARD_TOKENS,
        "balance": new_balance,
        "ad_id": ad_id,
    }


# ---------- spend (compile) ----------

def try_spend_for_compile(user_id: int, code_size_bytes: int) -> dict:
    """Atomically deduct tokens if the user has enough. Returns the new balance
    plus the cost. Raises ValueError("insufficient") if balance < cost."""
    cost = tokens_required_for_size(code_size_bytes)
    ensure_balance_row(user_id)
    now = time.time()
    with write_conn() as conn:
        row = conn.execute(
            "SELECT balance FROM token_balance WHERE user_id=?",
            (user_id,),
        ).fetchone()
        current = int(row["balance"])
        if current < cost:
            raise ValueError("insufficient")
        new_balance = current - cost
        conn.execute(
            "UPDATE token_balance SET balance=?, lifetime_spent=lifetime_spent+?, "
            "updated_at=? WHERE user_id=?",
            (new_balance, cost, now, user_id),
        )
        conn.execute(
            """
            INSERT INTO token_transactions
              (user_id, delta, reason, cost_code_size, ad_id, balance_after, meta, created_at)
            VALUES (?, ?, 'compile', ?, '', ?, '{}', ?)
            """,
            (user_id, -cost, int(code_size_bytes), new_balance, now),
        )
    return {"spent": cost, "balance": new_balance}


def refund_compile(user_id: int, amount: int, reason: str = "compile_failed") -> None:
    """Give tokens back if the compile failed after the spend."""
    if amount <= 0:
        return
    ensure_balance_row(user_id)
    now = time.time()
    with write_conn() as conn:
        row = conn.execute(
            "SELECT balance FROM token_balance WHERE user_id=?",
            (user_id,),
        ).fetchone()
        new_balance = int(row["balance"]) + amount
        conn.execute(
            "UPDATE token_balance SET balance=balance+?, lifetime_spent=MAX(0, lifetime_spent-?), "
            "updated_at=? WHERE user_id=?",
            (amount, amount, now, user_id),
        )
        conn.execute(
            """
            INSERT INTO token_transactions
              (user_id, delta, reason, cost_code_size, ad_id, balance_after, meta, created_at)
            VALUES (?, ?, ?, 0, '', ?, '{}', ?)
            """,
            (user_id, amount, reason, new_balance, now),
        )


# ---------- admin grant ----------

def admin_grant(user_id: int, amount: int, note: str = "") -> dict:
    """Add (or subtract, if amount is negative) tokens for any reason."""
    ensure_balance_row(user_id)
    now = time.time()
    with write_conn() as conn:
        row = conn.execute(
            "SELECT balance FROM token_balance WHERE user_id=?",
            (user_id,),
        ).fetchone()
        new_balance = int(row["balance"]) + amount
        if new_balance < 0:
            new_balance = 0
        lifetime_delta_earned = max(0, amount)
        lifetime_delta_spent = max(0, -amount)
        conn.execute(
            "UPDATE token_balance SET balance=?, "
            "lifetime_earned=lifetime_earned+?, lifetime_spent=lifetime_spent+?, "
            "updated_at=? WHERE user_id=?",
            (new_balance, lifetime_delta_earned, lifetime_delta_spent, now, user_id),
        )
        conn.execute(
            """
            INSERT INTO token_transactions
              (user_id, delta, reason, cost_code_size, ad_id, balance_after, meta, created_at)
            VALUES (?, ?, 'admin_grant', 0, '', ?, ?, ?)
            """,
            (user_id, amount, new_balance, _json.dumps({"note": note}), now),
        )
    return {"balance": new_balance, "delta": amount}


# ---------- history ----------

def token_history(user_id: int, limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, delta, reason, cost_code_size, ad_id, balance_after, "
            "meta, created_at FROM token_transactions "
            "WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
            (user_id, int(limit)),
        ).fetchall()
    out = []
    for r in rows:
        out.append({
            "id": int(r["id"]),
            "delta": int(r["delta"]),
            "reason": r["reason"],
            "code_size_bytes": int(r["cost_code_size"]),
            "tokens_for_compile": tokens_required_for_size(int(r["cost_code_size"]))
                if r["reason"] == "compile" else 0,
            "ad_id": r["ad_id"],
            "balance_after": int(r["balance_after"]),
            "created_at": float(r["created_at"]),
        })
    return out


# ============================================================================
# Daily reward system
# ============================================================================
#
# Rule: at most one claim per ~24h per user. To claim, the user must:
#   (a) call /start (we record ad_started_at + a session_token)
#   (b) actually wait >= DAILY_REWARD_AD_MIN_SECONDS (proves an ad "played")
#   (c) call /claim, which verifies (b) and credits the bonus
#
# If the user closes the tab or refreshes between (a) and (c), they forfeit
# that attempt — no tokens. Tomorrow they get a fresh one.
#
# Streak: counts consecutive calendar days the user claimed. Missing a day
# resets to 1 on the next claim (we don't punish too hard).

import secrets as _secrets
from datetime import datetime, timezone

DAILY_REWARD_AMOUNT         = 20      # tokens per daily claim
DAILY_REWARD_AD_MIN_SECONDS = 15      # user must "watch" the ad for >=15s
DAILY_REWARD_COOLDOWN_HOURS = 20      # once claimed, next available in ~20h
                                    # (24h "calendar day" - 4h slack for timezones)
DAILY_REWARD_STREAK_RESET_HOURS = 48  # if last claim > 48h ago, streak resets to 1


def _now() -> float:
    return time.time()


def _day_key(ts: float) -> str:
    """Calendar-day key in UTC (YYYY-MM-DD). Used for streak math."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


# ---------- status (read-only) ----------

def daily_reward_status(user_id: int) -> dict:
    """What the dashboard needs to render the daily reward card."""
    now = _now()
    last = _last_claimed_row(user_id)
    can_claim, seconds_until_next, streak = _can_claim_now(user_id, now)

    pending = _pending_session(user_id)
    return {
        "available": can_claim,
        "seconds_until_next": seconds_until_next,
        "streak": int(streak),
        "reward_amount": DAILY_REWARD_AMOUNT,
        "ad_min_seconds": DAILY_REWARD_AD_MIN_SECONDS,
        "last_claimed_at": float(last["ad_completed_at"]) if last else None,
        "last_claimed_day": _day_key(last["ad_completed_at"]) if last else None,
        "pending": pending,
    }


def _last_claimed_row(user_id: int):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM daily_reward WHERE user_id=? AND claimed=1 "
            "ORDER BY ad_completed_at DESC LIMIT 1",
            (user_id,),
        ).fetchone()


def _pending_session(user_id: int):
    """Return the in-flight (not-yet-claimed) session, if any."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT session_token, ad_started_at, client_adblock_detected "
            "FROM daily_reward WHERE user_id=? AND claimed=0 "
            "ORDER BY ad_started_at DESC LIMIT 1",
            (user_id,),
        ).fetchone()
    if row is None:
        return None
    return {
        "session_token": row["session_token"],
        "ad_started_at": float(row["ad_started_at"]),
        "elapsed_seconds": _now() - float(row["ad_started_at"]),
        "client_adblock_detected": bool(row["client_adblock_detected"]),
    }


def _can_claim_now(user_id: int, now: float):
    """Returns (can_claim: bool, seconds_until_next: int, streak: int)."""
    last = _last_claimed_row(user_id)
    if last is None:
        # Never claimed -> available now. Streak will be 1 on first claim.
        return True, 0, 0
    last_ts = float(last["ad_completed_at"])
    cooldown_seconds = DAILY_REWARD_COOLDOWN_HOURS * 3600
    streak_reset_seconds = DAILY_REWARD_STREAK_RESET_HOURS * 3600

    elapsed = now - last_ts
    if elapsed >= streak_reset_seconds:
        # Missed too many days -> streak resets when they next claim.
        return True, 0, 0
    if elapsed < cooldown_seconds:
        return False, int(cooldown_seconds - elapsed), int(last["streak_day"])
    # Between cooldown and reset window -> available, streak preserved.
    return True, 0, int(last["streak_day"])


# ---------- /start ----------

def daily_reward_start(user_id: int, client_adblock_detected: bool) -> dict:
    """Begin a daily-reward session. Returns a session_token the client must
    echo back to /claim. Raises ValueError on errors:
        'already_claimed_today'  - already got today's reward
        'session_in_progress'    - there's a pending session still
    """
    now = _now()
    can_claim, wait, streak = _can_claim_now(user_id, now)
    if not can_claim:
        raise ValueError(f"already_claimed_today:{wait}")

    # If there's already a pending session, allow reusing it (e.g. page reload)
    # instead of starting a fresh one. Avoids spamming the table.
    existing = _pending_session(user_id)
    if existing is not None:
        # Don't let them reuse a 2-day-old stale session.
        if now - existing["ad_started_at"] < DAILY_REWARD_AD_MIN_SECONDS * 10:
            return {
                "session_token": existing["session_token"],
                "ad_started_at": existing["ad_started_at"],
                "ad_min_seconds": DAILY_REWARD_AD_MIN_SECONDS,
                "reused": True,
            }
        # Otherwise fall through and create a fresh one (mark old as expired).

    token = _secrets.token_urlsafe(24)
    with write_conn() as conn:
        # Expire any prior pending sessions for this user.
        conn.execute(
            "UPDATE daily_reward SET claimed=0, ad_completed_at=0 "
            "WHERE user_id=? AND claimed=0",
            (user_id,),
        )
        conn.execute(
            """
            INSERT INTO daily_reward
              (user_id, session_token, ad_started_at, reward_amount,
               streak_day, claimed, client_adblock_detected, created_at)
            VALUES (?, ?, ?, 0, 0, 0, ?, ?)
            """,
            (user_id, token, now, 1 if client_adblock_detected else 0, now),
        )
    return {
        "session_token": token,
        "ad_started_at": now,
        "ad_min_seconds": DAILY_REWARD_AD_MIN_SECONDS,
        "reused": False,
    }


# ---------- /claim ----------

def daily_reward_claim(
    user_id: int,
    session_token: str,
    client_adblock_detected: bool,
) -> dict:
    """Verify the ad played long enough and credit DAILY_REWARD_AMOUNT.

    Raises ValueError on:
        'no_session'             - unknown / forged token
        'too_fast'               - < DAILY_REWARD_AD_MIN_SECONDS elapsed
        'already_claimed'        - this session_token was already claimed
        'adblock_detected'       - blocker still active (server-side block)
    """
    now = _now()
    from datetime import timedelta
    with write_conn() as conn:
        row = conn.execute(
            "SELECT id, ad_started_at, claimed, client_adblock_detected "
            "FROM daily_reward WHERE user_id=? AND session_token=?",
            (user_id, session_token),
        ).fetchone()
        if row is None:
            raise ValueError("no_session")
        if int(row["claimed"]) == 1:
            raise ValueError("already_claimed")

        elapsed = now - float(row["ad_started_at"])
        if elapsed < DAILY_REWARD_AD_MIN_SECONDS:
            raise ValueError(f"too_fast:{int(DAILY_REWARD_AD_MIN_SECONDS - elapsed)}")

        # Anti-adblock: if the blocker flag was set at start AND it's still
        # set now, the ad never really played.
        if int(row["client_adblock_detected"]) == 1 and client_adblock_detected:
            raise ValueError("adblock_detected")

        # Streak math: +1 if yesterday, reset to 1 otherwise. We do the
        # last-claim read on the SAME conn to avoid deadlocking (don't open
        # a second write_conn while holding the write lock).
        last = conn.execute(
            "SELECT ad_completed_at, streak_day FROM daily_reward "
            "WHERE user_id=? AND claimed=1 "
            "ORDER BY ad_completed_at DESC LIMIT 1",
            (user_id,),
        ).fetchone()
        if last is None:
            new_streak = 1
        else:
            last_day = _day_key(float(last["ad_completed_at"]))
            today = _day_key(now)
            if last_day == today:
                new_streak = max(1, int(last["streak_day"]))
            else:
                yesterday = (datetime.fromtimestamp(now, tz=timezone.utc)
                             - timedelta(days=1)).strftime("%Y-%m-%d")
                new_streak = (int(last["streak_day"]) + 1) if last_day == yesterday else 1

        # Ensure balance row exists + read it on the same conn.
        conn.execute(
            "INSERT OR IGNORE INTO token_balance"
            "(user_id, balance, lifetime_earned, lifetime_spent, updated_at) "
            "VALUES (?, 0, 0, 0, ?)",
            (user_id, now),
        )
        bal = conn.execute(
            "SELECT balance FROM token_balance WHERE user_id=?",
            (user_id,),
        ).fetchone()
        new_balance = int(bal["balance"]) + DAILY_REWARD_AMOUNT

        conn.execute(
            "UPDATE token_balance SET balance=?, lifetime_earned=lifetime_earned+?, "
            "updated_at=? WHERE user_id=?",
            (new_balance, DAILY_REWARD_AMOUNT, now, user_id),
        )
        conn.execute(
            "UPDATE daily_reward SET claimed=1, ad_completed_at=?, "
            "reward_amount=?, streak_day=? WHERE id=?",
            (now, DAILY_REWARD_AMOUNT, new_streak, int(row["id"])),
        )
        conn.execute(
            """
            INSERT INTO token_transactions
              (user_id, delta, reason, cost_code_size, ad_id,
               balance_after, meta, created_at)
            VALUES (?, ?, 'daily_reward', 0, ?, ?, ?, ?)
            """,
            (
                user_id,
                DAILY_REWARD_AMOUNT,
                session_token[:32],
                new_balance,
                _json.dumps({"streak": new_streak}),
                now,
            ),
        )
    return {
        "credited": DAILY_REWARD_AMOUNT,
        "balance": new_balance,
        "streak": new_streak,
        "claimed_at": now,
    }


def daily_reward_cancel(user_id: int) -> bool:
    """Cancel any pending (un-claimed) session. Returns True if one was cancelled."""
    with write_conn() as conn:
        cur = conn.execute(
            "DELETE FROM daily_reward WHERE user_id=? AND claimed=0",
            (user_id,),
        )
    return cur.rowcount > 0
