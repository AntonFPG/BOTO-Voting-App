"""
Dual-mode Database Layer:
- Production (when DATABASE_URL is set): PostgreSQL (Supabase/Neon) via psycopg3 with transactional row-level locking.
- Local/Testing (when DATABASE_URL is unset): SQLite WAL mode with BEGIN IMMEDIATE atomic write locks.
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.environ.get("BOTO_DB_PATH", "boto_voting.db")


def is_postgres() -> bool:
    url = os.environ.get("DATABASE_URL", "").strip().lower()
    return url.startswith("postgres://") or url.startswith("postgresql://")


class _PgConnWrapper:
    """Thin wrapper around psycopg connection translating SQLite '?' placeholders to '%s'."""

    def __init__(self, pg_conn):
        self._conn = pg_conn

    def execute(self, sql: str, params=()):
        pg_sql = sql.replace("?", "%s")
        return self._conn.execute(pg_sql, params)

    def close(self):
        self._conn.close()


def get_connection(db_path: str | None = None):
    if is_postgres() and db_path is None:
        import psycopg
        from psycopg.rows import dict_row

        url = os.environ["DATABASE_URL"].strip()
        if url.startswith("postgres://"):
            url = "postgresql://" + url[len("postgres://"):]
        pg_conn = psycopg.connect(url, row_factory=dict_row, autocommit=True)
        return _PgConnWrapper(pg_conn)

    conn = sqlite3.connect(db_path or DB_PATH, timeout=30.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=10000;")
    return conn


@contextmanager
def atomic_write_tx(conn):
    if isinstance(conn, _PgConnWrapper):
        with conn._conn.transaction():
            yield conn
        return

    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise


def init_db(conn) -> None:
    if isinstance(conn, _PgConnWrapper):
        stmts = [
            """CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin')),
                locality TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL
            );""",
            """CREATE TABLE IF NOT EXISTS voting_sessions (
                id TEXT PRIMARY KEY,
                tenant_code TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                organization TEXT NOT NULL,
                locality TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                start_time TIMESTAMPTZ NOT NULL,
                end_time TIMESTAMPTZ NOT NULL,
                status TEXT NOT NULL DEFAULT 'scheduled' CHECK (status IN ('scheduled', 'active', 'completed')),
                teams_json TEXT NOT NULL DEFAULT '["Independent"]',
                created_by TEXT NOT NULL REFERENCES users(id),
                created_at TIMESTAMPTZ NOT NULL
            );""",
            """CREATE TABLE IF NOT EXISTS positions (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                display_order INTEGER NOT NULL DEFAULT 1
            );""",
            """CREATE TABLE IF NOT EXISTS candidates (
                id TEXT PRIMARY KEY,
                position_id TEXT NOT NULL REFERENCES positions(id) ON DELETE CASCADE,
                session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                party_or_slate TEXT NOT NULL DEFAULT 'Independent',
                platform TEXT NOT NULL DEFAULT '',
                display_order INTEGER NOT NULL DEFAULT 1
            );""",
            """CREATE TABLE IF NOT EXISTS voter_tokens (
                id TEXT PRIMARY KEY,
                voter_id TEXT,
                token_hash TEXT UNIQUE NOT NULL,
                token_prefix TEXT NOT NULL,
                session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
                issued_by TEXT NOT NULL REFERENCES users(id),
                status TEXT NOT NULL DEFAULT 'unused' CHECK (status IN ('unused', 'active', 'voted')),
                active_lock_id TEXT,
                locked_at TIMESTAMPTZ,
                voted_at TIMESTAMPTZ,
                completed_before_deadline BOOLEAN,
                created_at TIMESTAMPTZ NOT NULL
            );""",
            """CREATE TABLE IF NOT EXISTS ballots (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
                receipt_hash TEXT UNIQUE NOT NULL,
                rankings_json TEXT NOT NULL,
                submitted_at TIMESTAMPTZ NOT NULL
            );""",
            """CREATE TABLE IF NOT EXISTS audit_logs (
                id BIGSERIAL PRIMARY KEY,
                session_id TEXT REFERENCES voting_sessions(id) ON DELETE SET NULL,
                actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
                actor_role TEXT NOT NULL CHECK (actor_role IN ('admin', 'voter', 'system')),
                action TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TIMESTAMPTZ NOT NULL
            );""",
        ]
        for s in stmts:
            conn.execute(s)
        conn.execute("ALTER TABLE voting_sessions ADD COLUMN IF NOT EXISTS teams_json TEXT NOT NULL DEFAULT '[\"Independent\"]';")
        return

    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin')),
            locality TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS voting_sessions (
            id TEXT PRIMARY KEY,
            tenant_code TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            organization TEXT NOT NULL,
            locality TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            start_time TEXT NOT NULL,
            end_time TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'scheduled' CHECK (status IN ('scheduled', 'active', 'completed')),
            teams_json TEXT NOT NULL DEFAULT '["Independent"]',
            created_by TEXT NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS positions (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            display_order INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS candidates (
            id TEXT PRIMARY KEY,
            position_id TEXT NOT NULL REFERENCES positions(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            party_or_slate TEXT NOT NULL DEFAULT 'Independent',
            platform TEXT NOT NULL DEFAULT '',
            display_order INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS voter_tokens (
            id TEXT PRIMARY KEY,
            voter_id TEXT,
            token_hash TEXT UNIQUE NOT NULL,
            token_prefix TEXT NOT NULL,
            session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
            issued_by TEXT NOT NULL REFERENCES users(id),
            status TEXT NOT NULL DEFAULT 'unused' CHECK (status IN ('unused', 'active', 'voted')),
            active_lock_id TEXT,
            locked_at TEXT,
            voted_at TEXT,
            completed_before_deadline INTEGER,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ballots (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
            receipt_hash TEXT UNIQUE NOT NULL,
            rankings_json TEXT NOT NULL,
            submitted_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT REFERENCES voting_sessions(id) ON DELETE SET NULL,
            actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
            actor_role TEXT NOT NULL CHECK (actor_role IN ('admin', 'voter', 'system')),
            action TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        """
    )
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(voting_sessions);").fetchall()]
    if "teams_json" not in cols:
        conn.execute("ALTER TABLE voting_sessions ADD COLUMN teams_json TEXT NOT NULL DEFAULT '[\"Independent\"]';")
