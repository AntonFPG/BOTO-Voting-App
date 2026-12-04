"""
Database layer with SQLite WAL mode and atomic BEGIN IMMEDIATE transactions
for row-level lock semantics equivalent to PostgreSQL SELECT ... FOR UPDATE.
"""
import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.environ.get("BOTO_DB_PATH", "boto_voting.db")


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DB_PATH, timeout=30.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=10000;")
    return conn


@contextmanager
def atomic_write_tx(conn: sqlite3.Connection):
    """
    Acquires an immediate write lock (equivalent to PostgreSQL row-level FOR UPDATE
    in serialized critical sections) so concurrent token validation and vote submission
    cannot race or double-spend a single-use token.
    """
    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise


def init_db(conn: sqlite3.Connection) -> None:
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
            token_hash TEXT UNIQUE NOT NULL,
            token_prefix TEXT NOT NULL,
            session_id TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
            issued_by TEXT NOT NULL REFERENCES users(id),
            status TEXT NOT NULL DEFAULT 'unused' CHECK (status IN ('unused', 'active', 'voted')),
            active_lock_id TEXT,
            locked_at TEXT,
            voter_id TEXT,
            voted_at TEXT,
            completed_before_deadline INTEGER,
            created_at TEXT NOT NULL
        );

        -- Anonymized ballots: zero reference to voter_tokens to preserve ballot secrecy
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
