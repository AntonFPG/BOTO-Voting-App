"""
Admin bootstrap CLI for BOTO.
Usage:
  BOTO_SECRET_KEY=... BOTO_ADMIN_KEY=... python3 create_admin.py --email admin@boto.gov.ph --name "System Admin" --locality "Kabasalan, Zamboanga Sibugay" --password "..."
"""
import argparse
from datetime import datetime, timezone
import uuid

from database import atomic_write_tx, get_connection, init_db
from security import clean_input, hash_password


def ensure_admin_user(email: str, full_name: str, locality: str, password: str) -> str:
    conn = get_connection()
    try:
        init_db(conn)
        existing = conn.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email.lower(),)).fetchone()
        if existing:
            return existing["id"]
        uid = str(uuid.uuid4())
        with atomic_write_tx(conn):
            conn.execute(
                "INSERT INTO users (id, email, full_name, role, locality, password_hash, is_active, created_at) "
                "VALUES (?, ?, ?, 'admin', ?, ?, 1, ?)",
                (uid, clean_input(email, 255).lower(), clean_input(full_name, 255), clean_input(locality, 255), hash_password(password), datetime.now(timezone.utc).isoformat()),
            )
        return uid
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create an initial BOTO Administrator account.")
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--locality", default="Kabasalan, Zamboanga Sibugay")
    parser.add_argument("--password", required=True)
    args = parser.parse_args()
    uid = ensure_admin_user(args.email, args.name, args.locality, args.password)
    print(f"Admin user ready: {args.email} (id={uid})")
