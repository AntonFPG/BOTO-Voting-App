# BOTO — Multi-Tenant Electronic Voting System

Secure, multi-tenant electronic voting platform implementing the **BOTO Framework** (*Balanced Optimization for Transparent Outcomes*) for **Voters** and **Administrators**, with atomic row-level token locking, 64-bit voter tokens, rate limiting, and ballot secrecy.

## Architecture Overview
- `app.py`: Hardened FastAPI REST API serving the standalone Voter Portal (`/`) and Admin Control Center (`/admin-portal`), with sliding-window rate limiting, 15-minute stale lock recovery, and hour-rounded ballot timestamps.
- `voter_site/index.html` & `admin_site/index.html`: API-driven frontends calling `/api/voter/*` and `/api/admin/*` directly (single source of truth in the backend; no duplicated BOTO scoring in JS).
- `database.py`: SQLite WAL-mode + `BEGIN IMMEDIATE` atomic transaction manager (mirrors PostgreSQL `schema.sql`).
- `boto_engine.py`: Implements `MSS`, `CS`, `PSS`, `WCS`, `WRI`, Overall BOTO Score, Borda Count, Top-3 Consensus (`top3_consensus_count`), Copeland, and deterministic IRV tie-breaking.
- `security.py`: Fail-fast `BOTO_SECRET_KEY` and `BOTO_ADMIN_KEY` loading, `scrypt` password hashing, HMAC-SHA256 bearer tokens, and 64-bit voter token generation.
- `create_admin.py`: CLI tool to bootstrap Administrator accounts in `users`.

## Running Locally
```bash
export BOTO_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export BOTO_ADMIN_KEY="your-strong-admin-key"
pip install -r requirements.txt
python3 test_boto_system.py
uvicorn app:app --reload --port 8000
```
