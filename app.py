"""
BOTO Multi-Tenant Electronic Voting Web Application — Hardened FastAPI Backend
Features:
- Fail-fast secret/admin key configuration via environment variables
- Sliding-window rate limiting on voter login and staff authentication
- Atomic BEGIN IMMEDIATE transactions with 15-minute stale-lock recovery
- Hour-rounded ballot timestamps & receipt-free audit logs for ballot secrecy
- Full Admin CRUD endpoints wired directly to the standalone Admin & Voter UIs
"""
from __future__ import annotations

import json
import os
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from boto_engine import compute_boto_results
from database import atomic_write_tx, get_connection, init_db
from security import (
    clean_input,
    create_access_token,
    generate_voter_token,
    get_admin_key,
    get_secret_key,
    hash_password,
    hash_voter_token,
    verify_access_token,
    verify_password,
)

LOCK_TTL_SECONDS = 900  # 15 minutes
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX_IP = int(os.environ.get("BOTO_RATE_LIMIT_IP", "30"))
RATE_LIMIT_MAX_TOKEN = int(os.environ.get("BOTO_RATE_LIMIT_TOKEN", "8"))

_ip_hits: Dict[str, deque] = defaultdict(deque)
_token_hits: Dict[str, deque] = defaultdict(deque)

app = FastAPI(title="BOTO Multi-Tenant Electronic Voting API", version="2.0.0")

_allowed_origins = [
    o.strip() for o in os.environ.get("BOTO_ALLOWED_ORIGINS", "").split(",") if o.strip()
]
if _allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )


@app.on_event("startup")
def startup_checks():
    get_secret_key()
    get_admin_key()
    conn = get_connection()
    try:
        init_db(conn)
    finally:
        conn.close()


def check_rate_limit(bucket: Dict[str, deque], key: str, limit: int) -> None:
    now = time.monotonic()
    q = bucket[key]
    while q and (now - q[0]) > RATE_LIMIT_WINDOW:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="Too many attempts. Please wait a minute and try again.")
    q.append(now)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def hour_rounded_iso() -> str:
    now = utc_now()
    return now.replace(minute=0, second=0, microsecond=0).isoformat()


def parse_iso(dt_str) -> datetime:
    if isinstance(dt_str, datetime):
        return dt_str if dt_str.tzinfo else dt_str.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(str(dt_str).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def ensure_default_admin_row(conn) -> str:
    row = conn.execute("SELECT id FROM users WHERE role = 'admin' AND is_active = TRUE LIMIT 1").fetchone()
    if row:
        return row["id"]
    uid = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO users (id, email, full_name, role, locality, password_hash, is_active, created_at) "
        "VALUES (?, ?, ?, 'admin', ?, ?, TRUE, ?)",
        (uid, "admin@boto.local", "System Admin", "All Localities", hash_password(secrets.token_hex(16)), iso_now()),
    )
    return uid


def sync_session_lifecycle(conn, session_id: str) -> dict:
    row = conn.execute("SELECT * FROM voting_sessions WHERE id = ?", (session_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Voting session not found")
    session = dict(row)
    now = utc_now()
    end_dt = parse_iso(session["end_time"])
    start_dt = parse_iso(session["start_time"])

    if session["status"] != "completed" and now >= end_dt:
        conn.execute("UPDATE voting_sessions SET status = 'completed' WHERE id = ? AND status != 'completed'", (session_id,))
        session["status"] = "completed"
    elif session["status"] == "scheduled" and start_dt <= now < end_dt:
        conn.execute("UPDATE voting_sessions SET status = 'active' WHERE id = ? AND status = 'scheduled'", (session_id,))
        session["status"] = "active"
    return session


def get_session_slate(conn, session_id: str) -> List[dict]:
    positions = conn.execute(
        "SELECT * FROM positions WHERE session_id = ? ORDER BY display_order ASC", (session_id,)
    ).fetchall()
    cands = conn.execute(
        "SELECT * FROM candidates WHERE session_id = ? ORDER BY display_order ASC", (session_id,)
    ).fetchall()
    by_pos: Dict[str, List[dict]] = defaultdict(list)
    for c in cands:
        by_pos[c["position_id"]].append(dict(c))
    return [{"id": p["id"], "title": p["title"], "candidates": by_pos[p["id"]]} for p in positions]


def compute_session_results(conn, session_id: str) -> dict:
    slate = get_session_slate(conn, session_id)
    ballots = conn.execute("SELECT rankings_json FROM ballots WHERE session_id = ?", (session_id,)).fetchall()
    parsed = [json.loads(b["rankings_json"]) for b in ballots]
    positions_results = []
    for pos in slate:
        pos_ballots = [b[pos["id"]] for b in parsed if pos["id"] in b and isinstance(b[pos["id"]], list)]
        res = compute_boto_results(pos["candidates"], pos_ballots)
        positions_results.append({"position_id": pos["id"], "position_title": pos["title"], **res})
    return {"total_ballots_cast": len(parsed), "positions": positions_results}


def require_admin(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    claims = verify_access_token(authorization.split(" ", 1)[1].strip())
    if not claims or claims.get("role") != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin permissions required")
    return claims


# --- Schemas ---
class KeyLoginRequest(BaseModel):
    access_key: str = Field(..., min_length=6, max_length=128)


class StaffLoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)


class VoterLoginRequest(BaseModel):
    token_key: str = Field(..., min_length=4, max_length=64)
    device_lock_id: Optional[str] = Field(default=None, max_length=128)


class VoteSubmitRequest(BaseModel):
    token_key: str = Field(..., min_length=4, max_length=64)
    device_lock_id: str = Field(..., min_length=8, max_length=128)
    rankings: Dict[str, List[str]]


class TokenBatchRequest(BaseModel):
    session_id: str
    count: int = Field(default=5, ge=1, le=50)


class CandidateInput(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    party_or_slate: str = Field(default="Independent", max_length=200)
    position_id: Optional[str] = None


class PositionInput(BaseModel):
    title: str = Field(..., min_length=1, max_length=150)
    candidates: List[CandidateInput] = Field(..., min_items=1)


class CreateSessionRequest(BaseModel):
    tenant_code: str = Field(..., min_length=2, max_length=16)
    title: str = Field(..., min_length=3, max_length=255)
    organization: str = Field(..., min_length=2, max_length=255)
    locality: str = Field(..., min_length=2, max_length=255)
    description: str = Field(default="", max_length=1000)
    start_time: str
    end_time: str
    teams: List[str] = Field(default_factory=lambda: ["Independent"])
    positions: List[PositionInput] = Field(..., min_items=1)


class UpdateSessionRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    organization: str = Field(..., min_length=2, max_length=255)
    locality: str = Field(..., min_length=2, max_length=255)
    start_time: str
    end_time: str
    teams: List[str] = Field(default_factory=lambda: ["Independent"])
    team_renames: Dict[str, str] = Field(default_factory=dict)
    positions: List[Dict[str, str]] = Field(..., min_items=1)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/auth/key-login")
def admin_key_login(req: KeyLoginRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(_ip_hits, f"auth:{client_ip}", RATE_LIMIT_MAX_IP)

    if req.access_key.strip() != get_admin_key():
        raise HTTPException(status_code=401, detail="Invalid Admin Access Key")

    conn = get_connection()
    try:
        with atomic_write_tx(conn):
            admin_id = ensure_default_admin_row(conn)
            conn.execute(
                "INSERT INTO audit_logs (session_id, actor_id, actor_role, action, details_json, created_at) "
                "VALUES (NULL, ?, 'admin', 'ADMIN_KEY_LOGIN', '{}', ?)",
                (admin_id, iso_now()),
            )
        token = create_access_token({"sub": admin_id, "name": "System Admin", "role": "admin", "locality": "All Localities"})
        return {"access_token": token, "user": {"id": admin_id, "full_name": "System Admin", "role": "admin"}}
    finally:
        conn.close()


@app.post("/api/auth/login")
def staff_login(req: StaffLoginRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(_ip_hits, f"auth:{client_ip}", RATE_LIMIT_MAX_IP)

    conn = get_connection()
    try:
        email = clean_input(req.email, 255).lower()
        user = conn.execute("SELECT * FROM users WHERE LOWER(email) = ?", (email,)).fetchone()
        if not user or not user["is_active"] or not verify_password(req.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        token = create_access_token({
            "sub": user["id"], "email": user["email"], "name": user["full_name"], "role": user["role"], "locality": user["locality"],
        })
        return {"access_token": token, "user": {"id": user["id"], "email": user["email"], "full_name": user["full_name"], "role": user["role"]}}
    finally:
        conn.close()


@app.post("/api/voter/login")
def voter_login(req: VoterLoginRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(_ip_hits, f"voter:{client_ip}", RATE_LIMIT_MAX_IP)

    raw_token = req.token_key.strip().upper()
    t_hash = hash_voter_token(raw_token)
    check_rate_limit(_token_hits, t_hash, RATE_LIMIT_MAX_TOKEN)

    conn = get_connection()
    try:
        lock_id = clean_input(req.device_lock_id or secrets.token_hex(16), 128)
        now = utc_now()
        now_iso = now.isoformat()

        with atomic_write_tx(conn):
            tok = conn.execute("SELECT * FROM voter_tokens WHERE token_hash = ?", (t_hash,)).fetchone()
            if not tok:
                raise HTTPException(status_code=404, detail="Invalid voter token key.")

            session = sync_session_lifecycle(conn, tok["session_id"])

            if session["status"] == "completed":
                results = compute_session_results(conn, session["id"])
                return {"outcome": "completed_results", "session": session, "token_status": tok["status"], "results": results}

            if session["status"] == "scheduled":
                raise HTTPException(status_code=403, detail=f"Voting opens at {session['start_time']}.")

            if tok["status"] == "voted":
                return {
                    "outcome": "already_voted_pending",
                    "session": session,
                    "token_status": "voted",
                    "message": "Your vote has already been recorded. Final results are pending until the session concludes.",
                }

            # Check active lock with 15-minute stale-lock recovery
            if tok["status"] == "active" and tok["active_lock_id"] != lock_id:
                locked_at = parse_iso(tok["locked_at"]) if tok["locked_at"] else None
                is_stale = locked_at is not None and (now - locked_at).total_seconds() > LOCK_TTL_SECONDS
                if not is_stale:
                    raise HTTPException(status_code=409, detail="This token is currently active on another device or session.")

            conn.execute(
                "UPDATE voter_tokens SET status = 'active', active_lock_id = ?, locked_at = ? WHERE id = ? AND status IN ('unused', 'active')",
                (lock_id, now_iso, tok["id"]),
            )
            slate = get_session_slate(conn, session["id"])
            return {"outcome": "ballot_ready", "device_lock_id": lock_id, "session": session, "positions": slate}
    finally:
        conn.close()


@app.post("/api/voter/submit")
def submit_ballot(req: VoteSubmitRequest):
    conn = get_connection()
    try:
        t_hash = hash_voter_token(req.token_key)
        lock_id = clean_input(req.device_lock_id, 128)
        now = utc_now()
        now_iso = now.isoformat()

        with atomic_write_tx(conn):
            tok = conn.execute("SELECT * FROM voter_tokens WHERE token_hash = ?", (t_hash,)).fetchone()
            if not tok:
                raise HTTPException(status_code=404, detail="Invalid voter token key.")

            session = sync_session_lifecycle(conn, tok["session_id"])
            if session["status"] == "completed":
                raise HTTPException(status_code=410, detail="Voting session has already concluded.")
            if session["status"] != "active":
                raise HTTPException(status_code=403, detail="Voting session is not active.")
            if tok["status"] == "voted":
                raise HTTPException(status_code=409, detail="Token has already been used to cast a ballot.")
            if tok["status"] == "active" and tok["active_lock_id"] != lock_id:
                raise HTTPException(status_code=409, detail="Token lock mismatch — concurrent session detected.")

            slate = get_session_slate(conn, session["id"])
            sanitized_rankings: Dict[str, List[str]] = {}
            for pos in slate:
                pid = pos["id"]
                valid_cids = {c["id"] for c in pos["candidates"]}
                submitted = req.rankings.get(pid, [])
                if set(submitted) != valid_cids or len(submitted) != len(valid_cids):
                    raise HTTPException(status_code=422, detail=f"Complete preference ranking required for '{pos['title']}'.")
                sanitized_rankings[pid] = submitted

            before_deadline = now <= parse_iso(session["end_time"])
            cur = conn.execute(
                "UPDATE voter_tokens SET status = 'voted', voted_at = ?, completed_before_deadline = ?, active_lock_id = NULL "
                "WHERE id = ? AND status != 'voted' AND (active_lock_id IS NULL OR active_lock_id = ?)",
                (now_iso, before_deadline, tok["id"], lock_id),
            )
            if cur.rowcount != 1:
                raise HTTPException(status_code=409, detail="Concurrent vote submission rejected.")

            receipt_hash = secrets.token_hex(16).upper()
            # Privacy: round ballot timestamp to the hour and omit receipt_hash from audit_logs
            conn.execute(
                "INSERT INTO ballots (id, session_id, receipt_hash, rankings_json, submitted_at) VALUES (?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), session["id"], receipt_hash, json.dumps(sanitized_rankings), hour_rounded_iso()),
            )
            conn.execute(
                "INSERT INTO audit_logs (session_id, actor_id, actor_role, action, details_json, created_at) "
                "VALUES (?, NULL, 'voter', 'BALLOT_RECORDED', '{}', ?)",
                (session["id"], hour_rounded_iso()),
            )

        return {
            "outcome": "vote_recorded_pending",
            "receipt_hash": receipt_hash,
            "session_end_time": session["end_time"],
            "message": "Your vote has been recorded. Final results are pending until the session concludes.",
        }
    finally:
        conn.close()


# --- Admin Endpoints ---
@app.get("/api/admin/sessions")
def admin_list_sessions(claims=Depends(require_admin)):
    conn = get_connection()
    try:
        rows = conn.execute("SELECT id FROM voting_sessions ORDER BY created_at DESC").fetchall()
        sessions = []
        for r in rows:
            s = sync_session_lifecycle(conn, r["id"])
            raw_teams = s.get("teams_json") or '["Independent"]'
            s["teams"] = json.loads(raw_teams) if isinstance(raw_teams, str) else raw_teams
            s["positions"] = get_session_slate(conn, s["id"])
            counts = conn.execute("SELECT status, COUNT(*) AS cnt FROM voter_tokens WHERE session_id = ? GROUP BY status", (s["id"],)).fetchall()
            cmap = {c["status"]: c["cnt"] for c in counts}
            issued = sum(cmap.values())
            voted = cmap.get("voted", 0)
            ballots_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM ballots WHERE session_id = ?", (s["id"],)).fetchone()["cnt"]
            s["tokens_issued"] = issued
            s["tokens_voted"] = voted
            s["ballots_recorded"] = ballots_cnt
            s["turnout_pct"] = round((voted / issued) * 100, 1) if issued else 0.0
            sessions.append(s)
        return {"sessions": sessions}
    finally:
        conn.close()


@app.post("/api/admin/sessions")
def admin_create_session(req: CreateSessionRequest, claims=Depends(require_admin)):
    start_dt = parse_iso(req.start_time)
    end_dt = parse_iso(req.end_time)
    if end_dt <= start_dt:
        raise HTTPException(status_code=422, detail="end_time must be after start_time")

    now = utc_now()
    initial_status = "completed" if now >= end_dt else ("active" if now >= start_dt else "scheduled")
    session_id = str(uuid.uuid4())
    now_iso = iso_now()

    conn = get_connection()
    try:
        with atomic_write_tx(conn):
            conn.execute(
                "INSERT INTO voting_sessions (id, tenant_code, title, organization, locality, description, start_time, end_time, status, teams_json, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session_id, clean_input(req.tenant_code.upper(), 16), clean_input(req.title, 255),
                    clean_input(req.organization, 255), clean_input(req.locality, 255), clean_input(req.description, 1000),
                    start_dt.isoformat(), end_dt.isoformat(), initial_status, json.dumps([clean_input(t, 120) for t in req.teams if clean_input(t, 120)] or ["Independent"]), claims["sub"], now_iso,
                ),
            )
            for p_idx, pos in enumerate(req.positions, start=1):
                pos_id = str(uuid.uuid4())
                conn.execute("INSERT INTO positions (id, session_id, title, display_order) VALUES (?, ?, ?, ?)", (pos_id, session_id, clean_input(pos.title, 150), p_idx))
                for c_idx, cand in enumerate(pos.candidates, start=1):
                    conn.execute(
                        "INSERT INTO candidates (id, position_id, session_id, name, party_or_slate, platform, display_order) VALUES (?, ?, ?, ?, ?, '', ?)",
                        (str(uuid.uuid4()), pos_id, session_id, clean_input(cand.name, 200), clean_input(cand.party_or_slate, 200), c_idx),
                    )
            conn.execute(
                "INSERT INTO audit_logs (session_id, actor_id, actor_role, action, details_json, created_at) VALUES (?, ?, 'admin', 'SESSION_CREATED', ?, ?)",
                (session_id, claims["sub"], json.dumps({"title": clean_input(req.title, 255)}), now_iso),
            )
        return {"session_id": session_id, "status": initial_status}
    finally:
        conn.close()


@app.patch("/api/admin/sessions/{session_id}")
def admin_update_session(session_id: str, req: UpdateSessionRequest, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        with atomic_write_tx(conn):
            clean_teams = [clean_input(t, 120) for t in req.teams if clean_input(t, 120)] or ["Independent"]
            conn.execute(
                "UPDATE voting_sessions SET title = ?, organization = ?, locality = ?, start_time = ?, end_time = ?, teams_json = ? WHERE id = ?",
                (clean_input(req.title, 255), clean_input(req.organization, 255), clean_input(req.locality, 255), parse_iso(req.start_time).isoformat(), parse_iso(req.end_time).isoformat(), json.dumps(clean_teams), session_id),
            )
            for old_t, new_t in req.team_renames.items():
                conn.execute("UPDATE candidates SET party_or_slate = ? WHERE session_id = ? AND party_or_slate = ?", (clean_input(new_t, 120), session_id, old_t))
            # Mark candidates whose team was removed as Unassigned
            c_rows = conn.execute("SELECT id, party_or_slate FROM candidates WHERE session_id = ?", (session_id,)).fetchall()
            team_set = set(clean_teams)
            for cr in c_rows:
                if cr["party_or_slate"] not in team_set:
                    conn.execute("UPDATE candidates SET party_or_slate = 'Unassigned' WHERE id = ?", (cr["id"],))
            existing_pos = {r["id"] for r in conn.execute("SELECT id FROM positions WHERE session_id = ?", (session_id,)).fetchall()}
            kept_ids = set()
            for idx, p in enumerate(req.positions, start=1):
                pid = p.get("id")
                title = clean_input(p.get("title", ""), 150)
                if pid in existing_pos:
                    conn.execute("UPDATE positions SET title = ?, display_order = ? WHERE id = ?", (title, idx, pid))
                    kept_ids.add(pid)
                else:
                    new_pid = str(uuid.uuid4())
                    conn.execute("INSERT INTO positions (id, session_id, title, display_order) VALUES (?, ?, ?, ?)", (new_pid, session_id, title, idx))
                    kept_ids.add(new_pid)
            for gone_id in existing_pos - kept_ids:
                conn.execute("DELETE FROM positions WHERE id = ?", (gone_id,))
        return {"updated": True}
    finally:
        conn.close()


@app.post("/api/admin/sessions/{session_id}/close")
def admin_close_session(session_id: str, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        with atomic_write_tx(conn):
            conn.execute("UPDATE voting_sessions SET status = 'completed', end_time = ? WHERE id = ?", (iso_now(), session_id))
            conn.execute(
                "INSERT INTO audit_logs (session_id, actor_id, actor_role, action, details_json, created_at) VALUES (?, ?, 'admin', 'SESSION_CLOSED', '{}', ?)",
                (session_id, claims["sub"], iso_now()),
            )
        return {"status": "completed"}
    finally:
        conn.close()


@app.delete("/api/admin/sessions/{session_id}")
def admin_delete_session(session_id: str, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        with atomic_write_tx(conn):
            conn.execute("DELETE FROM voting_sessions WHERE id = ?", (session_id,))
        return {"deleted": True}
    finally:
        conn.close()


@app.post("/api/admin/sessions/{session_id}/candidates")
def admin_add_candidate(session_id: str, req: CandidateInput, claims=Depends(require_admin)):
    if not req.position_id:
        raise HTTPException(status_code=422, detail="position_id is required")
    conn = get_connection()
    try:
        cid = str(uuid.uuid4())
        with atomic_write_tx(conn):
            conn.execute(
                "INSERT INTO candidates (id, position_id, session_id, name, party_or_slate, platform, display_order) VALUES (?, ?, ?, ?, ?, '', 99)",
                (cid, req.position_id, session_id, clean_input(req.name, 200), clean_input(req.party_or_slate, 200)),
            )
        return {"id": cid}
    finally:
        conn.close()


@app.delete("/api/admin/candidates/{candidate_id}")
def admin_delete_candidate(candidate_id: str, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        with atomic_write_tx(conn):
            conn.execute("DELETE FROM candidates WHERE id = ?", (candidate_id,))
        return {"deleted": True}
    finally:
        conn.close()


@app.post("/api/admin/tokens")
def admin_generate_tokens(req: TokenBatchRequest, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        session = sync_session_lifecycle(conn, req.session_id)
        generated = []
        now_iso = iso_now()
        with atomic_write_tx(conn):
            for i in range(req.count):
                raw = generate_voter_token(session["tenant_code"])
                t_hash = hash_voter_token(raw)
                t_id = str(uuid.uuid4())
                voter_id = f"VTR-{session['tenant_code'][:5]}-{secrets.token_hex(2).upper()}"
                conn.execute(
                    "INSERT INTO voter_tokens (id, voter_id, token_hash, token_prefix, session_id, issued_by, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'unused', ?)",
                    (t_id, voter_id, t_hash, raw[:16], session["id"], claims["sub"], now_iso),
                )
                generated.append({"id": t_id, "voter_id": voter_id, "token_key": raw, "status": "unused"})
            conn.execute(
                "INSERT INTO audit_logs (session_id, actor_id, actor_role, action, details_json, created_at) VALUES (?, ?, 'admin', 'TOKENS_GENERATED', ?, ?)",
                (session["id"], claims["sub"], json.dumps({"count": req.count}), now_iso),
            )
        return {"session_id": session["id"], "generated_tokens": generated}
    finally:
        conn.close()


@app.get("/api/admin/tokens/{session_id}")
def admin_list_tokens(session_id: str, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        sync_session_lifecycle(conn, session_id)
        rows = conn.execute(
            "SELECT vt.id, vt.voter_id, vt.token_prefix, vt.status, vt.locked_at, vt.voted_at, vt.completed_before_deadline, vt.created_at "
            "FROM voter_tokens vt WHERE vt.session_id = ? ORDER BY vt.created_at DESC",
            (session_id,),
        ).fetchall()
        return {"tokens": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/admin/results/{session_id}")
def admin_session_results(session_id: str, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        session = sync_session_lifecycle(conn, session_id)
        return {"session": session, "results": compute_session_results(conn, session_id)}
    finally:
        conn.close()


@app.get("/api/admin/audit-logs")
def admin_audit_logs(limit: int = 100, claims=Depends(require_admin)):
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT al.*, vs.title AS session_title FROM audit_logs al "
            "LEFT JOIN voting_sessions vs ON al.session_id = vs.id ORDER BY al.id DESC LIMIT ?",
            (min(max(limit, 1), 500),),
        ).fetchall()
        return {"audit_logs": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/", response_class=HTMLResponse)
def serve_voter_site():
    p = os.path.join(os.path.dirname(__file__), "voter_site", "index.html")
    return HTMLResponse(content=open(p, "r", encoding="utf-8").read()) if os.path.exists(p) else HTMLResponse("<h1>BOTO Voter Site</h1>")


@app.get("/admin-portal", response_class=HTMLResponse)
def serve_admin_site():
    p = os.path.join(os.path.dirname(__file__), "admin_site", "index.html")
    return HTMLResponse(content=open(p, "r", encoding="utf-8").read()) if os.path.exists(p) else HTMLResponse("<h1>BOTO Admin Site</h1>")
