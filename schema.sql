-- PostgreSQL Production Schema for BOTO Multi-Tenant Electronic Voting System
-- Enforces strict multi-tenancy, ballot secrecy (zero FK from ballots to voter_tokens),
-- and row-level locking via SELECT ... FOR UPDATE.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) UNIQUE NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL CHECK (role IN ('admin')),
    locality VARCHAR(255) NOT NULL,
    password_hash TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE voting_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_code VARCHAR(16) UNIQUE NOT NULL,
    title VARCHAR(255) NOT NULL,
    organization VARCHAR(255) NOT NULL,
    locality VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    start_time TIMESTAMPTZ NOT NULL,
    end_time TIMESTAMPTZ NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'scheduled'
        CHECK (status IN ('scheduled', 'active', 'completed')),
    created_by UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (end_time > start_time)
);

CREATE TABLE positions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
    title VARCHAR(150) NOT NULL,
    display_order INT NOT NULL DEFAULT 1
);

CREATE TABLE candidates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    position_id UUID NOT NULL REFERENCES positions(id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    party_or_slate VARCHAR(255) NOT NULL DEFAULT 'Independent',
    platform TEXT NOT NULL DEFAULT '',
    display_order INT NOT NULL DEFAULT 1
);

CREATE TABLE voter_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash VARCHAR(128) UNIQUE NOT NULL,
    token_prefix VARCHAR(24) NOT NULL,
    session_id UUID NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
    issued_by UUID NOT NULL REFERENCES users(id),
    status VARCHAR(16) NOT NULL DEFAULT 'unused'
        CHECK (status IN ('unused', 'active', 'voted')),
    active_lock_id VARCHAR(128),
    locked_at TIMESTAMPTZ,
    voter_id VARCHAR(64),
    voted_at TIMESTAMPTZ,
    completed_before_deadline BOOLEAN,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_voter_tokens_session_status ON voter_tokens(session_id, status);

-- Anonymous ballot table: NO reference to voter_tokens(id) to guarantee ballot secrecy.
CREATE TABLE ballots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
    receipt_hash VARCHAR(64) UNIQUE NOT NULL,
    rankings_json JSONB NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_ballots_session ON ballots(session_id);

CREATE TABLE audit_logs (
    id BIGSERIAL PRIMARY KEY,
    session_id UUID REFERENCES voting_sessions(id) ON DELETE SET NULL,
    actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_role VARCHAR(20) NOT NULL CHECK (actor_role IN ('admin', 'voter', 'system')),
    action VARCHAR(80) NOT NULL,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_created ON audit_logs(created_at DESC);
