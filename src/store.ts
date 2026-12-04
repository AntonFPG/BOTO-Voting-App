import crypto from 'node:crypto';
import { computeBotoResults, type BotoResult } from './botoEngine.js';
import { hashPassword } from './security.js';

export type SessionStatus = 'scheduled' | 'active' | 'completed';
export type TokenStatus = 'unused' | 'active' | 'voted';
export type ActorRole = 'admin' | 'voter' | 'system';

export interface UserRecord {
  id: string;
  email: string;
  full_name: string;
  role: 'admin';
  locality: string;
  password_hash: string;
  is_active: boolean;
  created_at: string;
}

export interface VotingSessionRecord {
  id: string;
  tenant_code: string;
  title: string;
  organization: string;
  locality: string;
  description: string;
  start_time: string;
  end_time: string;
  status: SessionStatus;
  teams_json: string;
  created_by: string;
  created_at: string;
}

export interface PositionRecord {
  id: string;
  session_id: string;
  title: string;
  display_order: number;
}

export interface CandidateRecord {
  id: string;
  position_id: string;
  session_id: string;
  name: string;
  party_or_slate: string;
  platform: string;
  display_order: number;
}

export interface VoterTokenRecord {
  id: string;
  voter_id: string;
  token_hash: string;
  token_prefix: string;
  session_id: string;
  issued_by: string;
  status: TokenStatus;
  active_lock_id: string | null;
  locked_at: string | null;
  voted_at: string | null;
  completed_before_deadline: boolean | null;
  created_at: string;
}

export interface BallotRecord {
  id: string;
  session_id: string;
  receipt_hash: string;
  rankings_json: string;
  submitted_at: string;
}

export interface AuditLogRecord {
  id: number;
  session_id: string | null;
  actor_id: string | null;
  actor_role: ActorRole;
  action: string;
  details_json: string;
  created_at: string;
}

// In-memory store (replaces SQLite/PostgreSQL in AI Studio runtime)
export const store = {
  users: new Map<string, UserRecord>(),
  votingSessions: new Map<string, VotingSessionRecord>(),
  positions: new Map<string, PositionRecord>(),
  candidates: new Map<string, CandidateRecord>(),
  voterTokens: new Map<string, VoterTokenRecord>(),
  ballots: [] as BallotRecord[],
  auditLogs: [] as AuditLogRecord[],
  nextAuditId: 1,
};

export function utcNow(): Date {
  return new Date();
}

export function isoNow(): string {
  return utcNow().toISOString();
}

export function hourRoundedIso(): string {
  const d = utcNow();
  d.setUTCMinutes(0, 0, 0);
  return d.toISOString();
}

export function parseIso(dtStr: string): Date {
  const d = new Date(dtStr);
  if (Number.isNaN(d.getTime())) {
    throw new Error(`Invalid ISO timestamp: ${dtStr}`);
  }
  return d;
}

export function appendAuditLog(entry: Omit<AuditLogRecord, 'id'>): AuditLogRecord {
  const record: AuditLogRecord = { id: store.nextAuditId++, ...entry };
  store.auditLogs.push(record);
  return record;
}

export function ensureDefaultAdminRow(): string {
  for (const u of store.users.values()) {
    if (u.role === 'admin' && u.is_active) {
      return u.id;
    }
  }
  const uid = crypto.randomUUID();
  store.users.set(uid, {
    id: uid,
    email: 'admin@boto.local',
    full_name: 'System Admin',
    role: 'admin',
    locality: 'All Localities',
    password_hash: hashPassword(crypto.randomBytes(16).toString('hex')),
    is_active: true,
    created_at: isoNow(),
  });
  return uid;
}

export function syncSessionLifecycle(sessionId: string): VotingSessionRecord | null {
  const session = store.votingSessions.get(sessionId);
  if (!session) return null;

  const now = utcNow().getTime();
  const endMs = parseIso(session.end_time).getTime();
  const startMs = parseIso(session.start_time).getTime();

  if (session.status !== 'completed' && now >= endMs) {
    session.status = 'completed';
  } else if (session.status === 'scheduled' && startMs <= now && now < endMs) {
    session.status = 'active';
  }

  return { ...session };
}

export interface SlatePosition {
  id: string;
  title: string;
  candidates: CandidateRecord[];
}

export function getSessionSlate(sessionId: string): SlatePosition[] {
  const posList = Array.from(store.positions.values())
    .filter((p) => p.session_id === sessionId)
    .sort((a, b) => a.display_order - b.display_order);

  const candsByPos = new Map<string, CandidateRecord[]>();
  const allCands = Array.from(store.candidates.values())
    .filter((c) => c.session_id === sessionId)
    .sort((a, b) => a.display_order - b.display_order);

  for (const c of allCands) {
    const arr = candsByPos.get(c.position_id) ?? [];
    arr.push({ ...c });
    candsByPos.set(c.position_id, arr);
  }

  return posList.map((p) => ({
    id: p.id,
    title: p.title,
    candidates: candsByPos.get(p.id) ?? [],
  }));
}

export interface PositionResult extends BotoResult {
  position_id: string;
  position_title: string;
}

export function computeSessionResults(sessionId: string): {
  total_ballots_cast: number;
  positions: PositionResult[];
} {
  const slate = getSessionSlate(sessionId);
  const sessionBallots = store.ballots.filter((b) => b.session_id === sessionId);
  const parsed = sessionBallots.map((b) => JSON.parse(b.rankings_json) as Record<string, unknown>);

  const positionsResults: PositionResult[] = slate.map((pos) => {
    const posBallots = parsed
      .map((b) => b[pos.id])
      .filter((arr): arr is string[] => Array.isArray(arr));
    const res = computeBotoResults(pos.candidates, posBallots);
    return {
      position_id: pos.id,
      position_title: pos.title,
      ...res,
    };
  });

  return {
    total_ballots_cast: parsed.length,
    positions: positionsResults,
  };
}
