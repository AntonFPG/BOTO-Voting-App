import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  cleanInput,
  createAccessToken,
  generateVoterToken,
  getAdminKey,
  getSecretKey,
  hashVoterToken,
  verifyAccessToken,
  verifyPassword,
} from './src/security.js';
import {
  appendAuditLog,
  computeSessionResults,
  ensureDefaultAdminRow,
  getSessionSlate,
  hourRoundedIso,
  isoNow,
  parseIso,
  store,
  syncSessionLifecycle,
  utcNow,
} from './src/store.js';

const LOCK_TTL_SECONDS = 900; // 15 minutes
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_IP = Number(process.env.BOTO_RATE_LIMIT_IP || '30');
const RATE_LIMIT_MAX_TOKEN = Number(process.env.BOTO_RATE_LIMIT_TOKEN || '8');

const ipHits = new Map<string, number[]>();
const tokenHits = new Map<string, number[]>();

function checkRateLimit(bucket: Map<string, number[]>, key: string, limit: number): boolean {
  const now = Date.now();
  const list = bucket.get(key) ?? [];
  while (list.length > 0 && now - list[0] > RATE_LIMIT_WINDOW_MS) {
    list.shift();
  }
  if (list.length >= limit) {
    bucket.set(key, list);
    return false;
  }
  list.push(now);
  bucket.set(key, list);
  return true;
}

interface AuthenticatedRequest extends Request {
  adminClaims?: Record<string, unknown>;
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const auth = req.header('authorization');
  if (!auth || !auth.startsWith('Bearer ')) {
    res.status(401).json({ detail: 'Missing bearer token' });
    return;
  }
  const token = auth.slice(7).trim();
  const claims = verifyAccessToken(token);
  if (!claims || claims.role !== 'admin') {
    res.status(403).json({ detail: 'Admin permissions required' });
    return;
  }
  req.adminClaims = claims;
  next();
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getParam(v: string | string[] | undefined): string {
  return Array.isArray(v) ? (v[0] ?? '') : (v ?? '');
}

const app = express();
app.use(express.json({ limit: '2mb' }));

const allowedOrigins = (process.env.BOTO_ALLOWED_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

if (allowedOrigins.length > 0) {
  app.use((req, res, next) => {
    const origin = req.header('origin');
    if (origin && allowedOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });
}

// Startup checks
getSecretKey();
getAdminKey();

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok' });
});

app.post('/api/auth/key-login', (req, res) => {
  const clientIp = getClientIp(req);
  if (!checkRateLimit(ipHits, `auth:${clientIp}`, RATE_LIMIT_MAX_IP)) {
    res.status(429).json({ detail: 'Too many attempts. Please wait a minute and try again.' });
    return;
  }

  const accessKey = typeof req.body?.access_key === 'string' ? req.body.access_key : '';
  if (accessKey.length < 6 || accessKey.length > 128) {
    res.status(422).json({ detail: 'Invalid access_key format.' });
    return;
  }

  if (accessKey.trim() !== getAdminKey()) {
    res.status(401).json({ detail: 'Invalid Admin Access Key' });
    return;
  }

  const adminId = ensureDefaultAdminRow();
  appendAuditLog({
    session_id: null,
    actor_id: adminId,
    actor_role: 'admin',
    action: 'ADMIN_KEY_LOGIN',
    details_json: '{}',
    created_at: isoNow(),
  });

  const token = createAccessToken({
    sub: adminId,
    name: 'System Admin',
    role: 'admin',
    locality: 'All Localities',
  });

  res.json({
    access_token: token,
    user: { id: adminId, full_name: 'System Admin', role: 'admin' },
  });
});

app.post('/api/auth/login', (req, res) => {
  const clientIp = getClientIp(req);
  if (!checkRateLimit(ipHits, `auth:${clientIp}`, RATE_LIMIT_MAX_IP)) {
    res.status(429).json({ detail: 'Too many attempts. Please wait a minute and try again.' });
    return;
  }

  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (rawEmail.length < 3 || password.length < 6) {
    res.status(422).json({ detail: 'Email and password are required.' });
    return;
  }

  const email = cleanInput(rawEmail, 255).toLowerCase();
  const user = Array.from(store.users.values()).find((u) => u.email.toLowerCase() === email);
  if (!user || !user.is_active || !verifyPassword(password, user.password_hash)) {
    res.status(401).json({ detail: 'Invalid credentials' });
    return;
  }

  const token = createAccessToken({
    sub: user.id,
    email: user.email,
    name: user.full_name,
    role: user.role,
    locality: user.locality,
  });

  res.json({
    access_token: token,
    user: {
      id: user.id,
      email: user.email,
      full_name: user.full_name,
      role: user.role,
    },
  });
});

app.post('/api/voter/login', (req, res) => {
  const clientIp = getClientIp(req);
  if (!checkRateLimit(ipHits, `voter:${clientIp}`, RATE_LIMIT_MAX_IP)) {
    res.status(429).json({ detail: 'Too many attempts. Please wait a minute and try again.' });
    return;
  }

  const rawTokenInput = typeof req.body?.token_key === 'string' ? req.body.token_key : '';
  if (rawTokenInput.trim().length < 4 || rawTokenInput.trim().length > 64) {
    res.status(422).json({ detail: 'Valid voter token key is required.' });
    return;
  }

  const rawToken = rawTokenInput.trim().toUpperCase();
  const tHash = hashVoterToken(rawToken);
  if (!checkRateLimit(tokenHits, tHash, RATE_LIMIT_MAX_TOKEN)) {
    res.status(429).json({ detail: 'Too many attempts. Please wait a minute and try again.' });
    return;
  }

  const lockId = cleanInput(
    typeof req.body?.device_lock_id === 'string' && req.body.device_lock_id
      ? req.body.device_lock_id
      : crypto.randomBytes(16).toString('hex'),
    128
  );

  const now = utcNow();
  const nowIso = now.toISOString();

  const tok = Array.from(store.voterTokens.values()).find((t) => t.token_hash === tHash);
  if (!tok) {
    res.status(404).json({ detail: 'Invalid voter token key.' });
    return;
  }

  const session = syncSessionLifecycle(tok.session_id);
  if (!session) {
    res.status(404).json({ detail: 'Voting session not found' });
    return;
  }

  if (session.status === 'completed') {
    const results = computeSessionResults(session.id);
    res.json({
      outcome: 'completed_results',
      session,
      token_status: tok.status,
      results,
    });
    return;
  }

  if (session.status === 'scheduled') {
    res.status(403).json({ detail: `Voting opens at ${session.start_time}.` });
    return;
  }

  if (tok.status === 'voted') {
    res.json({
      outcome: 'already_voted_pending',
      session,
      token_status: 'voted',
      message: 'Your vote has already been recorded. Final results are pending until the session concludes.',
    });
    return;
  }

  if (tok.status === 'active' && tok.active_lock_id !== lockId) {
    const lockedAt = tok.locked_at ? parseIso(tok.locked_at) : null;
    const isStale = lockedAt !== null && (now.getTime() - lockedAt.getTime()) / 1000 > LOCK_TTL_SECONDS;
    if (!isStale) {
      res.status(409).json({ detail: 'This token is currently active on another device or session.' });
      return;
    }
  }

  if (tok.status === 'unused' || tok.status === 'active') {
    tok.status = 'active';
    tok.active_lock_id = lockId;
    tok.locked_at = nowIso;
  }

  const slate = getSessionSlate(session.id);
  res.json({
    outcome: 'ballot_ready',
    device_lock_id: lockId,
    session,
    positions: slate,
  });
});

app.post('/api/voter/submit', (req, res) => {
  const rawToken = typeof req.body?.token_key === 'string' ? req.body.token_key : '';
  const rawLockId = typeof req.body?.device_lock_id === 'string' ? req.body.device_lock_id : '';
  const rankings = req.body?.rankings as Record<string, string[]> | undefined;

  if (rawToken.trim().length < 4 || rawLockId.length < 8 || !rankings || typeof rankings !== 'object') {
    res.status(422).json({ detail: 'Invalid ballot submission payload.' });
    return;
  }

  const tHash = hashVoterToken(rawToken);
  const lockId = cleanInput(rawLockId, 128);
  const now = utcNow();
  const nowIso = now.toISOString();

  const tok = Array.from(store.voterTokens.values()).find((t) => t.token_hash === tHash);
  if (!tok) {
    res.status(404).json({ detail: 'Invalid voter token key.' });
    return;
  }

  const session = syncSessionLifecycle(tok.session_id);
  if (!session) {
    res.status(404).json({ detail: 'Voting session not found' });
    return;
  }

  if (session.status === 'completed') {
    res.status(410).json({ detail: 'Voting session has already concluded.' });
    return;
  }
  if (session.status !== 'active') {
    res.status(403).json({ detail: 'Voting session is not active.' });
    return;
  }
  if (tok.status === 'voted') {
    res.status(409).json({ detail: 'Token has already been used to cast a ballot.' });
    return;
  }
  if (tok.status === 'active' && tok.active_lock_id !== lockId) {
    res.status(409).json({ detail: 'Token lock mismatch — concurrent session detected.' });
    return;
  }

  const slate = getSessionSlate(session.id);
  const sanitizedRankings: Record<string, string[]> = {};

  for (const pos of slate) {
    const validCids = new Set(pos.candidates.map((c) => c.id));
    const submitted = Array.isArray(rankings[pos.id]) ? rankings[pos.id] : [];
    const submittedSet = new Set(submitted);
    if (submitted.length !== validCids.size || submittedSet.size !== validCids.size) {
      res.status(422).json({ detail: `Complete preference ranking required for '${pos.title}'.` });
      return;
    }
    for (const cid of submittedSet) {
      if (!validCids.has(cid)) {
        res.status(422).json({ detail: `Complete preference ranking required for '${pos.title}'.` });
        return;
      }
    }
    sanitizedRankings[pos.id] = submitted;
  }

  const beforeDeadline = now.getTime() <= parseIso(session.end_time).getTime();
  if (tok.active_lock_id !== null && tok.active_lock_id !== lockId) {
    res.status(409).json({ detail: 'Concurrent vote submission rejected.' });
    return;
  }

  tok.status = 'voted';
  tok.voted_at = nowIso;
  tok.completed_before_deadline = beforeDeadline;
  tok.active_lock_id = null;

  const receiptHash = crypto.randomBytes(16).toString('hex').toUpperCase();
  const roundedAt = hourRoundedIso();

  store.ballots.push({
    id: crypto.randomUUID(),
    session_id: session.id,
    receipt_hash: receiptHash,
    rankings_json: JSON.stringify(sanitizedRankings),
    submitted_at: roundedAt,
  });

  appendAuditLog({
    session_id: session.id,
    actor_id: null,
    actor_role: 'voter',
    action: 'BALLOT_RECORDED',
    details_json: '{}',
    created_at: roundedAt,
  });

  res.json({
    outcome: 'vote_recorded_pending',
    receipt_hash: receiptHash,
    session_end_time: session.end_time,
    message: 'Your vote has been recorded. Final results are pending until the session concludes.',
  });
});

// --- Admin Endpoints ---
app.get('/api/admin/sessions', requireAdmin, (_req, res) => {
  const ordered = Array.from(store.votingSessions.values()).sort((a, b) =>
    b.created_at.localeCompare(a.created_at)
  );

  const sessions = ordered.map((rawSession) => {
    const s = syncSessionLifecycle(rawSession.id)!;
    const teams = (() => {
      try {
        const parsed = JSON.parse(s.teams_json || '["Independent"]');
        return Array.isArray(parsed) ? parsed : ['Independent'];
      } catch {
        return ['Independent'];
      }
    })();

    const tokensForSession = Array.from(store.voterTokens.values()).filter(
      (t) => t.session_id === s.id
    );
    const issued = tokensForSession.length;
    const voted = tokensForSession.filter((t) => t.status === 'voted').length;
    const ballotsCnt = store.ballots.filter((b) => b.session_id === s.id).length;

    return {
      ...s,
      teams,
      positions: getSessionSlate(s.id),
      tokens_issued: issued,
      tokens_voted: voted,
      ballots_recorded: ballotsCnt,
      turnout_pct: issued > 0 ? Math.round((voted / issued) * 1000) / 10 : 0.0,
    };
  });

  res.json({ sessions });
});

app.post('/api/admin/sessions', requireAdmin, (req: AuthenticatedRequest, res) => {
  try {
    const body = req.body ?? {};
    const tenantCode = cleanInput(String(body.tenant_code || '').toUpperCase(), 16);
    const title = cleanInput(body.title, 255);
    const organization = cleanInput(body.organization, 255);
    const locality = cleanInput(body.locality, 255);
    const description = cleanInput(body.description || '', 1000);

    if (tenantCode.length < 2 || title.length < 3 || organization.length < 2 || locality.length < 2) {
      res.status(422).json({ detail: 'Missing or invalid session metadata fields.' });
      return;
    }

    const existingCode = Array.from(store.votingSessions.values()).find(
      (s) => s.tenant_code === tenantCode
    );
    if (existingCode) {
      res.status(409).json({ detail: `Tenant code '${tenantCode}' already exists.` });
      return;
    }

    const startDt = parseIso(String(body.start_time || ''));
    const endDt = parseIso(String(body.end_time || ''));
    if (endDt.getTime() <= startDt.getTime()) {
      res.status(422).json({ detail: 'end_time must be after start_time' });
      return;
    }

    const positionsInput = Array.isArray(body.positions) ? body.positions : [];
    if (positionsInput.length === 0) {
      res.status(422).json({ detail: 'At least one position is required.' });
      return;
    }

    const now = utcNow();
    const initialStatus =
      now.getTime() >= endDt.getTime()
        ? 'completed'
        : now.getTime() >= startDt.getTime()
          ? 'active'
          : 'scheduled';

    const sessionId = crypto.randomUUID();
    const nowIso = isoNow();
    const actorSub = String(req.adminClaims?.sub || '');
    const rawTeams = Array.isArray(body.teams) ? body.teams : ['Independent'];
    const cleanTeams = rawTeams.map((t: unknown) => cleanInput(t, 120)).filter(Boolean);

    store.votingSessions.set(sessionId, {
      id: sessionId,
      tenant_code: tenantCode,
      title,
      organization,
      locality,
      description,
      start_time: startDt.toISOString(),
      end_time: endDt.toISOString(),
      status: initialStatus,
      teams_json: JSON.stringify(cleanTeams.length ? cleanTeams : ['Independent']),
      created_by: actorSub,
      created_at: nowIso,
    });

    positionsInput.forEach((pos: { title?: string; candidates?: Array<{ name?: string; party_or_slate?: string }> }, pIdx: number) => {
      const posId = crypto.randomUUID();
      store.positions.set(posId, {
        id: posId,
        session_id: sessionId,
        title: cleanInput(pos.title || '', 150),
        display_order: pIdx + 1,
      });

      const cands = Array.isArray(pos.candidates) ? pos.candidates : [];
      cands.forEach((cand, cIdx) => {
        const candId = crypto.randomUUID();
        store.candidates.set(candId, {
          id: candId,
          position_id: posId,
          session_id: sessionId,
          name: cleanInput(cand.name || '', 200),
          party_or_slate: cleanInput(cand.party_or_slate || 'Independent', 200) || 'Independent',
          platform: '',
          display_order: cIdx + 1,
        });
      });
    });

    appendAuditLog({
      session_id: sessionId,
      actor_id: actorSub,
      actor_role: 'admin',
      action: 'SESSION_CREATED',
      details_json: JSON.stringify({ title }),
      created_at: nowIso,
    });

    res.json({ session_id: sessionId, status: initialStatus });
  } catch (err) {
    res.status(422).json({ detail: err instanceof Error ? err.message : 'Invalid session payload' });
  }
});

app.patch('/api/admin/sessions/:session_id', requireAdmin, (req, res) => {
  const sessionId = getParam(req.params.session_id);
  const session = store.votingSessions.get(sessionId);
  if (!session) {
    res.status(404).json({ detail: 'Voting session not found' });
    return;
  }

  try {
    const body = req.body ?? {};
    const rawTeams = Array.isArray(body.teams) ? body.teams : ['Independent'];
    const cleanTeams = rawTeams.map((t: unknown) => cleanInput(t, 120)).filter(Boolean);
    const finalTeams = cleanTeams.length ? cleanTeams : ['Independent'];

    session.title = cleanInput(body.title, 255);
    session.organization = cleanInput(body.organization, 255);
    session.locality = cleanInput(body.locality, 255);
    session.start_time = parseIso(String(body.start_time)).toISOString();
    session.end_time = parseIso(String(body.end_time)).toISOString();
    session.teams_json = JSON.stringify(finalTeams);

    const teamRenames = (body.team_renames && typeof body.team_renames === 'object'
      ? body.team_renames
      : {}) as Record<string, string>;

    for (const cand of store.candidates.values()) {
      if (cand.session_id !== sessionId) continue;
      if (Object.prototype.hasOwnProperty.call(teamRenames, cand.party_or_slate)) {
        cand.party_or_slate = cleanInput(teamRenames[cand.party_or_slate], 120);
      }
    }

    const teamSet = new Set(finalTeams);
    for (const cand of store.candidates.values()) {
      if (cand.session_id === sessionId && !teamSet.has(cand.party_or_slate)) {
        cand.party_or_slate = 'Unassigned';
      }
    }

    const existingPosIds = new Set(
      Array.from(store.positions.values())
        .filter((p) => p.session_id === sessionId)
        .map((p) => p.id)
    );
    const keptIds = new Set<string>();
    const posInputs = Array.isArray(body.positions) ? body.positions : [];

    posInputs.forEach((p: { id?: string; title?: string }, idx: number) => {
      const pid = p.id;
      const title = cleanInput(p.title || '', 150);
      if (pid && existingPosIds.has(pid)) {
        const existing = store.positions.get(pid)!;
        existing.title = title;
        existing.display_order = idx + 1;
        keptIds.add(pid);
      } else {
        const newPid = crypto.randomUUID();
        store.positions.set(newPid, {
          id: newPid,
          session_id: sessionId,
          title,
          display_order: idx + 1,
        });
        keptIds.add(newPid);
      }
    });

    for (const goneId of existingPosIds) {
      if (!keptIds.has(goneId)) {
        store.positions.delete(goneId);
        for (const [cid, cand] of store.candidates.entries()) {
          if (cand.position_id === goneId) {
            store.candidates.delete(cid);
          }
        }
      }
    }

    res.json({ updated: true });
  } catch (err) {
    res.status(422).json({ detail: err instanceof Error ? err.message : 'Invalid update payload' });
  }
});

app.post('/api/admin/sessions/:session_id/close', requireAdmin, (req: AuthenticatedRequest, res) => {
  const sessionId = getParam(req.params.session_id);
  const session = store.votingSessions.get(sessionId);
  if (!session) {
    res.status(404).json({ detail: 'Voting session not found' });
    return;
  }

  const nowIso = isoNow();
  session.status = 'completed';
  session.end_time = nowIso;

  appendAuditLog({
    session_id: sessionId,
    actor_id: String(req.adminClaims?.sub || ''),
    actor_role: 'admin',
    action: 'SESSION_CLOSED',
    details_json: '{}',
    created_at: nowIso,
  });

  res.json({ status: 'completed' });
});

app.delete('/api/admin/sessions/:session_id', requireAdmin, (req, res) => {
  const sessionId = getParam(req.params.session_id);
  store.votingSessions.delete(sessionId);

  for (const [pid, pos] of store.positions.entries()) {
    if (pos.session_id === sessionId) store.positions.delete(pid);
  }
  for (const [cid, cand] of store.candidates.entries()) {
    if (cand.session_id === sessionId) store.candidates.delete(cid);
  }
  for (const [tid, tok] of store.voterTokens.entries()) {
    if (tok.session_id === sessionId) store.voterTokens.delete(tid);
  }
  store.ballots = store.ballots.filter((b) => b.session_id !== sessionId);
  for (const log of store.auditLogs) {
    if (log.session_id === sessionId) log.session_id = null;
  }

  res.json({ deleted: true });
});

app.post('/api/admin/sessions/:session_id/candidates', requireAdmin, (req, res) => {
  const sessionId = getParam(req.params.session_id);
  const positionId = req.body?.position_id;
  if (!positionId || typeof positionId !== 'string') {
    res.status(422).json({ detail: 'position_id is required' });
    return;
  }

  const name = cleanInput(req.body?.name || '', 200);
  if (!name) {
    res.status(422).json({ detail: 'Candidate name is required' });
    return;
  }

  const cid = crypto.randomUUID();
  store.candidates.set(cid, {
    id: cid,
    position_id: positionId,
    session_id: sessionId,
    name,
    party_or_slate: cleanInput(req.body?.party_or_slate || 'Independent', 200) || 'Independent',
    platform: '',
    display_order: 99,
  });

  res.json({ id: cid });
});

app.delete('/api/admin/candidates/:candidate_id', requireAdmin, (req, res) => {
  store.candidates.delete(getParam(req.params.candidate_id));
  res.json({ deleted: true });
});

app.post('/api/admin/tokens', requireAdmin, (req: AuthenticatedRequest, res) => {
  const sessionId = String(req.body?.session_id || '');
  const count = Math.min(Math.max(Number(req.body?.count ?? 5), 1), 50);

  const session = syncSessionLifecycle(sessionId);
  if (!session) {
    res.status(404).json({ detail: 'Voting session not found' });
    return;
  }

  const generated: Array<{ id: string; voter_id: string; token_key: string; status: string }> = [];
  const nowIso = isoNow();
  const actorSub = String(req.adminClaims?.sub || '');

  for (let i = 0; i < count; i++) {
    const raw = generateVoterToken(session.tenant_code);
    const tHash = hashVoterToken(raw);
    const tId = crypto.randomUUID();
    const voterId = `VTR-${session.tenant_code.slice(0, 5)}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

    store.voterTokens.set(tId, {
      id: tId,
      voter_id: voterId,
      token_hash: tHash,
      token_prefix: raw.slice(0, 16),
      session_id: session.id,
      issued_by: actorSub,
      status: 'unused',
      active_lock_id: null,
      locked_at: null,
      voted_at: null,
      completed_before_deadline: null,
      created_at: nowIso,
    });

    generated.push({ id: tId, voter_id: voterId, token_key: raw, status: 'unused' });
  }

  appendAuditLog({
    session_id: session.id,
    actor_id: actorSub,
    actor_role: 'admin',
    action: 'TOKENS_GENERATED',
    details_json: JSON.stringify({ count }),
    created_at: nowIso,
  });

  res.json({ session_id: session.id, generated_tokens: generated });
});

app.get('/api/admin/tokens/:session_id', requireAdmin, (req, res) => {
  const sessionId = getParam(req.params.session_id);
  const session = syncSessionLifecycle(sessionId);
  if (!session) {
    res.status(404).json({ detail: 'Voting session not found' });
    return;
  }

  const tokens = Array.from(store.voterTokens.values())
    .filter((t) => t.session_id === sessionId)
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
    .map((vt) => ({
      id: vt.id,
      voter_id: vt.voter_id,
      token_prefix: vt.token_prefix,
      status: vt.status,
      locked_at: vt.locked_at,
      voted_at: vt.voted_at,
      completed_before_deadline: vt.completed_before_deadline,
      created_at: vt.created_at,
    }));

  res.json({ tokens });
});

app.get('/api/admin/results/:session_id', requireAdmin, (req, res) => {
  const sessionId = getParam(req.params.session_id);
  const session = syncSessionLifecycle(sessionId);
  if (!session) {
    res.status(404).json({ detail: 'Voting session not found' });
    return;
  }

  res.json({
    session,
    results: computeSessionResults(sessionId),
  });
});

app.get('/api/admin/audit-logs', requireAdmin, (req, res) => {
  const rawLimit = Number(req.query.limit ?? 100);
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 500) : 100;

  const logs = [...store.auditLogs]
    .sort((a, b) => b.id - a.id)
    .slice(0, limit)
    .map((al) => ({
      ...al,
      session_title: al.session_id ? store.votingSessions.get(al.session_id)?.title ?? null : null,
    }));

  res.json({ audit_logs: logs });
});

// --- Frontend Static HTML Routes ---
const rootDir = process.cwd();

app.get('/', (_req, res) => {
  const p = path.join(rootDir, 'voter_site', 'index.html');
  if (fs.existsSync(p)) {
    res.type('html').send(fs.readFileSync(p, 'utf-8'));
  } else {
    res.type('html').send('<h1>BOTO Voter Site</h1>');
  }
});

app.get('/admin-portal', (_req, res) => {
  const p = path.join(rootDir, 'admin_site', 'index.html');
  if (fs.existsSync(p)) {
    res.type('html').send(fs.readFileSync(p, 'utf-8'));
  } else {
    res.type('html').send('<h1>BOTO Admin Site</h1>');
  }
});

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, '0.0.0.0', () => {
  console.log(`[BOTO] Server listening on http://0.0.0.0:${PORT}`);
});
