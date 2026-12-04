import crypto from 'node:crypto';

let cachedDevSecret: string | null = null;
let warnedMissingSecret = false;
let warnedMissingAdmin = false;

export function getSecretKey(): string {
  const envKey = process.env.BOTO_SECRET_KEY?.trim();
  if (envKey) return envKey;
  if (!cachedDevSecret) {
    cachedDevSecret = crypto.randomBytes(32).toString('hex');
  }
  if (!warnedMissingSecret) {
    warnedMissingSecret = true;
    console.warn('[BOTO] BOTO_SECRET_KEY not set — using ephemeral session secret.');
  }
  return cachedDevSecret;
}

export function getAdminKey(): string {
  const envKey = process.env.BOTO_ADMIN_KEY?.trim();
  if (envKey) return envKey;
  if (!warnedMissingAdmin) {
    warnedMissingAdmin = true;
    console.warn('[BOTO] BOTO_ADMIN_KEY not set — using fallback dev key "BOTO-DEV-ADMIN-2026".');
  }
  return 'BOTO-DEV-ADMIN-2026';
}

export function cleanInput(value: unknown, maxLen = 500): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim().replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
  return cleaned.slice(0, maxLen);
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const dk = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `${salt}$${dk.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  try {
    const idx = storedHash.indexOf('$');
    if (idx === -1) return false;
    const salt = storedHash.slice(0, idx);
    const expectedHex = storedHash.slice(idx + 1);
    const dk = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (dk.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(dk, expectedBuf);
  } catch {
    return false;
  }
}

export function hashVoterToken(rawToken: string): string {
  const normalized = rawToken.trim().toUpperCase();
  return crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
}

export function generateVoterToken(tenantCode: string): string {
  const code = tenantCode.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6) || 'BOTO';
  const part1 = crypto.randomBytes(4).toString('hex').toUpperCase();
  const part2 = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `BOTO-${code}-${part1}-${part2}`;
}

function sortedJsonStringify(obj: Record<string, unknown>): string {
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    sorted[key] = obj[key];
  }
  return JSON.stringify(sorted);
}

export function createAccessToken(payload: Record<string, unknown>, ttlSeconds = 3600 * 8): string {
  const data: Record<string, unknown> = { ...payload, exp: Math.floor(Date.now() / 1000) + ttlSeconds };
  const raw = Buffer.from(sortedJsonStringify(data), 'utf8');
  const sig = crypto.createHmac('sha256', getSecretKey()).update(raw).digest('hex');
  return `${raw.toString('hex')}.${sig}`;
}

export function verifyAccessToken(token: string): Record<string, unknown> | null {
  try {
    const dotIdx = token.indexOf('.');
    if (dotIdx === -1) return null;
    const rawHex = token.slice(0, dotIdx);
    const sig = token.slice(dotIdx + 1);
    const raw = Buffer.from(rawHex, 'hex');
    const expectedSig = crypto.createHmac('sha256', getSecretKey()).update(raw).digest('hex');
    const sigBuf = Buffer.from(sig, 'utf8');
    const expectedBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
      return null;
    }
    const data = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
    const exp = typeof data.exp === 'number' ? data.exp : 0;
    if (exp < Date.now() / 1000) {
      return null;
    }
    return data;
  } catch {
    return null;
  }
}
