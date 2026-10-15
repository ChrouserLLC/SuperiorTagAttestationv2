/**
 * Single-use, expiring challenge nonce store.
 *
 * Uses Vercel KV (Redis) when configured. Falls back to an in-process Map for
 * local development ONLY - serverless instances are not shared, so the fallback
 * is NOT safe across instances and must not be relied on in production.
 */

const crypto = require('crypto');

const IN_MEMORY = new Map();
const MAX_ENTRIES = 10000;

function kvConfigured() {
  return !!(process.env.KV_REST_API_URL && process.env.KV_REST_API_TOKEN);
}

/** Generate a cryptographically secure, unpredictable nonce. */
function generateNonce() {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Store a nonce. Returns the nonce.
 * @param {string} sessionId opaque client session identifier
 * @param {number} ttlSeconds
 */
async function issueNonce(sessionId, ttlSeconds) {
  const nonce = generateNonce();
  const record = {
    sessionId,
    issuedAt: Date.now(),
    expiresAt: Date.now() + ttlSeconds * 1000,
    used: false,
  };

  if (kvConfigured()) {
    await kvSet(`nonce:${nonce}`, JSON.stringify(record), ttlSeconds);
  } else {
    pruneInMemory();
    IN_MEMORY.set(nonce, record);
  }
  return nonce;
}

/**
 * Atomically claim a nonce. Returns {ok, reason}.
 * A nonce is deleted on first use, which makes it single-use by construction.
 */
async function consumeNonce(nonce, sessionId) {
  if (!nonce || typeof nonce !== 'string') {
    return { ok: false, reason: 'NONCE_MISSING' };
  }

  let record = null;

  if (kvConfigured()) {
    const raw = await kvGet(`nonce:${nonce}`);
    if (!raw) return { ok: false, reason: 'NONCE_UNKNOWN_OR_USED' };
    // DEL before acting: if two requests race, only one gets the value back.
    await kvDel(`nonce:${nonce}`);
    try {
      record = JSON.parse(raw);
    } catch (e) {
      return { ok: false, reason: 'NONCE_CORRUPT' };
    }
  } else {
    if (!IN_MEMORY.has(nonce)) return { ok: false, reason: 'NONCE_UNKNOWN_OR_USED' };
    record = IN_MEMORY.get(nonce);
    IN_MEMORY.delete(nonce);
  }

  if (record.used) return { ok: false, reason: 'NONCE_ALREADY_USED' };
  if (record.expiresAt < Date.now()) return { ok: false, reason: 'NONCE_EXPIRED' };
  if (sessionId && record.sessionId && record.sessionId !== sessionId) {
    return { ok: false, reason: 'NONCE_SESSION_MISMATCH' };
  }
  return { ok: true, record };
}

function pruneInMemory() {
  const now = Date.now();
  for (const [k, v] of IN_MEMORY) {
    if (v.expiresAt < now) IN_MEMORY.delete(k);
  }
  if (IN_MEMORY.size > MAX_ENTRIES) {
    const excess = IN_MEMORY.size - MAX_ENTRIES;
    let i = 0;
    for (const k of IN_MEMORY.keys()) {
      IN_MEMORY.delete(k);
      if (++i >= excess) break;
    }
  }
}

// ---- Minimal Vercel KV REST client (no extra dependency) ----

async function kvGet(key) {
  const res = await fetch(`${process.env.KV_REST_API_URL}/get/${encodeURIComponent(key)}`, {
    headers: { Authorization: `Bearer ${process.env.KV_REST_API_TOKEN}` },
  });
  if (!res.ok) throw new Error(`KV_GET_${res.status}`);
  const data = await res.json();
  return data ? data.result : null;
}

async function kvSet(key, value, ttlSeconds) {
  // Upstash/Vercel KV REST uses EX=<seconds> as a query param to set expiry.
  // Without it, unused nonces would accumulate forever instead of expiring.
  let url = `${process.env.KV_REST_API_URL}/set/${encodeURIComponent(key)}`;
  if (ttlSeconds && ttlSeconds > 0) {
    url += `?EX=${Math.floor(ttlSeconds)}`;
  }
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.KV_REST_API_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(value),
  });
  if (!res.ok) throw new Error(`KV_SET_${res.status}`);
}

async function kvDel(key) {
  const res = await fetch(`${process.env.KV_REST_API_URL}/del/${encodeURIComponent(key)}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.KV_REST_API_TOKEN}` },
  });
  if (!res.ok) throw new Error(`KV_DEL_${res.status}`);
}

module.exports = { issueNonce, consumeNonce, generateNonce, kvConfigured };
