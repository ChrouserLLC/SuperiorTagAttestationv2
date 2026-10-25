/**
 * Single-use, expiring challenge nonce store.
 *
 * Two transports, chosen at runtime:
 *
 *   1. REDIS_URL  - a real TCP Redis (e.g. Vercel Marketplace / Redis Cloud).
 *      Handled by the `redis` client. This is what the connected store provides.
 *
 *   2. KV_REST_API_URL + KV_REST_API_TOKEN - a REST endpoint (Upstash style),
 *      handled by the hand-rolled fetch client below.
 *
 * Neither configured => in-process Map. THAT IS ONLY SAFE ON A SINGLE INSTANCE.
 * Vercel functions are not shared, so /api/challenge and /api/verify can land on
 * different instances and the nonce will look unknown, which fails attestation.
 */

const crypto = require('crypto');

const IN_MEMORY = new Map();
const MAX_ENTRIES = 10000;

// Lazily created so a function instance that never touches a nonce never opens
// a socket. Held at module scope so warm invocations reuse one connection.
let redisClient = null;
let redisConnecting = null;

function kvConfigured() {
  return !!(
    process.env.REDIS_URL ||
    (process.env.KV_REST_API_URL && process.env.KV_REST_API_TOKEN)
  );
}

/** Returns a connected node-redis client, or null when not usable. */
async function getRedis() {
  if (!process.env.REDIS_URL) return null;
  if (redisClient && redisClient.isOpen) return redisClient;

  if (!redisClient) {
    // Required lazily: a function instance that never issues a nonce should not
    // pay for loading the client, and a bad REDIS_URL must not break require().
    const { createClient } = require('redis');
    redisClient = createClient({
      url: process.env.REDIS_URL,
      // Fail fast rather than queueing forever behind an unreachable store.
      socket: { connectTimeout: 3000, reconnectStrategy: false },
    });
    redisClient.on('error', () => { /* surfaced by the failing command below */ });
  }

  // Guard against two concurrent invocations both calling connect().
  if (!redisConnecting) {
    redisConnecting = redisClient.connect().catch((e) => {
      redisClient = null;
      throw e;
    }).finally(() => { redisConnecting = null; });
  }
  await redisConnecting;
  return redisClient;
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

  if (process.env.REDIS_URL) {
    const r = await getRedis();
    await r.set(`nonce:${nonce}`, JSON.stringify(record), { EX: ttlSeconds });
  } else if (kvConfigured()) {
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

  if (process.env.REDIS_URL) {
    const r = await getRedis();
    // GET and DEL in one MULTI transaction, so the read and the delete are
    // atomic. A separate GET then DEL let two requests racing with the same
    // nonce both read it before either deleted it - both would pass.
    const [raw, deleted] = await r.multi().get(`nonce:${nonce}`).del(`nonce:${nonce}`).exec();
    if (!raw || Number(deleted) !== 1) return { ok: false, reason: 'NONCE_UNKNOWN_OR_USED' };
    try {
      record = JSON.parse(raw);
    } catch (e) {
      return { ok: false, reason: 'NONCE_CORRUPT' };
    }
  } else if (kvConfigured()) {
    const raw = await kvGetDel(`nonce:${nonce}`);
    if (!raw) return { ok: false, reason: 'NONCE_UNKNOWN_OR_USED' };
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
  const data = await res.json().catch(() => null);
  return data ? Number(data.result) : 0;
}

/**
 * Atomically read-and-delete. Uses GETDEL (one command, so two racing
 * requests cannot both get the value). If the store does not support GETDEL,
 * falls back to GET + DEL and only accepts the value when OUR delete is the
 * one that removed the key (DEL returns 1 for exactly one of the racers).
 */
async function kvGetDel(key) {
  const res = await fetch(`${process.env.KV_REST_API_URL}/getdel/${encodeURIComponent(key)}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.KV_REST_API_TOKEN}` },
  });
  if (res.ok) {
    const data = await res.json();
    return data ? data.result : null;
  }
  if (res.status >= 500) throw new Error(`KV_GETDEL_${res.status}`);

  const raw = await kvGet(key);
  if (!raw) return null;
  const removed = await kvDel(key);
  return removed === 1 ? raw : null;
}

module.exports = { issueNonce, consumeNonce, generateNonce, kvConfigured };
