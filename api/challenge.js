/**
 * POST /api/challenge
 *
 * Issues a single-use, expiring challenge nonce for the client to pass to
 * Oculus.Platform.DeviceApplicationIntegrity.GetIntegrityToken(nonce).
 *
 * Body: { sessionId: string }
 * Returns: { nonce: string, expiresIn: number }
 */

const crypto = require('crypto');
const { issueNonce, kvConfigured } = require('../lib/nonceStore');
const { getConfig, VERDICT } = require('../lib/policy');

// Simple per-IP rate limit (in-memory; adequate for a single-region demo).
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 30;
const hits = new Map();

function rateLimited(ip) {
  const now = Date.now();
  const entry = hits.get(ip) || { count: 0, resetAt: now + RATE_WINDOW_MS };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + RATE_WINDOW_MS;
  }
  entry.count += 1;
  hits.set(ip, entry);
  return entry.count > RATE_MAX;
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }

  const ip =
    (req.headers['x-forwarded-for'] || '').toString().split(',')[0].trim() ||
    req.socket?.remoteAddress ||
    'unknown';

  if (rateLimited(ip)) {
    return res.status(429).json({ error: 'RATE_LIMITED' });
  }

  const config = getConfig();
  const sessionId =
    typeof req.body?.sessionId === 'string' && req.body.sessionId.length > 0
      ? req.body.sessionId
      : crypto.randomUUID();

  // Fail safe: never mint challenges we cannot verify.
  if (!config.metaAppId || !config.metaAppSecret) {
    return res.status(503).json({
      verdict: VERDICT.UNAVAILABLE,
      error: 'SERVER_NOT_CONFIGURED',
    });
  }

  try {
    const nonce = await issueNonce(sessionId, config.nonceTtlSeconds);
    if (!kvConfigured() && process.env.NODE_ENV === 'production') {
      // Loudly warn: in-memory nonces will not work across serverless instances.
      console.warn('[challenge] WARNING: KV not configured; using in-memory nonce store. Not production-safe.');
    }
    return res.status(200).json({
      nonce,
      sessionId,
      expiresIn: config.nonceTtlSeconds,
    });
  } catch (err) {
    console.error('[challenge] nonce issue failed:', err && err.message);
    return res.status(503).json({
      verdict: VERDICT.UNAVAILABLE,
      error: 'NONCE_STORE_UNAVAILABLE',
    });
  }
};
