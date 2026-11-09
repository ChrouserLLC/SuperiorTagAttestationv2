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
const wh = require('../lib/webhookLog');
const { clientIp } = require('../lib/clientIp');

// Nonce/attestation-flow diagnostics land in the App Lab channel alongside the
// verify events, so one channel tells the whole story of a failed launch.
const applab = {
  info: (event, data) => wh.info(event, data, wh.channelUrl('applab')),
  warn: (event, data) => wh.warn(event, data, wh.channelUrl('applab')),
  error: (event, data) => wh.error(event, data, wh.channelUrl('applab')),
};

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
  // A nonce is single-use and short-lived: no proxy or browser may cache it.
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    applab.warn('challenge.bad_method', { remote: req.socket && req.socket.remoteAddress });
    return res.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }

  const ip = clientIp(req);

  if (rateLimited(ip)) {
    applab.warn('challenge.rate_limited', { ip });
    return res.status(429).json({ error: 'RATE_LIMITED' });
  }

  const config = getConfig();

  // The session id becomes part of the KV key, so bound it instead of trusting
  // the client: an unbounded string is both a storage and a log-injection risk.
  const requestedSession =
    typeof req.body?.sessionId === 'string' ? req.body.sessionId.trim() : '';
  const sessionId =
    requestedSession.length > 0 && requestedSession.length <= 128 && /^[A-Za-z0-9:_-]+$/.test(requestedSession)
      ? requestedSession
      : crypto.randomUUID();

  // Fail safe: never mint challenges we cannot verify.
  if (!config.metaAppId || !config.metaAppSecret) {
    applab.error('challenge.server_not_configured', { sessionId, ip });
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
      applab.warn('challenge.kv_missing', { sessionId, note: 'in-memory nonce store, not production-safe' });
    }
    // The nonce itself is not logged: it is only useful to an attacker before it is used.
    applab.info('challenge.issued', { sessionId, ip, ttl: config.nonceTtlSeconds, kv: kvConfigured() });
    return res.status(200).json({
      nonce,
      sessionId,
      expiresIn: config.nonceTtlSeconds,
    });
  } catch (err) {
    console.error('[challenge] nonce issue failed:', err && err.message);
    applab.error('challenge.issue_failed', { sessionId, ip, error: err && err.message });
    return res.status(503).json({
      verdict: VERDICT.UNAVAILABLE,
      error: 'NONCE_STORE_UNAVAILABLE',
    });
  }
};
