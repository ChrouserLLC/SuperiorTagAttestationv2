/**
 * POST /api/verify
 *
 * Receives the attestation token from the client, verifies it server-side with
 * Meta, and returns a minimal verdict. The raw token and Meta's raw response
 * never leave this function.
 *
 * Body: { sessionId: string, nonce: string, token: string }
 * Returns: { verdict: string, reason: string, sessionId: string }
 */

const { consumeNonce, kvConfigured } = require('../lib/nonceStore');
const { verifyWithMeta, evaluateClaims } = require('../lib/metaVerify');
const { getConfig, VERDICT, isPassing } = require('../lib/policy');

const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 20;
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
    return res.status(429).json({ verdict: VERDICT.UNAVAILABLE, reason: 'RATE_LIMITED' });
  }

  const config = getConfig();
  const { sessionId, nonce, token } = req.body || {};

  // Input validation.
  if (typeof token !== 'string' || token.length < 20 || token.length > 8192) {
    return res.status(400).json({ verdict: VERDICT.INVALID_ATTESTATION, reason: 'BAD_TOKEN' });
  }
  if (typeof nonce !== 'string' || nonce.length < 16) {
    return res.status(400).json({ verdict: VERDICT.INVALID_ATTESTATION, reason: 'BAD_NONCE' });
  }

  // Explicit dev bypass. Server-side, and only when explicitly enabled.
  if (config.devBypass) {
    return res.status(200).json({
      verdict: VERDICT.VERIFIED,
      reason: 'DEV_BYPASS',
      sessionId: sessionId || null,
    });
  }

  // 1. Claim the nonce (single-use).
  let claim;
  try {
    claim = await consumeNonce(nonce, sessionId);
  } catch (err) {
    console.error('[verify] nonce store error:', err && err.message);
    return res.status(503).json({ verdict: VERDICT.UNAVAILABLE, reason: 'NONCE_STORE_UNAVAILABLE' });
  }
  if (!claim.ok) {
    // An unknown/used nonce is a replay attempt or a bug. Either way: invalid.
    return res.status(400).json({ verdict: VERDICT.INVALID_ATTESTATION, reason: claim.reason });
  }

  // 2. Verify with Meta.
  const result = await verifyWithMeta(token, config);

  if (!result.ok) {
    // Temporary failures -> UNAVAILABLE, subject to fail-open/closed policy.
    const transient = ['META_TIMEOUT', 'META_UNREACHABLE', 'META_REJECTED'];
    if (transient.includes(result.reason)) {
      const verdict = config.failMode === 'open' ? VERDICT.VERIFIED : VERDICT.UNAVAILABLE;
      return res.status(200).json({
        verdict,
        reason: verdict === VERDICT.VERIFIED ? 'FAIL_OPEN' : result.reason,
        sessionId: sessionId || null,
      });
    }
    // MALFORMED_RESPONSE / MISSING_CREDENTIALS are real problems.
    return res.status(200).json({
      verdict: VERDICT.INVALID_ATTESTATION,
      reason: result.reason,
      sessionId: sessionId || null,
    });
  }

  // 3. Apply our policy to Meta's claims.
  const { verdict, reason } = evaluateClaims(result.claims, nonce, config);

  // Log the decision, not the token.
  console.log(
    `[verify] verdict=${verdict} reason=${reason} session=${sessionId || '-'} ` +
    `app_state=${result.claims.app_integrity_state} device_state=${result.claims.device_integrity_state}`
  );

  return res.status(200).json({
    verdict,
    reason,
    sessionId: sessionId || null,
    access: isPassing(verdict),
  });
};
