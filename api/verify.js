/**
 * POST /api/verify
 *
 * Receives the attestation token from the client, verifies it server-side with
 * Meta, and returns a minimal verdict. The raw token and Meta's raw response
 * never leave this function.
 *
 * Body: { sessionId: string, nonce: string, token: string, legacyTicket?: string }
 * Returns: { verdict, reason, sessionId, access, playfab? }
 *
 * When the verdict is VERIFIED and PlayFab is configured, `playfab` carries a
 * PlayFab session created server-side for the attested device (see
 * lib/playfab.js). That is the ONLY way the game gets a PlayFab session, so a
 * client that skips attestation cannot log in.
 */

const { consumeNonce, kvConfigured, markAttested } = require('../lib/nonceStore');

// How long a passed attestation lets the account into Photon (seconds).
const ATTESTED_TTL_SECONDS = Number(process.env.ATTESTED_TTL_SECONDS) > 0 ? Number(process.env.ATTESTED_TTL_SECONDS) : 26 * 3600;
const { verifyWithMeta, evaluateClaims } = require('../lib/metaVerify');
const { getConfig, VERDICT, isPassing } = require('../lib/policy');
const wh = require('../lib/webhookLog');
const { clientIp } = require('../lib/clientIp');
const playfab = require('../lib/playfab');
const { validateUserProof } = require('../lib/metaUser');

// Attestation diagnostics belong in the App Lab channel: the in-game failure
// text tells players and operators to check exactly that log, so sending these
// to the shared webhook would make that instruction a lie.
const applab = {
  info: (event, data) => wh.info(event, data, wh.channelUrl('applab')),
  warn: (event, data) => wh.warn(event, data, wh.channelUrl('applab')),
  error: (event, data) => wh.error(event, data, wh.channelUrl('applab')),
  notify: (event, level, data) => wh.notify(event, level, data, wh.channelUrl('applab')),
};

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

// Who is on a non-App-Lab build: their PlayFab account (from the old session ticket the
// game sends along), Meta user ID, and what Meta said about the APK. The session ticket is
// shortened so the channel can't be used to log in as the player.
async function reportNotOnAppLab({ sessionId, ip, reason, claims, legacyTicket, metaUserId }) {
  let playFabId = null, displayName = null, ticketExpired = null;
  if (playfab.configured() && typeof legacyTicket === 'string' && legacyTicket.length > 0 && legacyTicket.length < 4096) {
    try {
      const auth = await playfab.serverCall('AuthenticateSessionTicket', { SessionTicket: legacyTicket });
      if (auth.ok && auth.data && auth.data.UserInfo) {
        playFabId = auth.data.UserInfo.PlayFabId || null;
        displayName = (auth.data.UserInfo.TitleInfo && auth.data.UserInfo.TitleInfo.DisplayName) || null;
        ticketExpired = !!auth.data.IsSessionTicketExpired;
      }
    } catch (e) { /* still report what we have */ }
  }
  const ticket = typeof legacyTicket === 'string' && legacyTicket.length > 0
    ? legacyTicket.slice(0, 12) + '...' + legacyTicket.slice(-4) + ' (' + legacyTicket.length + ' chars)'
    : null;
  await wh.notify('player.not_on_applab', 'WARN', {
    playFabId,
    displayName,
    metaUserId: metaUserId ? String(metaUserId) : null,
    session_ticket_short: ticket,
    session_ticket_expired: ticketExpired,
    reason,
    app_integrity_state: claims ? claims.app_integrity_state : null,
    device_integrity_state: claims ? claims.device_integrity_state : null,
    package_id: claims ? claims.package_id : null,
    version: claims ? claims.version : null,
    sessionId: sessionId || null,
    ip,
  }, wh.channelUrl('notapplab'));
}

module.exports = async function handler(req, res) {
  // The verdict is per-request and must never be cached anywhere.
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }

  const ip = clientIp(req);

  if (rateLimited(ip)) {
    applab.warn('verify.rate_limited', { ip });
    return res.status(429).json({ verdict: VERDICT.UNAVAILABLE, reason: 'RATE_LIMITED' });
  }

  const config = getConfig();
  const { sessionId, nonce, token, legacyTicket, metaUserId, userProof } = req.body || {};

  // Input validation.
  if (typeof token !== 'string' || token.length < 20 || token.length > 8192) {
    // Log the SHAPE of the body we actually received. BAD_TOKEN is otherwise
    // indistinguishable from "Meta returned junk", and the two have completely
    // different fixes. Never log the token itself.
    const shape = {
      sessionId,
      ip,
      tokenType: typeof token,
      tokenLen: typeof token === 'string' ? token.length : null,
      bodyKeys: Object.keys(req.body || {}),
      bodyType: Array.isArray(req.body) ? 'array' : typeof req.body,
      rawBodyLen: typeof req.rawBody === 'string' ? req.rawBody.length : (req.rawBody ? req.rawBody.length : null),
      rawBodyHead: typeof req.rawBody === 'string' ? req.rawBody.slice(0, 120) : null,
      // Transport-level evidence. bodyKeys:[] means the parsed body was empty,
      // which is either "client sent zero bytes" or "bytes arrived but were not
      // parsed". Content-Length and Transfer-Encoding separate those two.
      contentLength: req.headers['content-length'] || null,
      contentType: req.headers['content-type'] || null,
      transferEncoding: req.headers['transfer-encoding'] || null,
      userAgent: (req.headers['user-agent'] || '').toString().slice(0, 80) || null,
      rawBodyType: typeof req.rawBody,
    };
    applab.warn('verify.bad_token', shape);
    return res.status(400).json({ verdict: VERDICT.INVALID_ATTESTATION, reason: 'BAD_TOKEN' });
  }
  if (typeof nonce !== 'string' || nonce.length < 16) {
    applab.warn('verify.bad_nonce', { sessionId, ip, nonceType: typeof nonce, nonceLen: typeof nonce === 'string' ? nonce.length : null });
    return res.status(400).json({ verdict: VERDICT.INVALID_ATTESTATION, reason: 'BAD_NONCE' });
  }

  // Explicit dev bypass. Server-side, and only when explicitly enabled.
  if (config.devBypass) {
    applab.warn('verify.dev_bypass', { sessionId, ip, note: 'returned VERIFIED without checking Meta' });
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
    applab.warn('verify.nonce_rejected', { sessionId, ip, reason: claim.reason });
    return res.status(400).json({ verdict: VERDICT.INVALID_ATTESTATION, reason: claim.reason });
  }

  // 2. Verify with Meta.
  const result = await verifyWithMeta(token, config);
  applab.info('verify.meta_result', {
    sessionId,
    ip,
    ok: result.ok,
    reason: result.reason,
    status: result.status,
    // Meta's own message ("success" / "invalid signature" / "token expired").
    // Without it a rejection is indistinguishable from a response-shape change.
    meta_message: result.metaMessage || null,
    // Top-level keys of Meta's response. Keys only, never values.
    response_keys: (result.bodyKeys || []).join(', ') || null,
    app_integrity_state: result.claims ? result.claims.app_integrity_state : null,
    device_integrity_state: result.claims ? result.claims.device_integrity_state : null,
    package_id: result.claims ? result.claims.package_id : null,
    version: result.claims ? result.claims.version : null,
    // Public certificate hash. Needed once to set EXPECTED_CERT_SHA256;
    // never log the device unique_id next to it.
    package_cert_sha256_digest:
      result.claims && result.claims.package_cert_sha256_digest !== undefined
        ? JSON.stringify(result.claims.package_cert_sha256_digest)
        : null,
    security_update_pending_days:
      result.claims && result.claims.security_update_pending_days !== undefined
        ? result.claims.security_update_pending_days
        : null,
    // Presence only. The unique_id is a device identifier; never log the value.
    device_id_present: !!(result.claims && result.claims.unique_id),
  });

  if (!result.ok) {
    // Temporary failures -> UNAVAILABLE, subject to fail-open/closed policy.
    // Only failures that say nothing about the token count as transient. A
    // 4xx META_REJECTED is Meta refusing THIS token (forged, malformed, wrong
    // app); treating it as transient meant FAIL_MODE=open turned any garbage
    // token into VERIFIED.
    const transient =
      result.reason === 'META_TIMEOUT' ||
      result.reason === 'META_UNREACHABLE' ||
      (result.reason === 'META_REJECTED' &&
        (result.status === 429 || (typeof result.status === 'number' && result.status >= 500)));
    if (transient) {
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
  let { verdict, reason } = evaluateClaims(result.claims, nonce, config);

  // Meta recommends checking the token was created recently. The token must
  // have been made after we issued its nonce (allowing for clock skew).
  if (
    verdict === VERDICT.VERIFIED &&
    typeof result.claims.timestamp === 'number' &&
    claim.record && typeof claim.record.issuedAt === 'number' &&
    result.claims.timestamp * 1000 < claim.record.issuedAt - 120000
  ) {
    verdict = VERDICT.INVALID_ATTESTATION;
    reason = 'TOKEN_OLDER_THAN_NONCE';
  }

  // Log the decision, not the token.
  console.log(
    `[verify] verdict=${verdict} reason=${reason} session=${sessionId || '-'} ` +
    `app_state=${result.claims.app_integrity_state} device_state=${result.claims.device_integrity_state}`
  );

  // The single most useful line for diagnosing an App Lab build: it reports the
  // exact app_integrity_state Meta returned. If that is not StoreRecognized the
  // client is blocked and no client-side change can fix it.
  const level = verdict === VERDICT.VERIFIED ? 'INFO' : 'WARN';
  applab.notify(`verify.${verdict}`, level, {
    sessionId,
    ip,
    verdict,
    reason,
    access: isPassing(verdict),
    // Present on both success and failure paths, so this line alone says whether
    // Meta accepted the token and what state it reported.
    meta_message: result.metaMessage || null,
    app_integrity_state: result.claims.app_integrity_state,
    device_integrity_state: result.claims.device_integrity_state,
    package_id: result.claims.package_id,
    version: result.claims.version,
  });

  // Not the App Lab build (a sideloaded / modified APK): report who it is to #not-on-applab.
  if (verdict === VERDICT.UNRECOGNIZED_APPLICATION) {
    await reportNotOnAppLab({ sessionId, ip, reason, claims: result.claims, legacyTicket, metaUserId });
  }

  const body = {
    verdict,
    reason,
    sessionId: sessionId || null,
    access: isPassing(verdict),
  };

  // 4. Passed: log the attested device into PlayFab, server-side.
  if (isPassing(verdict) && playfab.configured()) {
    // Key the account on the Meta user ID when Meta confirms it. The attested
    // unique_id is refreshed by Meta every 30 days, so it is only a fallback.
    let confirmedUserId = null;
    if (metaUserId !== undefined || userProof !== undefined) {
      const user = await validateUserProof(String(metaUserId || ''), userProof, config);
      if (user.ok) confirmedUserId = String(metaUserId);
      applab.notify('verify.user_proof', user.ok ? 'INFO' : 'WARN', { sessionId, ok: user.ok, reason: user.reason });
    } else {
      applab.warn('verify.no_user_proof', { sessionId, note: 'old client; account keyed on the 30-day device ID' });
    }

    const session = await playfab.loginAttestedDevice(result.claims.unique_id, legacyTicket, confirmedUserId);
    applab.notify('verify.playfab_login', session.ok ? 'INFO' : 'WARN', {
      sessionId,
      ok: session.ok,
      error: session.ok ? null : session.error,
      newlyCreated: session.ok ? session.newlyCreated : null,
      migrated: session.ok ? !!session.migrated : null,
      playFabId: session.ok ? session.playFabId : null,
    });
    if (session.ok) {
      // Photon only lets in accounts recorded here (api/photon-auth.js). Kept a bit
      // longer than a PlayFab session (24 h) so a long play session isn't cut off.
      await markAttested(session.playFabId, ATTESTED_TTL_SECONDS);
      body.playfab = {
        ok: true,
        sessionTicket: session.sessionTicket,
        playFabId: session.playFabId,
        entityToken: session.entityToken,
        entityId: session.entityId,
        entityType: session.entityType,
        newlyCreated: session.newlyCreated,
        unlinkLegacy: session.unlinkLegacy,
      };
    } else if (session.error === 'AccountBanned') {
      body.playfab = {
        ok: false,
        error: 'AccountBanned',
        errorMessage: session.errorMessage,
        errorDetails: session.errorDetails,
      };
    } else {
      // Attestation passed but no session could be made: the player cannot
      // continue, so do not report access.
      body.access = false;
      body.verdict = VERDICT.UNAVAILABLE;
      body.reason = 'PLAYFAB_' + String(session.error || 'LOGIN_FAILED').toUpperCase();
      body.playfab = { ok: false, error: session.error || 'LoginFailed' };
    }
  }

  return res.status(200).json(body);
};
