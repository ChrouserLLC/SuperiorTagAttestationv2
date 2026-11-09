/**
 * Meta attestation token verification.
 *
 * Calls Meta's official verification endpoint. The Meta application secret is
 * used here, server-side only, and is never returned to the client or logged.
 */

const META_VERIFY_URL = 'https://graph.oculus.com/platform_integrity/verify';
const REQUEST_TIMEOUT_MS = 10000;

const { APP_INTEGRITY, DEVICE_INTEGRITY, VERDICT } = require('./policy');

/**
 * Map Meta's own refusal message to a distinct reason code.
 *
 * Without this, "Meta says this token is forged" and "we could not understand
 * Meta's reply" both surface as MALFORMED_RESPONSE, and the two need completely
 * different responses.
 */
function reasonForMessage(message) {
  const m = String(message || '');
  if (/invalid signature/i.test(m)) return 'META_INVALID_SIGNATURE';
  if (/token expired/i.test(m)) return 'META_TOKEN_EXPIRED';
  // Any other non-empty message is Meta rejecting the token for a reason we
  // have not seen before. Report it as a rejection and keep the exact wording in
  // metaMessage, rather than inventing a code that claims to know more than we do.
  if (m) return 'META_TOKEN_REJECTED';
  return 'MALFORMED_RESPONSE';
}

/**
 * Verify a token with Meta.
 * @returns {Promise<{ok: boolean, claims: object|null, reason: string}>}
 */
async function verifyWithMeta(token, config) {
  if (!config.metaAppId || !config.metaAppSecret) {
    // Fail safe: missing credentials must never be treated as success.
    return { ok: false, claims: null, reason: 'MISSING_CREDENTIALS' };
  }

  // Meta access token format: OC|AppID|AppSecret
  const accessToken = `OC|${config.metaAppId}|${config.metaAppSecret}`;

  // Meta's documented call for this endpoint is a GET with the token as a QUERY
  // PARAMETER:
  //   https://graph.oculus.com/platform_integrity/verify?token=<token>
  // A POST with a JSON body is rejected with HTTP 400 / subcode 33
  // ("Unsupported post request"), i.e. Meta never even looks at the token. That
  // made every real attestation fail with META_REJECTED.
  // The app secret authenticates via the Authorization header so it never has to
  // appear in a URL.
  const url = new URL(META_VERIFY_URL);
  url.searchParams.set('token', token);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const res = await fetch(url.toString(), {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
      signal: controller.signal,
    });

    // Note: we never echo the response body verbatim if it might contain
    // sensitive data. We parse it and surface only what we need.
    let body = null;
    try {
      body = await res.json();
    } catch (e) {
      return { ok: false, claims: null, reason: 'MALFORMED_RESPONSE', bodyKeys: [] };
    }

    if (!res.ok) {
      return {
        ok: false,
        claims: null,
        reason: 'META_REJECTED',
        status: res.status,
        metaMessage: metaMessage(body),
        bodyKeys: topLevelKeys(body),
      };
    }

    // Meta's documented response is:
    //   { "data": [ { "message": "success", "claims": "<base64url>" } ] }
    // Older SDKs returned { signed_details: "<jwt>" } or the claims unencoded at
    // the top level. All shapes are handled; see extractClaims().
    const claims = extractClaims(body);
    if (!claims) {
      const message = metaMessage(body);
      // Surface only the shape, never token material, so a failed run is
      // self-diagnosing without needing another build.
      return {
        ok: false,
        claims: null,
        reason: reasonForMessage(message),
        metaMessage: message,
        bodyKeys: topLevelKeys(body),
      };
    }
    return {
      ok: true,
      claims,
      reason: 'OK',
      metaMessage: metaMessage(body),
      bodyKeys: topLevelKeys(body),
    };
  } catch (err) {
    const aborted = err && err.name === 'AbortError';
    return { ok: false, claims: null, reason: aborted ? 'META_TIMEOUT' : 'META_UNREACHABLE' };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Best-effort extraction of Meta's `message` field. This is how Meta reports
 * "invalid signature" / "token expired" — without it a rejection is
 * indistinguishable from a shape change.
 */
function metaMessage(body) {
  if (!body || typeof body !== 'object') return null;
  if (Array.isArray(body.data) && body.data[0] && typeof body.data[0] === 'object') {
    return typeof body.data[0].message === 'string' ? body.data[0].message : null;
  }
  if (typeof body.message === 'string') return body.message;
  // Graph API errors arrive as { error: { message, code, error_subcode } }.
  // The subcode is what distinguishes "bad access token" from "app id does not
  // match the unique id", so keep it.
  if (body.error && typeof body.error === 'object') {
    const msg = typeof body.error.message === 'string' ? body.error.message : null;
    const sub = body.error.error_subcode;
    if (msg && sub !== undefined) return msg + ' (subcode ' + sub + ')';
    if (msg) return msg;
  }
  return null;
}

/** Top-level keys only. Never values — values can contain token material. */
function topLevelKeys(body) {
  if (!body || typeof body !== 'object') return [];
  return Object.keys(body);
}

/**
 * Decode a Base64URL-encoded JSON string (no padding, `-`/`_` alphabet).
 * Meta returns the claim this way in the `data[0].claims` field.
 */
function decodeBase64UrlJson(input) {
  if (typeof input !== 'string' || !input) return null;
  try {
    let s = input.replace(/-/g, '+').replace(/_/g, '/');
    const pad = s.length % 4;
    if (pad === 2) s += '==';
    else if (pad === 3) s += '=';
    else if (pad === 1) return null;
    return JSON.parse(Buffer.from(s, 'base64').toString('utf8'));
  } catch (e) {
    return null;
  }
}

/**
 * Flatten Meta's documented claim structure into the single-level object the
 * rest of this module (and api/verify.js) expects.
 *
 *   { request_details: { nonce, exp, timestamp },
 *     app_state:       { app_integrity_state, package_cert_sha256_digest,
 *                        package_id, version },
 *     device_state:    { device_integrity_state, unique_id,
 *                        security_update_pending_days },
 *     device_ban:      { is_banned, remaining_ban_time } }
 *
 * Idempotent: already-flat claims pass through unchanged, so both shapes are
 * accepted everywhere. Existing keys always win.
 */
function normalizeClaims(raw) {
  if (!raw || typeof raw !== 'object') return null;

  const rd = raw.request_details && typeof raw.request_details === 'object' ? raw.request_details : {};
  const app = raw.app_state && typeof raw.app_state === 'object' ? raw.app_state : {};
  const dev = raw.device_state && typeof raw.device_state === 'object' ? raw.device_state : {};

  const out = Object.assign({}, raw);
  const setIfMissing = (key, value) => {
    if (out[key] === undefined && value !== undefined) out[key] = value;
  };

  // request_details
  setIfMissing('nonce', rd.nonce);
  setIfMissing('exp', rd.exp);
  const ts = typeof rd.timestamp === 'number' ? rd.timestamp : rd.iat;
  setIfMissing('iat', ts);
  setIfMissing('timestamp', ts);

  // app_state
  setIfMissing('app_integrity_state', app.app_integrity_state);
  setIfMissing('package_id', app.package_id);
  setIfMissing('package_cert_sha256_digest', app.package_cert_sha256_digest);
  setIfMissing('version', app.version);

  // device_state
  setIfMissing('device_integrity_state', dev.device_integrity_state);
  setIfMissing('unique_id', dev.unique_id);
  setIfMissing('security_update_pending_days', dev.security_update_pending_days);

  // device_ban
  setIfMissing('device_ban', raw.device_ban);

  return out;
}

/**
 * Meta has returned its claims in several shapes:
 *  - { data: [ { message, claims: "<base64url>" } ] }   (documented, current)
 *  - a JWT under `signed_details`
 *  - a Base64URL `claims` string at the top level
 *  - the claim object at the top level, nested or already flat
 * Normalize all of them into the flat claims object the policy layer expects.
 */
function extractClaims(body) {
  if (!body || typeof body !== 'object') return null;

  // Shape 1: documented response envelope.
  if (Array.isArray(body.data)) {
    const entry = body.data[0];
    if (entry && typeof entry === 'object' && typeof entry.claims === 'string') {
      const decoded = decodeBase64UrlJson(entry.claims);
      if (decoded) return normalizeClaims(decoded);
    }
    // "invalid signature" / "token expired" land here: an envelope with no
    // claims. Deliberately not treated as valid.
    return null;
  }

  // Shape 2: JWT payload (not signature-verified; Meta signs, we only parse).
  if (typeof body.signed_details === 'string') {
    const decoded = decodeJwtPayload(body.signed_details);
    if (decoded) return normalizeClaims(decoded);
  }

  // Shape 3: Base64URL claims string at the top level.
  if (typeof body.claims === 'string') {
    const decoded = decodeBase64UrlJson(body.claims);
    if (decoded) return normalizeClaims(decoded);
  }

  // Shape 4: claim object at the top level, nested or flat.
  if (
    body.request_details ||
    body.app_state ||
    body.device_state ||
    typeof body.nonce === 'string' ||
    typeof body.app_integrity_state === 'string'
  ) {
    return normalizeClaims(body);
  }

  return null;
}

/** Decode a JWT payload WITHOUT verifying the signature.
 *  Signature validity is Meta's responsibility; we only parse. */
function decodeJwtPayload(jwt) {
  const parts = jwt.split('.');
  if (parts.length < 2) return null;
  try {
    let payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const pad = payload.length % 4;
    if (pad === 2) payload += '==';
    else if (pad === 3) payload += '=';
    const json = Buffer.from(payload, 'base64').toString('utf8');
    return JSON.parse(json);
  } catch (e) {
    return null;
  }
}

/**
 * Apply our policy to Meta's claims.
 * @returns {{verdict: string, reason: string}}
 */
function evaluateClaims(claims, expectedNonce, config) {
  if (!claims) {
    return { verdict: VERDICT.INVALID_ATTESTATION, reason: 'NO_CLAIMS' };
  }

  // Accept either Meta's nested claim structure or an already-flat object.
  // normalizeClaims is idempotent, so callers may pass either shape.
  claims = normalizeClaims(claims) || claims;

  // 1. Nonce must match exactly. This is what defeats replay of an old token.
  if (typeof claims.nonce !== 'string' || claims.nonce !== expectedNonce) {
    return { verdict: VERDICT.INVALID_ATTESTATION, reason: 'NONCE_MISMATCH' };
  }

  // 2. Freshness. exp / iat are unix seconds.
  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.exp === 'number' && claims.exp < now) {
    return { verdict: VERDICT.INVALID_ATTESTATION, reason: 'TOKEN_EXPIRED' };
  }
  if (typeof claims.iat === 'number' && claims.iat > now + 60) {
    return { verdict: VERDICT.INVALID_ATTESTATION, reason: 'TOKEN_NOT_YET_VALID' };
  }

  // 3. Application integrity.
  const appState = claims.app_integrity_state;
  if (appState !== APP_INTEGRITY.STORE_RECOGNIZED) {
    // NotRecognized / NotEvaluated => not a recognized store installation.
    return { verdict: VERDICT.UNRECOGNIZED_APPLICATION, reason: `APP_STATE_${appState || 'MISSING'}` };
  }

  // 4. Package identity must be ours.
  if (config.expectedPackageId && claims.package_id !== config.expectedPackageId) {
    return { verdict: VERDICT.UNRECOGNIZED_APPLICATION, reason: 'PACKAGE_ID_MISMATCH' };
  }

  // 5. Signing certificate must match one we expect.
  if (config.expectedCertSha256.length > 0) {
    const presented = normalizeDigests(claims.package_cert_sha256_digest);
    // Meta returns an array; it holds several entries when the package is
    // signed by a certificate chain. Accept the build if ANY presented digest
    // is on our allowlist, so a chain does not need every cert listed.
    const match = presented.some((d) => config.expectedCertSha256.includes(d));
    if (presented.length === 0 || !match) {
      return { verdict: VERDICT.UNRECOGNIZED_APPLICATION, reason: 'CERT_DIGEST_MISMATCH' };
    }
  }

  // 6. Device integrity. Meta's documented values are Advanced / Basic /
  //    NotTrusted. Anything unrecognised is treated as NOT evaluated rather
  //    than trusted, so an unknown or missing state can never fail open.
  const deviceState = claims.device_integrity_state;
  if (deviceState === DEVICE_INTEGRITY.NOT_TRUSTED || deviceState === DEVICE_INTEGRITY.FAILED) {
    return { verdict: VERDICT.UNTRUSTED_DEVICE, reason: 'DEVICE_STATE_NOT_TRUSTED' };
  }
  const deviceTrusted =
    deviceState === DEVICE_INTEGRITY.ADVANCED ||
    deviceState === DEVICE_INTEGRITY.BASIC ||
    deviceState === DEVICE_INTEGRITY.PASSED;
  if (!deviceTrusted && !config.allowUnevaluatedDevice) {
    return { verdict: VERDICT.UNTRUSTED_DEVICE, reason: 'DEVICE_NOT_EVALUATED' };
  }

  // 7. Device ban. Meta omits this section entirely unless a ban exists.
  const ban = claims.device_ban;
  if (ban === true || (ban && typeof ban === 'object' && ban.is_banned === true)) {
    return { verdict: VERDICT.UNTRUSTED_DEVICE, reason: 'DEVICE_BANNED' };
  }

  return { verdict: VERDICT.VERIFIED, reason: 'OK' };
}

/**
 * Normalize `package_cert_sha256_digest` into a lowercase array.
 *
 * Meta documents this field as an ARRAY of hashes (it contains more than one
 * entry when the package is signed by a certificate chain). Accepting only a
 * bare string meant a real array compared as `null` and failed closed, which
 * would have locked out every player the moment cert pinning was switched on.
 * A bare string is still tolerated for older/alternate response shapes.
 */
function normalizeDigests(value) {
  // keytool prints fingerprints as AA:BB:..., so colons are ignored when comparing.
  if (typeof value === 'string') {
    const one = value.trim().toLowerCase().replace(/:/g, '');
    return one ? [one] : [];
  }
  if (Array.isArray(value)) {
    return value
      .filter((v) => typeof v === 'string')
      .map((v) => v.trim().toLowerCase().replace(/:/g, ''))
      .filter(Boolean);
  }
  return [];
}

module.exports = {
  verifyWithMeta,
  evaluateClaims,
  decodeJwtPayload,
  decodeBase64UrlJson,
  extractClaims,
  normalizeClaims,
  metaMessage,
  reasonForMessage,
  topLevelKeys,
  normalizeDigests,
};
