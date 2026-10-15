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

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const res = await fetch(META_VERIFY_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ token }),
      signal: controller.signal,
    });

    // Note: we never echo the response body verbatim if it might contain
    // sensitive data. We parse it and surface only what we need.
    let body = null;
    try {
      body = await res.json();
    } catch (e) {
      return { ok: false, claims: null, reason: 'MALFORMED_RESPONSE' };
    }

    if (!res.ok) {
      return { ok: false, claims: null, reason: 'META_REJECTED', status: res.status };
    }

    // Meta returns either { signed_details: "<jwt>" } or the claims directly.
    const claims = extractClaims(body);
    if (!claims) {
      return { ok: false, claims: null, reason: 'MALFORMED_RESPONSE' };
    }
    return { ok: true, claims, reason: 'OK' };
  } catch (err) {
    const aborted = err && err.name === 'AbortError';
    return { ok: false, claims: null, reason: aborted ? 'META_TIMEOUT' : 'META_UNREACHABLE' };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Meta has returned this in two shapes across SDK versions:
 *  - a JWT under `signed_details`
 *  - the claims object at the top level
 * Normalize both into a plain claims object.
 */
function extractClaims(body) {
  if (!body || typeof body !== 'object') return null;

  if (typeof body.signed_details === 'string') {
    const decoded = decodeJwtPayload(body.signed_details);
    if (decoded) return decoded;
  }

  if (typeof body.nonce === 'string' || typeof body.app_integrity_state === 'string') {
    return body;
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
    const digest = typeof claims.package_cert_sha256_digest === 'string'
      ? claims.package_cert_sha256_digest.toLowerCase()
      : null;
    if (!digest || !config.expectedCertSha256.includes(digest)) {
      return { verdict: VERDICT.UNRECOGNIZED_APPLICATION, reason: 'CERT_DIGEST_MISMATCH' };
    }
  }

  // 6. Device integrity.
  const deviceState = claims.device_integrity_state;
  if (deviceState === DEVICE_INTEGRITY.FAILED) {
    return { verdict: VERDICT.UNTRUSTED_DEVICE, reason: 'DEVICE_STATE_FAILED' };
  }
  if (deviceState === DEVICE_INTEGRITY.NOT_EVALUATED && !config.allowUnevaluatedDevice) {
    return { verdict: VERDICT.UNTRUSTED_DEVICE, reason: 'DEVICE_NOT_EVALUATED' };
  }

  return { verdict: VERDICT.VERIFIED, reason: 'OK' };
}

module.exports = { verifyWithMeta, evaluateClaims, decodeJwtPayload, extractClaims };
