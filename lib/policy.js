/**
 * Attestation policy + verdict definitions.
 *
 * Verdicts are deliberately coarse. The client gets a minimal result and never
 * receives raw tokens, claim dumps, or Meta's raw response.
 */

/** Canonical verdict values. Keep in sync with MetaAuth.cs Verdict enum. */
const VERDICT = {
  VERIFIED: 'VERIFIED',
  UNRECOGNIZED_APPLICATION: 'UNRECOGNIZED_APPLICATION',
  UNTRUSTED_DEVICE: 'UNTRUSTED_DEVICE',
  INVALID_ATTESTATION: 'INVALID_ATTESTATION',
  UNAVAILABLE: 'UNAVAILABLE',
  UNSUPPORTED_ENVIRONMENT: 'UNSUPPORTED_ENVIRONMENT',
};

// Verdicts that grant access.
const PASSING_VERDICTS = new Set([VERDICT.VERIFIED]);

/** Application integrity states Meta can return. */
const APP_INTEGRITY = {
  STORE_RECOGNIZED: 'StoreRecognized',
  NOT_RECOGNIZED: 'NotRecognized',
  NOT_EVALUATED: 'NotEvaluated',
};

/** Device integrity states Meta can return.
 *
 * Meta documents exactly three: Advanced / Basic / NotTrusted. The earlier
 * constants here were PASSED/FAILED, which Meta never sends — meaning a
 * NotTrusted (unlocked bootloader / rooted) device was silently treated as
 * trusted. The legacy spellings are kept so older fixtures still resolve.
 */
const DEVICE_INTEGRITY = {
  ADVANCED: 'Advanced',
  BASIC: 'Basic',
  NOT_TRUSTED: 'NotTrusted',
  // Legacy values, no longer returned by Meta. Tolerated for compatibility.
  PASSED: 'PASSED',
  FAILED: 'FAILED',
  NOT_EVALUATED: 'NotEvaluated',
};

function getConfig() {
  return {
    // Meta app credentials. Never expose these to the client.
    metaAppId: process.env.META_APP_ID || '',
    metaAppSecret: process.env.META_APP_SECRET || '',

    // Expected identity of OUR app, as configured in the Meta dashboard.
    expectedPackageId: process.env.EXPECTED_PACKAGE_ID || '',
    expectedCertSha256: (process.env.EXPECTED_CERT_SHA256 || '')
      .split(',')
      .map((s) => s.trim().toLowerCase().replace(/:/g, ''))
      .filter(Boolean),

    // Accept device_integrity_state == NotEvaluated (e.g. some Quest models).
    allowUnevaluatedDevice: process.env.ALLOW_UNEVALUATED_DEVICE === 'true',

    // Security posture for temporary Meta/network failures.
    // 'closed' = deny access when verification cannot complete. Use this in production.
    // 'open'   = allow access when verification cannot complete. Dev convenience only.
    failMode: (process.env.FAIL_MODE || 'closed').toLowerCase(),

    // Explicit dev mode. Never enable in production.
    devBypass: process.env.DEV_BYPASS === 'true',

    // Nonce lifetime. Meta tokens are short-lived; keep this modest.
    nonceTtlSeconds: parseInt(process.env.NONCE_TTL_SECONDS || '300', 10),
  };
}

function isPassing(verdict) {
  return PASSING_VERDICTS.has(verdict);
}

module.exports = {
  VERDICT,
  APP_INTEGRITY,
  DEVICE_INTEGRITY,
  getConfig,
  isPassing,
};
