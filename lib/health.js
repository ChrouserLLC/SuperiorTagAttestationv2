/**
 * Backend health checks.
 *
 * Each check is a live probe, not a static flag. The status page reflects
 * real current state so a green page actually means the pipeline works.
 */

const { getConfig, VERDICT } = require('./policy');
const { issueNonce, consumeNonce, kvConfigured } = require('./nonceStore');

/**
 * Verifies the Meta credentials against Meta's live verification endpoint by
 * sending a deliberately invalid token. A well-formed response (even an error
 * about the token) proves our credentials are valid and Meta is reachable.
 */
async function checkMetaReachable() {
  const config = getConfig();
  if (!config.metaAppId || !config.metaAppSecret) {
    return { ok: false, detail: 'META_APP_ID / META_APP_SECRET not set', critical: true };
  }

  const accessToken = `OC|${config.metaAppId}|${config.metaAppSecret}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    const res = await fetch('https://graph.oculus.com/platform_integrity/verify', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ token: 'invalid.probe.token' }),
      signal: controller.signal,
    });

    // 400 = "your token is bad" (expected) => credentials accepted by Meta.
    // 401/403 = credentials rejected.
    if (res.status === 400) {
      return { ok: true, detail: 'Credentials accepted by Meta', critical: true };
    }
    if (res.status === 401 || res.status === 403) {
      return { ok: false, detail: `Meta rejected credentials (HTTP ${res.status})`, critical: true };
    }
    return { ok: false, detail: `Unexpected Meta response (HTTP ${res.status})`, critical: false };
  } catch (err) {
    const aborted = err && err.name === 'AbortError';
    return { ok: false, detail: aborted ? 'Meta request timed out' : 'Meta unreachable', critical: false };
  } finally {
    clearTimeout(timer);
  }
}

/** Confirms a nonce can be issued AND consumed exactly once. */
async function checkNonceRoundTrip() {
  try {
    const nonce = await issueNonce('status-probe', 60);
    if (!nonce) return { ok: false, detail: 'Could not issue a nonce', critical: true };

    const first = await consumeNonce(nonce, 'status-probe');
    if (!first.ok) return { ok: false, detail: 'Nonce could not be consumed', critical: true };

    const replay = await consumeNonce(nonce, 'status-probe');
    if (replay.ok) {
      return { ok: false, detail: 'REPLAY SUCCEEDED - single-use is broken', critical: true };
    }
    return { ok: true, detail: 'Issue/consume/replay-reject all working', critical: true };
  } catch (err) {
    return { ok: false, detail: 'Nonce store error: ' + (err && err.message), critical: true };
  }
}

/** Confirms the project identity values that policy depends on are populated. */
function checkConfiguration() {
  const config = getConfig();
  const problems = [];
  if (!config.expectedPackageId) problems.push('EXPECTED_PACKAGE_ID is empty');
  if (!config.expectedCertSha256.length) problems.push('EXPECTED_CERT_SHA256 is empty (cert pinning disabled)');
  if (config.devBypass) problems.push('DEV_BYPASS is ENABLED - insecure in production');
  if (config.failMode !== 'closed') problems.push('FAIL_MODE is "' + config.failMode + '" - not fail-closed');

  return {
    ok: problems.length === 0,
    detail: problems.length === 0 ? 'Production policy in effect' : problems.join('; '),
    critical: problems.some((p) => p.includes('DEV_BYPASS') || p.includes('FAIL_MODE')),
  };
}

function checkKv() {
  if (kvConfigured()) {
    return { ok: true, detail: 'Vercel KV connected', critical: true };
  }
  return {
    ok: false,
    detail: 'KV not configured - nonces are per-instance and replay protection is unreliable',
    critical: false,
  };
}

/** Runs every check and returns a single overall verdict. */
async function runAllChecks() {
  const [meta, nonce, config, kv] = await Promise.all([
    checkMetaReachable(),
    checkNonceRoundTrip(),
    Promise.resolve(checkConfiguration()),
    Promise.resolve(checkKv()),
  ]);

  const checks = [
    { id: 'meta', label: 'Meta Verification API', ...meta },
    { id: 'nonce', label: 'Nonce single-use enforcement', ...nonce },
    { id: 'config', label: 'Security policy', ...config },
    { id: 'kv', label: 'Shared nonce storage', ...kv },
  ];

  const anyCriticalFail = checks.some((c) => !c.ok && c.critical);

  return {
    // NEVER report healthy on a critical failure. A status page that lies is worse
    // than no status page.
    status: anyCriticalFail ? VERDICT.INVALID_ATTESTATION : 'HEALTHY',
    checks,
    checkedAt: new Date().toISOString(),
  };
}

module.exports = { runAllChecks };
