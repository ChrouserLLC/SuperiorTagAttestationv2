/**
 * Meta user identity check.
 *
 * Attestation proves the APP and DEVICE are genuine, but its device_state.unique_id
 * is a pseudo-ID that Meta refreshes every 30 days. Keying PlayFab accounts on it
 * would hand every player a fresh, empty account once a month.
 *
 * The stable identity is the Meta user ID. The client cannot be trusted to state
 * it, so it also sends a user proof (Oculus.Platform.Users.GetUserProof), and Meta
 * confirms the pair here via user_nonce_validate.
 */

const VALIDATE_URL = 'https://graph.oculus.com/user_nonce_validate';
const REQUEST_TIMEOUT_MS = 8000;

/**
 * @returns {Promise<{ok: boolean, reason: string}>}
 */
async function validateUserProof(userId, proof, config) {
  if (typeof userId !== 'string' || !/^\d{5,20}$/.test(userId)) return { ok: false, reason: 'BAD_USER_ID' };
  if (typeof proof !== 'string' || proof.length < 8 || proof.length > 1024) return { ok: false, reason: 'BAD_USER_PROOF' };
  if (!config.metaAppId || !config.metaAppSecret) return { ok: false, reason: 'MISSING_CREDENTIALS' };

  // POST form body, so the app secret never ends up in a URL.
  const form = new URLSearchParams();
  form.set('access_token', `OC|${config.metaAppId}|${config.metaAppSecret}`);
  form.set('nonce', proof);
  form.set('user_id', userId);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(VALIDATE_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      signal: controller.signal,
    });
    let body = null;
    try { body = await res.json(); } catch (e) { body = null; }
    if (body && body.is_valid === true) return { ok: true, reason: 'OK' };
    if (!res.ok) return { ok: false, reason: 'META_USER_HTTP_' + res.status };
    return { ok: false, reason: 'USER_PROOF_INVALID' };
  } catch (err) {
    return { ok: false, reason: err && err.name === 'AbortError' ? 'META_USER_TIMEOUT' : 'META_USER_UNREACHABLE' };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { validateUserProof };
