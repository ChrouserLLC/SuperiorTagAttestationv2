/**
 * POST|GET /api/photon-auth
 *
 * Photon Custom Authentication provider. Photon's servers call this every time a
 * game client connects (name server, master, game server); a client can only get
 * into a room if this answers ResultCode 1.
 *
 * Photon passes:
 *   query  username, token      AuthenticationValues.AddAuthParameter on the client
 *   query  secret               the key/value set on the Photon Dashboard (proves the
 *                               call came from Photon, not from someone curling us)
 *   body   UserId, AppId, AppVersion, ClientVersion, Ticket, Token, Platform
 *                               AuthenticationValues.SetAuthPostData (JSON)
 *
 * Checks, in order (each one can reject):
 *   1. secret matches PHOTON_AUTH_SECRET
 *   2. username / UserId present, look like a PlayFab ID and agree with each other
 *   3. AppId is our PlayFab title
 *   4. the PlayFab session ticket is real, not expired, and belongs to that PlayFab ID
 *   5. the Photon token is valid (asked of PlayFab's own Photon endpoint, the same
 *      check Photon did when PlayFab was the provider)
 *   6. the account has no active PlayFab ban
 *   7. the account passed Meta attestation recently (recorded by /api/verify)
 *   8. the client version is the current one or at/above MinVersion (title data)
 *   9. when the game sent one, the Meta user proof (Nonce + MetaUserId) is real
 *
 * The PlayFab ID may be left out (as Gorilla Tag does): the ticket alone says who it is.
 *
 * Photon's contract: always HTTP 200 with JSON. ResultCode 1 = let in (UserId is the
 * verified PlayFab ID), 2 = rejected (Message is shown to the client in
 * OnCustomAuthenticationFailed), 3 = parameters missing.
 *
 * PHOTON_AUTH_MODE:
 *   monitor (default)  checks run and failures are logged, but everyone with a valid
 *                      PlayFab session and Photon token is let in. Use this first and
 *                      watch #applab for "photon.would_reject" before enforcing.
 *   enforce            failures are rejected.
 * Checks 1-5 always reject (they mean the request is forged or the session is fake).
 *
 * PHOTON_AUTH_DEV_IDS: comma-separated PlayFab IDs that skip the attestation and
 * version checks (Editor / dev-bypass testing). Bans still apply.
 *
 * Never logs session tickets or Photon tokens.
 */

const crypto = require('crypto');
const playfab = require('../lib/playfab');
const { attestedAt, putFlag, hasFlag } = require('../lib/nonceStore');
const { validateUserProof } = require('../lib/metaUser');
const { getConfig } = require('../lib/policy');
const wh = require('../lib/webhookLog');

const applab = {
  notify: (event, level, data) => wh.notify(event, level, data, wh.channelUrl('applab')),
};

// Swappable in tests.
const deps = {
  serverCall: (path, body) => playfab.serverCall(path, body),
  attestedAt: (id) => attestedAt(id),
  checkPhotonToken: defaultCheckPhotonToken,
  checkMetaProof: defaultCheckMetaProof,
  log: (event, level, data) => applab.notify(event, level, data),
  now: () => Date.now(),
};

// A Meta user proof confirmed once is accepted again for this long: Photon asks 2-3
// times per connect, and Meta may only confirm a proof once.
const PROOF_OK_SECONDS = 10 * 60;

/**
 * The game adds a fresh Meta user proof ("Nonce", from Users.GetUserProof) and the Meta
 * user ID to every Photon connect, the same way Gorilla Tag sends its platform nonce.
 * Asking Meta proves a real Meta account is behind this connection right now (attestation
 * only proves it within the last day). Returns {ok} or {ok:false, reason, unreachable}.
 */
async function defaultCheckMetaProof(metaUserId, proof) {
  const remembered = 'metaproof:' + metaUserId + ':' + proof;
  if (await hasFlag(remembered)) return { ok: true };
  const result = await validateUserProof(metaUserId, proof, getConfig());
  if (result.ok) {
    await putFlag(remembered, PROOF_OK_SECONDS);
    return { ok: true };
  }
  const unreachable = /TIMEOUT|UNREACHABLE|HTTP_5|MISSING_CREDENTIALS/.test(result.reason || '');
  return { ok: false, reason: result.reason, unreachable };
}

const PLAYFAB_ID = /^[0-9A-F]{12,20}$/i;
const RESULT_OK = 1;
const RESULT_REJECT = 2;
const RESULT_MISSING = 3;

// Photon calls this 2-3 times per connect (name server, master, game server), so a
// good answer is remembered briefly instead of asking PlayFab every time.
const OK_CACHE_MS = 60_000;
const okCache = new Map();
// Title data (Version / MinVersion) changes rarely.
const TITLE_CACHE_MS = 5 * 60_000;
let titleCache = null;
let titleCacheAt = 0;
// Repeated failures for one account are answered from memory for a short while.
const FAIL_WINDOW_MS = 60_000;
const FAIL_MAX = 15;
const failures = new Map();

function mode() {
  return String(process.env.PHOTON_AUTH_MODE || 'monitor').trim().toLowerCase() === 'enforce' ? 'enforce' : 'monitor';
}

function devIds() {
  return String(process.env.PHOTON_AUTH_DEV_IDS || '')
    .split(',').map((s) => s.trim().toUpperCase()).filter(Boolean);
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && x.length > 0 && crypto.timingSafeEqual(x, y);
}

function hash(...parts) {
  return crypto.createHash('sha256').update(parts.join('\n')).digest('hex');
}

function str(v, max) {
  if (typeof v !== 'string') return '';
  const s = v.trim();
  return s.length > max ? '' : s;
}

function readBody(req) {
  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch (e) { body = {}; }
  }
  return body && typeof body === 'object' ? body : {};
}

/** PlayFab's own Photon check: what Photon called when PlayFab was the provider. */
async function defaultCheckPhotonToken(playFabId, token) {
  const titleId = (process.env.PLAYFAB_TITLE_ID || '').trim();
  if (!titleId) return { ok: false, reason: 'NOT_CONFIGURED' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const url = `https://${encodeURIComponent(titleId)}.playfabapi.com/photon/authenticate` +
      `?username=${encodeURIComponent(playFabId)}&token=${encodeURIComponent(token)}`;
    const res = await fetch(url, { signal: controller.signal });
    const json = await res.json().catch(() => null);
    if (json && Number(json.ResultCode) === 1) return { ok: true };
    return { ok: false, reason: json && json.Message ? 'PLAYFAB_SAID_NO' : 'HTTP_' + res.status, unreachable: !json };
  } catch (e) {
    return { ok: false, reason: e && e.name === 'AbortError' ? 'TIMEOUT' : 'UNREACHABLE', unreachable: true };
  } finally {
    clearTimeout(timer);
  }
}

async function titleVersions() {
  if (titleCache && deps.now() - titleCacheAt < TITLE_CACHE_MS) return titleCache;
  const r = await deps.serverCall('GetTitleData', { Keys: ['Version', 'MinVersion'] });
  if (!r.ok) return titleCache; // keep the last good answer if PlayFab hiccups
  const data = (r.data && r.data.Data) || {};
  titleCache = { version: data.Version || null, minVersion: data.MinVersion || null };
  titleCacheAt = deps.now();
  return titleCache;
}

function buildNumber(v) {
  const m = /(\d+)\s*$/.exec(String(v || ''));
  return m ? Number(m[1]) : null;
}

function versionAllowed(client, versions) {
  if (!versions || !versions.version) return { ok: true, reason: 'NO_VERSION_SET' };
  if (!client) return { ok: false, reason: 'NO_CLIENT_VERSION' };
  if (client.toLowerCase() === String(versions.version).toLowerCase()) return { ok: true };
  const c = buildNumber(client), min = buildNumber(versions.minVersion);
  if (versions.minVersion && c !== null && min !== null && c >= min) return { ok: true, reason: 'AT_OR_ABOVE_MIN' };
  return { ok: false, reason: 'VERSION_MISMATCH' };
}

function activeBan(bans, now) {
  for (const b of bans || []) {
    if (!b || b.Active === false) continue;
    if (!b.Expires) return b;
    const until = Date.parse(b.Expires);
    if (!Number.isFinite(until) || until > now) return b;
  }
  return null;
}

function reply(res, body) {
  res.setHeader('Cache-Control', 'no-store');
  return res.status(200).json(body);
}

function reject(res, message) {
  return reply(res, { ResultCode: RESULT_REJECT, Message: message });
}

function noteFailure(id) {
  const now = deps.now();
  const e = failures.get(id) || { count: 0, resetAt: now + FAIL_WINDOW_MS };
  if (now > e.resetAt) { e.count = 0; e.resetAt = now + FAIL_WINDOW_MS; }
  e.count += 1;
  failures.set(id, e);
  if (failures.size > 10000) failures.clear();
}

function tooManyFailures(id) {
  const e = failures.get(id);
  return !!e && deps.now() <= e.resetAt && e.count >= FAIL_MAX;
}

async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ ResultCode: RESULT_REJECT, Message: 'METHOD_NOT_ALLOWED' });
  }
  const q = req.query || {};
  const body = readBody(req);

  // 1. Only Photon may ask.
  const expected = process.env.PHOTON_AUTH_SECRET;
  if (!expected) {
    await deps.log('photon.auth_not_configured', 'ERROR', { note: 'PHOTON_AUTH_SECRET is not set; refusing everyone' });
    return reject(res, 'AUTH_NOT_CONFIGURED');
  }
  const given = str(q.secret, 256) || str(req.headers && req.headers['x-photon-auth-secret'], 256);
  if (!safeEqual(given, expected)) return reject(res, 'BAD_SECRET');

  // 2. Who is this, and do the two copies of the ID agree?
  const username = str(q.username, 64);
  const userId = str(body.UserId, 64);
  const ticket = str(body.Ticket, 4096);
  const token = str(q.token, 4096) || str(body.Token, 4096);
  // Like Gorilla Tag, the ID may be left out entirely: then it comes from the ticket alone.
  let claimed = (username || userId).toUpperCase();
  if (!ticket || !token) {
    return reply(res, { ResultCode: RESULT_MISSING, Message: 'MISSING_PARAMETERS' });
  }
  if (claimed && !PLAYFAB_ID.test(claimed)) return reject(res, 'BAD_USER_ID');
  if (username && userId && username.toUpperCase() !== userId.toUpperCase()) {
    await deps.log('photon.id_mismatch', 'WARN', { username, userId });
    return reject(res, 'ID_MISMATCH');
  }

  // 3. Our title only.
  const titleId = (process.env.PLAYFAB_TITLE_ID || '').trim();
  const appId = str(body.AppId, 32);
  if (titleId && appId && appId.toUpperCase() !== titleId.toUpperCase()) return reject(res, 'WRONG_TITLE');

  // Failures are counted per account, or per ticket when no ID was sent.
  const who = claimed || ('ticket:' + hash(ticket).slice(0, 16));
  if (tooManyFailures(who)) return reject(res, 'TOO_MANY_ATTEMPTS');

  const cacheKey = hash(who, ticket, token);
  const cached = okCache.get(cacheKey);
  if (cached && deps.now() - cached.at < OK_CACHE_MS) return reply(res, cached.body);

  // 4. The session ticket is real and is this player's.
  const auth = await deps.serverCall('AuthenticateSessionTicket', { SessionTicket: ticket });
  if (!auth.ok) {
    if (auth.error === 'AccountBanned' || auth.errorCode === 1002) {
      await deps.log('photon.reject', 'WARN', { playFabId: claimed, reason: 'BANNED' });
      return reject(res, 'BANNED');
    }
    if (auth.error === 'Timeout' || auth.error === 'Unreachable' || auth.error === 'NotConfigured') {
      // Our side is down: say so, so the client can show "servers unreachable" and retry.
      await deps.log('photon.playfab_unavailable', 'ERROR', { playFabId: claimed, error: auth.error });
      return reject(res, 'AUTH_SERVICE_UNAVAILABLE');
    }
    noteFailure(who);
    await deps.log('photon.reject', 'WARN', { playFabId: claimed || null, reason: 'INVALID_TICKET', error: auth.error });
    return reject(res, 'INVALID_TICKET');
  }
  const info = (auth.data && auth.data.UserInfo) || {};
  const realId = String(info.PlayFabId || '').toUpperCase();
  if (auth.data && auth.data.IsSessionTicketExpired) {
    noteFailure(who);
    return reject(res, 'SESSION_EXPIRED');
  }
  if (!claimed && realId) claimed = realId; // no ID sent: the ticket says who it is
  if (!realId || realId !== claimed) {
    noteFailure(who);
    await deps.log('photon.reject', 'WARN', { playFabId: claimed, ticketOwner: realId || null, reason: 'SPOOF_DETECTED' });
    return reject(res, 'SPOOF_DETECTED');
  }

  // 5. The Photon token is the one PlayFab gave this player.
  const tok = await deps.checkPhotonToken(realId, token);
  if (!tok.ok) {
    if (tok.unreachable) {
      await deps.log('photon.playfab_unavailable', 'ERROR', { playFabId: realId, error: tok.reason });
      return reject(res, 'AUTH_SERVICE_UNAVAILABLE');
    }
    noteFailure(realId);
    await deps.log('photon.reject', 'WARN', { playFabId: realId, reason: 'INVALID_TOKEN' });
    return reject(res, 'INVALID_TOKEN');
  }

  // 6. Not banned.
  const bans = await deps.serverCall('GetUserBans', { PlayFabId: realId });
  if (bans.ok) {
    const ban = activeBan(bans.data && bans.data.BanData, deps.now());
    if (ban) {
      await deps.log('photon.reject', 'WARN', { playFabId: realId, reason: 'BANNED', banReason: ban.Reason || null });
      return reject(res, 'BANNED');
    }
  }

  // 7 + 8. Attested recently, and on an allowed version. In monitor mode these only log.
  const isDev = devIds().includes(realId);
  const problems = [];
  if (!isDev) {
    const att = await deps.attestedAt(realId);
    if (!att.ok) problems.push('ATTESTATION_STORE_UNAVAILABLE');
    else if (!att.at) problems.push('NOT_ATTESTED');

    const clientVersion = str(body.ClientVersion, 64) || str(body.AppVersion, 64);
    const v = versionAllowed(clientVersion, await titleVersions());
    if (!v.ok) problems.push(v.reason);

    // 9. A real Meta account is behind this connect right now. Only when the game sent a
    //    proof (Quest builds do; Editor and PC don't): a missing proof is not a problem,
    //    a forged one is. If Meta can't be reached it's only logged.
    const proof = str(body.Nonce, 1024);
    const metaUserId = str(body.MetaUserId, 32);
    if (proof && metaUserId) {
      const meta = await deps.checkMetaProof(metaUserId, proof);
      if (!meta.ok && meta.unreachable) {
        await deps.log('photon.meta_unavailable', 'WARN', { playFabId: realId, reason: meta.reason });
      } else if (!meta.ok) {
        problems.push('META_PROOF_INVALID');
      }
    }
  }

  if (problems.length) {
    const enforce = mode() === 'enforce';
    await deps.log(enforce ? 'photon.reject' : 'photon.would_reject', 'WARN', {
      playFabId: realId,
      reasons: problems.join(','),
      clientVersion: str(body.ClientVersion, 64) || null,
      platform: str(body.Platform, 32) || null,
      mode: mode(),
    });
    // A store outage alone shouldn't lock everyone out, even when enforcing.
    const onlyStoreDown = problems.length === 1 && problems[0] === 'ATTESTATION_STORE_UNAVAILABLE';
    if (enforce && !onlyStoreDown) {
      const message = problems.includes('NOT_ATTESTED') ? 'ATTESTATION_REQUIRED' : problems[0];
      return reject(res, message);
    }
  }

  const ok = {
    ResultCode: RESULT_OK,
    UserId: realId,
    AuthCookie: { attested: !problems.includes('NOT_ATTESTED'), dev: isDev },
  };
  okCache.set(cacheKey, { at: deps.now(), body: ok });
  if (okCache.size > 5000) okCache.clear();
  return reply(res, ok);
}

module.exports = handler;
module.exports.deps = deps;
module.exports._reset = () => { okCache.clear(); failures.clear(); titleCache = null; titleCacheAt = 0; };
module.exports._versionAllowed = versionAllowed;
