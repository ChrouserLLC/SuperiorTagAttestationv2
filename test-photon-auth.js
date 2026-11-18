/**
 * Tests for api/photon-auth.js with PlayFab, the attestation store and the webhook
 * mocked out. Run: node test-photon-auth.js
 */
process.env.PHOTON_AUTH_SECRET = 'test-secret';
process.env.PLAYFAB_TITLE_ID = '18175B';
process.env.PHOTON_AUTH_DEV_IDS = 'DE0DE0DE0DE00001';
delete process.env.PHOTON_AUTH_MODE;

const handler = require('./api/photon-auth');
const deps = handler.deps;

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { console.log('  PASS  ' + name); pass++; }
  else { console.log('  FAIL  ' + name + (extra !== undefined ? '  -> ' + JSON.stringify(extra) : '')); fail++; }
}

function mockRes() {
  const res = { statusCode: 0, body: null, headers: {} };
  res.setHeader = (k, v) => { res.headers[k] = v; };
  res.status = (c) => { res.statusCode = c; return res; };
  res.json = (b) => { res.body = b; return res; };
  return res;
}

const PLAYER = 'ABCDEF0123456789';
const OTHER = '1111222233334444';

// ---- world the mocks describe
let world;
function resetWorld() {
  world = {
    tickets: { 'good-ticket': PLAYER, 'other-ticket': OTHER, 'expired-ticket': PLAYER, 'dev-ticket': 'DE0DE0DE0DE00001' },
    expired: { 'expired-ticket': true },
    bannedAccounts: {},          // PlayFabId -> ban object
    authBanned: {},              // PlayFabId -> AuthenticateSessionTicket says AccountBanned
    attested: { [PLAYER]: Date.now(), [OTHER]: Date.now() },
    storeDown: false,
    playfabDown: false,
    tokenDown: false,
    goodTokens: { [PLAYER]: 'good-token', [OTHER]: 'other-token', DE0DE0DE0DE00001: 'dev-token' },
    titleData: { Version: 'Superior187', MinVersion: 'Superior185' },
    calls: [],
    logs: [],
  };
  handler._reset();
  delete process.env.PHOTON_AUTH_MODE;
}

deps.serverCall = async (path, body) => {
  world.calls.push(path);
  if (world.playfabDown) return { ok: false, error: 'Timeout' };
  if (path === 'AuthenticateSessionTicket') {
    const id = world.tickets[body.SessionTicket];
    if (!id) return { ok: false, error: 'InvalidSessionTicket', errorCode: 1100 };
    if (world.authBanned[id]) return { ok: false, error: 'AccountBanned', errorCode: 1002 };
    return { ok: true, data: { UserInfo: { PlayFabId: id }, IsSessionTicketExpired: !!world.expired[body.SessionTicket] } };
  }
  if (path === 'GetUserBans') {
    const ban = world.bannedAccounts[body.PlayFabId];
    return { ok: true, data: { BanData: ban ? [ban] : [] } };
  }
  if (path === 'GetTitleData') return { ok: true, data: { Data: world.titleData } };
  return { ok: false, error: 'Unexpected ' + path };
};
deps.attestedAt = async (id) => world.storeDown ? { ok: false, at: null } : { ok: true, at: world.attested[id] || null };
deps.checkPhotonToken = async (id, token) => {
  if (world.tokenDown) return { ok: false, reason: 'TIMEOUT', unreachable: true };
  return world.goodTokens[id] === token ? { ok: true } : { ok: false, reason: 'PLAYFAB_SAID_NO' };
};
deps.log = async (event, level, data) => { world.logs.push({ event, level, data }); };
deps.checkMetaProof = async (metaUserId, proof) => {
  world.proofChecks = (world.proofChecks || 0) + 1;
  if (world.metaDown) return { ok: false, reason: 'META_USER_TIMEOUT', unreachable: true };
  return proof === 'real-proof-' + metaUserId ? { ok: true } : { ok: false, reason: 'USER_PROOF_INVALID' };
};

function req({ secret = 'test-secret', username = PLAYER, token = 'good-token', body = {}, method = 'POST' } = {}) {
  const query = {};
  if (secret !== null) query.secret = secret;
  if (username !== null) query.username = username;
  if (token !== null) query.token = token;
  return {
    method,
    query,
    headers: {},
    body: Object.assign({ UserId: username, AppId: '18175B', ClientVersion: 'Superior187', Ticket: 'good-ticket', Platform: 'Android' }, body),
  };
}

async function call(opts) {
  const r = mockRes();
  await handler(req(opts), r);
  return r;
}

(async () => {
  console.log('\n--- happy path ---');
  resetWorld();
  let r = await call();
  check('valid attested player is let in', r.statusCode === 200 && r.body.ResultCode === 1, r.body);
  check('UserId in the answer is the verified PlayFab ID', r.body.UserId === PLAYER, r.body);
  check('answer is never cached by proxies', r.headers['Cache-Control'] === 'no-store');
  check('no ticket or token in the answer', !JSON.stringify(r.body).includes('good-ticket') && !JSON.stringify(r.body).includes('good-token'));

  const before = world.calls.length;
  r = await call();
  check('second connect within a minute is answered from cache', r.body.ResultCode === 1 && world.calls.length === before, world.calls.length - before);

  console.log('\n--- only Photon may ask ---');
  resetWorld();
  r = await call({ secret: 'wrong' });
  check('wrong secret rejected', r.body.ResultCode === 2 && r.body.Message === 'BAD_SECRET', r.body);
  r = await call({ secret: null });
  check('missing secret rejected', r.body.ResultCode === 2, r.body);
  check('HTTP status is still 200 (Photon contract)', r.statusCode === 200, r.statusCode);
  const savedSecret = process.env.PHOTON_AUTH_SECRET;
  delete process.env.PHOTON_AUTH_SECRET;
  r = await call();
  check('server without a secret refuses everyone', r.body.ResultCode === 2 && r.body.Message === 'AUTH_NOT_CONFIGURED', r.body);
  process.env.PHOTON_AUTH_SECRET = savedSecret;
  r = mockRes();
  await handler(Object.assign(req(), { method: 'PUT' }), r);
  check('PUT is refused', r.statusCode === 405);

  console.log('\n--- request validation ---');
  resetWorld();
  r = await call({ body: { Ticket: undefined } });
  check('missing ticket -> ResultCode 3', r.body.ResultCode === 3, r.body);
  r = await call({ username: null, body: { UserId: undefined } });
  check('no user ID at all: identity comes from the ticket (Gorilla Tag style)', r.body.ResultCode === 1 && r.body.UserId === PLAYER, r.body);
  r = await call({ username: null, body: { UserId: undefined, Ticket: 'made-up' } });
  check('no user ID and a fake ticket: rejected', r.body.Message === 'INVALID_TICKET', r.body);
  r = await call({ token: null });
  check('missing token -> ResultCode 3', r.body.ResultCode === 3, r.body);
  r = await call({ username: 'not a playfab id!' , body: { UserId: 'not a playfab id!' } });
  check('device-ID-looking user ID rejected', r.body.ResultCode === 2 && r.body.Message === 'BAD_USER_ID', r.body);
  r = await call({ body: { UserId: OTHER } });
  check('query and body IDs that disagree are rejected', r.body.Message === 'ID_MISMATCH', r.body);
  r = await call({ body: { AppId: 'ABCDE' } });
  check('wrong PlayFab title rejected', r.body.Message === 'WRONG_TITLE', r.body);
  r = await call({ body: { Ticket: 'x'.repeat(5000) } });
  check('oversized ticket treated as missing', r.body.ResultCode === 3, r.body);
  r = mockRes();
  await handler(Object.assign(req(), { body: '{not json' }), r);
  check('malformed JSON body handled safely', r.statusCode === 200 && r.body.ResultCode === 3, r.body);

  console.log('\n--- identity ---');
  resetWorld();
  r = await call({ body: { Ticket: 'made-up' } });
  check('invalid ticket rejected', r.body.Message === 'INVALID_TICKET', r.body);
  r = await call({ body: { Ticket: 'expired-ticket' } });
  check('expired ticket rejected', r.body.Message === 'SESSION_EXPIRED', r.body);
  r = await call({ body: { Ticket: 'other-ticket' } });
  check("someone else's ticket for this ID rejected (spoof)", r.body.Message === 'SPOOF_DETECTED', r.body);
  check('spoof attempt is logged', world.logs.some((l) => l.data && l.data.reason === 'SPOOF_DETECTED'));
  check('logs never contain a ticket', !JSON.stringify(world.logs).includes('other-ticket'));
  r = await call({ token: 'forged-token' });
  check('invalid Photon token rejected', r.body.Message === 'INVALID_TOKEN', r.body);

  console.log('\n--- bans ---');
  resetWorld();
  world.bannedAccounts[PLAYER] = { Active: true, Reason: 'cheating' };
  r = await call();
  check('permanently banned account rejected', r.body.Message === 'BANNED', r.body);
  resetWorld();
  world.bannedAccounts[PLAYER] = { Active: true, Expires: new Date(Date.now() + 3600e3).toISOString() };
  r = await call();
  check('temporarily banned account rejected', r.body.Message === 'BANNED', r.body);
  resetWorld();
  world.bannedAccounts[PLAYER] = { Active: true, Expires: new Date(Date.now() - 3600e3).toISOString() };
  r = await call();
  check('expired ban lets the player in', r.body.ResultCode === 1, r.body);
  resetWorld();
  world.authBanned[PLAYER] = true;
  r = await call();
  check('ban reported by the ticket check rejected', r.body.Message === 'BANNED', r.body);

  console.log('\n--- attestation and version: monitor mode (default) ---');
  resetWorld();
  delete world.attested[PLAYER];
  r = await call();
  check('monitor: unattested player still let in', r.body.ResultCode === 1, r.body);
  check('monitor: and it is logged as would_reject', world.logs.some((l) => l.event === 'photon.would_reject' && /NOT_ATTESTED/.test(l.data.reasons)), world.logs);
  check('monitor: cookie says not attested', r.body.AuthCookie && r.body.AuthCookie.attested === false, r.body);

  console.log('\n--- attestation and version: enforce mode ---');
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  delete world.attested[PLAYER];
  r = await call();
  check('enforce: unattested player rejected', r.body.ResultCode === 2 && r.body.Message === 'ATTESTATION_REQUIRED', r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  r = await call({ body: { ClientVersion: 'Superior180' } });
  check('enforce: old version rejected', r.body.Message === 'VERSION_MISMATCH', r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  r = await call({ body: { ClientVersion: 'Superior186' } });
  check('enforce: version at/above MinVersion let in', r.body.ResultCode === 1, r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  r = await call({ body: { ClientVersion: '' , AppVersion: '' } });
  check('enforce: missing client version rejected', r.body.Message === 'NO_CLIENT_VERSION', r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  world.titleData = {};
  r = await call({ body: { ClientVersion: 'anything' } });
  check('enforce: no Version in title data does not block', r.body.ResultCode === 1, r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  world.storeDown = true;
  r = await call();
  check('enforce: attestation store outage alone does not lock players out', r.body.ResultCode === 1, r.body);
  check('enforce: but the outage is logged', world.logs.some((l) => /ATTESTATION_STORE_UNAVAILABLE/.test(JSON.stringify(l.data))));
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  r = await call({ username: 'DE0DE0DE0DE00001', token: 'dev-token', body: { UserId: 'DE0DE0DE0DE00001', Ticket: 'dev-ticket', ClientVersion: 'editor' } });
  check('enforce: dev account skips attestation and version', r.body.ResultCode === 1 && r.body.AuthCookie.dev === true, r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  world.bannedAccounts.DE0DE0DE0DE00001 = { Active: true };
  r = await call({ username: 'DE0DE0DE0DE00001', token: 'dev-token', body: { UserId: 'DE0DE0DE0DE00001', Ticket: 'dev-ticket' } });
  check('enforce: a banned dev account is still rejected', r.body.Message === 'BANNED', r.body);

  console.log('\n--- Meta user proof (nonce) ---');
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  r = await call({ body: { Nonce: 'real-proof-12345678', MetaUserId: '12345678' } });
  check('enforce: real Meta proof let in', r.body.ResultCode === 1, r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  r = await call({ body: { Nonce: 'forged-proof', MetaUserId: '12345678' } });
  check('enforce: forged Meta proof rejected', r.body.ResultCode === 2 && r.body.Message === 'META_PROOF_INVALID', r.body);
  resetWorld();
  r = await call({ body: { Nonce: 'forged-proof', MetaUserId: '12345678' } });
  check('monitor: forged Meta proof only logged', r.body.ResultCode === 1 && world.logs.some((l) => /META_PROOF_INVALID/.test(JSON.stringify(l.data))), r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  r = await call();
  check('enforce: no proof sent (Editor / PC) is fine', r.body.ResultCode === 1 && !world.proofChecks, r.body);
  resetWorld();
  process.env.PHOTON_AUTH_MODE = 'enforce';
  world.metaDown = true;
  r = await call({ body: { Nonce: 'real-proof-12345678', MetaUserId: '12345678' } });
  check('enforce: Meta unreachable does not lock players out', r.body.ResultCode === 1, r.body);
  check('enforce: but it is logged', world.logs.some((l) => l.event === 'photon.meta_unavailable'));
  check('logs never contain the proof', !JSON.stringify(world.logs).includes('real-proof'));

  console.log('\n--- outages ---');
  resetWorld();
  world.playfabDown = true;
  r = await call();
  check('PlayFab down -> AUTH_SERVICE_UNAVAILABLE (fails closed, clear reason)', r.body.ResultCode === 2 && r.body.Message === 'AUTH_SERVICE_UNAVAILABLE', r.body);
  resetWorld();
  world.tokenDown = true;
  r = await call();
  check('Photon token check unreachable -> AUTH_SERVICE_UNAVAILABLE', r.body.Message === 'AUTH_SERVICE_UNAVAILABLE', r.body);

  console.log('\n--- abuse ---');
  resetWorld();
  for (let i = 0; i < 15; i++) await call({ body: { Ticket: 'made-up-' + i } });
  r = await call();
  check('15 bad tickets in a minute -> TOO_MANY_ATTEMPTS, even with a good one', r.body.Message === 'TOO_MANY_ATTEMPTS', r.body);
  r = await call({ username: OTHER, token: 'other-token', body: { UserId: OTHER, Ticket: 'other-ticket' } });
  check('other players are not affected', r.body.ResultCode === 1, r.body);

  console.log('\n--- version helper ---');
  const va = handler._versionAllowed;
  check('exact match ok', va('Superior187', { version: 'Superior187' }).ok);
  check('case-insensitive match ok', va('superior187', { version: 'Superior187' }).ok);
  check('below min rejected', !va('Superior100', { version: 'Superior187', minVersion: 'Superior185' }).ok);
  check('no min: older rejected', !va('Superior186', { version: 'Superior187' }).ok);

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
