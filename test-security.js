/**
 * Regression tests for the attestation hardening:
 *   - a nonce can be consumed exactly once even under a race
 *   - FAIL_MODE=open never turns a token Meta refused into VERIFIED
 *   - rate limiting keys on the platform-set IP, not a client-written header
 * Run: node test-security.js
 */
let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { console.log('  PASS  ' + name); pass++; }
  else { console.log('  FAIL  ' + name + (extra ? '  -> ' + extra : '')); fail++; }
}

function mockRes() {
  const res = { statusCode: 0, body: null, headers: {} };
  res.setHeader = (k, v) => { res.headers[k] = v; };
  res.status = (c) => { res.statusCode = c; return res; };
  res.json = (b) => { res.body = b; return res; };
  return res;
}

(async () => {
  delete process.env.REDIS_URL;
  delete process.env.KV_REST_API_URL;
  delete process.env.KV_REST_API_TOKEN;
  delete process.env.LOG_WEBHOOK_URL;

  console.log('\n--- KV REST: racing consumes ---');
  {
    process.env.KV_REST_API_URL = 'https://kv.example';
    process.env.KV_REST_API_TOKEN = 't';
    const store = new Map();
    const realFetch = global.fetch;
    global.fetch = async (url, opts) => {
      const u = new URL(url);
      const [, cmd, rawKey] = u.pathname.split('/');
      const key = decodeURIComponent(rawKey);
      const ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
      if (cmd === 'set') { store.set(key, JSON.parse(opts.body)); return ok('OK'); }
      if (cmd === 'getdel') { const v = store.get(key) ?? null; store.delete(key); return ok(v); }
      if (cmd === 'get') return ok(store.get(key) ?? null);
      if (cmd === 'del') { const had = store.delete(key); return ok(had ? 1 : 0); }
      return { ok: false, status: 404, json: async () => ({}) };
    };
    delete require.cache[require.resolve('./lib/nonceStore')];
    const ns = require('./lib/nonceStore');
    const nonce = await ns.issueNonce('s1', 60);
    const results = await Promise.all([ns.consumeNonce(nonce, 's1'), ns.consumeNonce(nonce, 's1')]);
    check('exactly one racer wins (getdel)', results.filter((r) => r.ok).length === 1,
      JSON.stringify(results));

    // Store without GETDEL: fallback must still let only one through.
    global.fetch = async (url, opts) => {
      const u = new URL(url);
      const [, cmd, rawKey] = u.pathname.split('/');
      const key = decodeURIComponent(rawKey);
      const ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
      if (cmd === 'set') { store.set(key, JSON.parse(opts.body)); return ok('OK'); }
      if (cmd === 'getdel') return { ok: false, status: 400, json: async () => ({ error: 'unknown command' }) };
      if (cmd === 'get') return ok(store.get(key) ?? null);
      if (cmd === 'del') { const had = store.delete(key); return ok(had ? 1 : 0); }
      return { ok: false, status: 404, json: async () => ({}) };
    };
    const n2 = await ns.issueNonce('s1', 60);
    const r2 = await Promise.all([ns.consumeNonce(n2, 's1'), ns.consumeNonce(n2, 's1')]);
    check('exactly one racer wins (get+del fallback)', r2.filter((r) => r.ok).length === 1,
      JSON.stringify(r2));
    global.fetch = realFetch;
    delete process.env.KV_REST_API_URL;
    delete process.env.KV_REST_API_TOKEN;
  }

  console.log('\n--- FAIL_MODE=open cannot be abused ---');
  process.env.META_APP_ID = '1';
  process.env.META_APP_SECRET = 's';
  process.env.FAIL_MODE = 'open';
  delete require.cache[require.resolve('./lib/nonceStore')];
  delete require.cache[require.resolve('./api/verify')];
  delete require.cache[require.resolve('./api/challenge')];
  const challenge = require('./api/challenge');
  const verify = require('./api/verify');

  async function runVerify(metaStatus, ip) {
    const cres = mockRes();
    await challenge({ method: 'POST', body: { sessionId: 'sx' }, headers: { 'x-real-ip': ip } }, cres);
    global.fetch = async () => ({ ok: metaStatus < 300, status: metaStatus,
      json: async () => ({ error: { message: 'Invalid OAuth access token', code: 190 } }) });
    const vres = mockRes();
    await verify({ method: 'POST', headers: { 'x-real-ip': ip },
      body: { sessionId: 'sx', nonce: cres.body.nonce, token: 'x'.repeat(64) } }, vres);
    return vres.body;
  }

  let b = await runVerify(400, '10.0.0.1');
  check('Meta 400 + FAIL_MODE=open is NOT verified', b.verdict !== 'VERIFIED', JSON.stringify(b));
  b = await runVerify(503, '10.0.0.2');
  check('Meta 503 + FAIL_MODE=open still fails open', b.verdict === 'VERIFIED' && b.reason === 'FAIL_OPEN',
    JSON.stringify(b));
  process.env.FAIL_MODE = 'closed';
  b = await runVerify(503, '10.0.0.3');
  check('Meta 503 + FAIL_MODE=closed is UNAVAILABLE', b.verdict === 'UNAVAILABLE', JSON.stringify(b));

  console.log('\n--- client IP ---');
  const { clientIp } = require('./lib/clientIp');
  check('x-real-ip wins over a client-written x-forwarded-for',
    clientIp({ headers: { 'x-real-ip': '1.2.3.4', 'x-forwarded-for': '9.9.9.9' } }) === '1.2.3.4');
  check('without platform headers, the proxy-appended XFF entry is used',
    clientIp({ headers: { 'x-forwarded-for': '9.9.9.9, 1.2.3.4' } }) === '1.2.3.4');

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
