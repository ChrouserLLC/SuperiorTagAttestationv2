/**
 * Local harness: invokes the API handlers without the Vercel runtime.
 * Run: node test-handlers.js
 */
const challenge = require('./api/challenge');
const verify = require('./api/verify');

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

function mockReq(method, body) {
  return {
    method,
    body,
    headers: { 'x-forwarded-for': '127.0.0.1' },
    socket: { remoteAddress: '127.0.0.1' },
  };
}

(async () => {
  console.log('\n--- method guards ---');

  let r = mockRes();
  await challenge(mockReq('GET', {}), r);
  check('challenge rejects GET with 405', r.statusCode === 405, r.statusCode);

  r = mockRes();
  await verify(mockReq('GET', {}), r);
  check('verify rejects GET with 405', r.statusCode === 405, r.statusCode);

  console.log('\n--- verify input validation ---');

  r = mockRes();
  await verify(mockReq('POST', {}), r);
  check('missing token -> 400 INVALID_ATTESTATION',
    r.statusCode === 400 && r.body.verdict === 'INVALID_ATTESTATION',
    JSON.stringify(r.body));

  r = mockRes();
  await verify(mockReq('POST', { token: 'short', nonce: 'x' }), r);
  check('tiny token rejected', r.statusCode === 400, r.statusCode);

  r = mockRes();
  await verify(mockReq('POST', { token: 'a'.repeat(50), nonce: 'tiny' }), r);
  check('tiny nonce rejected', r.statusCode === 400, r.statusCode);

  console.log('\n--- unconfigured server fails safe ---');
  // No META_APP_ID/SECRET set in this shell.
  delete process.env.META_APP_ID;
  delete process.env.META_APP_SECRET;

  r = mockRes();
  await challenge(mockReq('POST', { sessionId: 's1' }), r);
  check('challenge without credentials -> 503 UNAVAILABLE (not a nonce)',
    r.statusCode === 503 && r.body.verdict === 'UNAVAILABLE',
    JSON.stringify(r.body));

  r = mockRes();
  await verify(mockReq('POST', {
    sessionId: 's1',
    nonce: 'a'.repeat(43),
    token: 'a'.repeat(50),
  }), r);
  const v = r.body && r.body.verdict;
  check('verify without credentials never returns VERIFIED',
    v !== 'VERIFIED', 'verdict=' + v);

  console.log('\n--- dev bypass (explicit) ---');
  process.env.DEV_BYPASS = 'true';
  r = mockRes();
  await verify(mockReq('POST', {
    sessionId: 's1', nonce: 'a'.repeat(43), token: 'a'.repeat(50),
  }), r);
  check('DEV_BYPASS=true -> VERIFIED', r.body && r.body.verdict === 'VERIFIED', JSON.stringify(r.body));
  delete process.env.DEV_BYPASS;

  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail === 0 ? 0 : 1);
})();
