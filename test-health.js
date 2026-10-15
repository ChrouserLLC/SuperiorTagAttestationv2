/**
 * Tests the health module and the status handler.
 * Run: node test-health.js
 */
const health = require('./lib/health');
const status = require('./api/status');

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
  console.log('\n--- health module (no credentials) ---');
  delete process.env.META_APP_ID;
  delete process.env.META_APP_SECRET;

  const r1 = await health.runAllChecks();
  check('returns a status', typeof r1.status === 'string', r1.status);
  check('returns 4 checks', r1.checks.length === 4, r1.checks.length);
  check('is NOT healthy without credentials', r1.status !== 'HEALTHY', r1.status);
  check('every check has id/label/ok/detail',
    r1.checks.every((c) => c.id && c.label && typeof c.ok === 'boolean' && typeof c.detail === 'string'));
  check('has ISO timestamp', !isNaN(Date.parse(r1.checkedAt)));

  console.log('\n--- security policy detection ---');
  process.env.DEV_BYPASS = 'true';
  const r2 = await health.runAllChecks();
  const cfg = r2.checks.find((c) => c.id === 'config');
  check('detects DEV_BYPASS enabled', cfg.ok === false && /DEV_BYPASS/.test(cfg.detail), cfg.detail);
  check('DEV_BYPASS is critical', cfg.critical === true);
  delete process.env.DEV_BYPASS;

  process.env.FAIL_MODE = 'open';
  const r3 = await health.runAllChecks();
  const cfg3 = r3.checks.find((c) => c.id === 'config');
  check('detects fail-open mode', cfg3.ok === false, cfg3.detail);
  delete process.env.FAIL_MODE;

  console.log('\n--- kv detection ---');
  delete process.env.KV_REST_API_URL;
  delete process.env.KV_REST_API_TOKEN;
  const r4 = await health.runAllChecks();
  const kv = r4.checks.find((c) => c.id === 'kv');
  check('detects missing KV', kv.ok === false && /KV not configured/.test(kv.detail), kv.detail);

  process.env.KV_REST_API_URL = 'https://example.fake';
  process.env.KV_REST_API_TOKEN = 'fake';
  const r5 = await health.runAllChecks();
  const kv5 = r5.checks.find((c) => c.id === 'kv');
  check('detects configured KV', kv5.ok === true, kv5.detail);
  delete process.env.KV_REST_API_URL;
  delete process.env.KV_REST_API_TOKEN;

  console.log('\n--- nonce round trip is live ---');
  const r6 = await health.runAllChecks();
  const nonce = r6.checks.find((c) => c.id === 'nonce');
  check('nonce round trip passes', nonce.ok === true, nonce.detail);

  console.log('\n--- status handler ---');
  let res = mockRes();
  await status({ method: 'POST', headers: {} }, res);
  check('rejects POST', res.statusCode === 405, res.statusCode);

  res = mockRes();
  await status({ method: 'GET', headers: {} }, res);
  check('GET returns JSON with status', res.body && typeof res.body.status === 'string', res.statusCode);
  check('sets no-store cache header', res.headers['Cache-Control'] && /no-store/.test(res.headers['Cache-Control']));
  check('unhealthy -> HTTP 503', res.statusCode === 503, res.statusCode);

  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail === 0 ? 0 : 1);
})();
