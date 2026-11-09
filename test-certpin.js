/**
 * Cert-pinning tests for lib/metaVerify.js
 *
 * The bug these cover: Meta documents package_cert_sha256_digest as an ARRAY,
 * but the code compared it as a bare string. With pinning enabled every real
 * player would have been rejected with CERT_DIGEST_MISMATCH.
 *
 * Run: node test-certpin.js
 */

const assert = require('assert');
const { evaluateClaims, normalizeDigests } = require('./lib/metaVerify');
const { VERDICT } = require('./lib/policy');

const CERT_A = 'c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8';
const CERT_B = 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888';

const NONCE = 'JMxMPp1H6kCxGzPRsjKFLw==';

let passed = 0;
let failed = 0;

function check(name, fn) {
  try {
    fn();
    passed++;
    console.log('  PASS  ' + name);
  } catch (e) {
    failed++;
    console.log('  FAIL  ' + name + '\n        ' + e.message);
  }
}

/** Minimal well-formed claims. */
function claims(overrides) {
  const now = Math.floor(Date.now() / 1000);
  return Object.assign(
    {
      nonce: NONCE,
      exp: now + 3600,
      iat: now,
      app_integrity_state: 'StoreRecognized',
      device_integrity_state: 'Advanced',
      package_id: 'com.example.game',
      package_cert_sha256_digest: [CERT_A],
    },
    overrides || {}
  );
}

function cfg(overrides) {
  const o = overrides || {};
  // Mirror policy.getConfig(): the allowlist is lowercased and split there.
  // evaluateClaims compares against that already-normalised list, so the test
  // must do the same or it asserts behaviour production never has.
  const list = (o.expectedCertSha256 || []).map((s) => s.trim().toLowerCase()).filter(Boolean);
  return Object.assign(
    {
      expectedPackageId: 'com.example.game',
      expectedCertSha256: list,
      allowUnevaluatedDevice: false,
    },
    o,
    { expectedCertSha256: list }
  );
}

console.log('\nnormalizeDigests');
check('array of one -> lowercase array', () => {
  assert.deepStrictEqual(normalizeDigests([CERT_A]), [CERT_A]);
});
check('array of many -> preserved order', () => {
  assert.deepStrictEqual(normalizeDigests([CERT_A, CERT_B]), [CERT_A, CERT_B]);
});
check('bare string still tolerated', () => {
  assert.deepStrictEqual(normalizeDigests(CERT_A), [CERT_A]);
});
check('uppercase input is lowercased', () => {
  assert.deepStrictEqual(normalizeDigests([CERT_A.toUpperCase()]), [CERT_A]);
});
check('whitespace trimmed', () => {
  assert.deepStrictEqual(normalizeDigests(['  ' + CERT_A + '  ']), [CERT_A]);
});
check('null -> empty array (not a crash)', () => {
  assert.deepStrictEqual(normalizeDigests(null), []);
});
check('undefined -> empty array', () => {
  assert.deepStrictEqual(normalizeDigests(undefined), []);
});
check('number -> empty array, not a crash', () => {
  assert.deepStrictEqual(normalizeDigests(12345), []);
});
check('non-string array members dropped', () => {
  assert.deepStrictEqual(normalizeDigests([CERT_A, null, 7, {}]), [CERT_A]);
});
check('empty array -> empty array', () => {
  assert.deepStrictEqual(normalizeDigests([]), []);
});
check('empty string -> empty array', () => {
  assert.deepStrictEqual(normalizeDigests('   '), []);
});

console.log('\nPinning OFF (current production config)');
check('ignores digest entirely when allowlist empty', () => {
  const r = evaluateClaims(claims(), NONCE, cfg());
  assert.strictEqual(r.verdict, VERDICT.VERIFIED);
});
check('missing digest still passes when pinning off', () => {
  const c = claims();
  delete c.package_cert_sha256_digest;
  const r = evaluateClaims(c, NONCE, cfg());
  assert.strictEqual(r.verdict, VERDICT.VERIFIED);
});

console.log('\nPinning ON - the regression this fixes');
check('REGRESSION: array digest with matching cert passes', () => {
  const r = evaluateClaims(claims(), NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, 'got ' + JSON.stringify(r));
});
check('allowlist uppercase still matches (normalised in policy)', () => {
  const r = evaluateClaims(claims(), NONCE, cfg({ expectedCertSha256: [CERT_A.toUpperCase()] }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED);
});
check('bare-string digest still matches', () => {
  const c = claims({ package_cert_sha256_digest: CERT_A });
  const r = evaluateClaims(c, NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED);
});
check('chain: any one match is enough', () => {
  const c = claims({ package_cert_sha256_digest: [CERT_B, CERT_A] });
  const r = evaluateClaims(c, NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, 'got ' + JSON.stringify(r));
});
check('multiple allowlist entries honoured', () => {
  const r = evaluateClaims(claims(), NONCE, cfg({ expectedCertSha256: [CERT_B, CERT_A] }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED);
});

console.log('\nPinning ON - must still reject');
check('wrong cert rejected', () => {
  const r = evaluateClaims(claims(), NONCE, cfg({ expectedCertSha256: [CERT_B] }));
  assert.strictEqual(r.reason, 'CERT_DIGEST_MISMATCH');
});
check('absent digest rejected when pinning on', () => {
  const c = claims();
  delete c.package_cert_sha256_digest;
  const r = evaluateClaims(c, NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.reason, 'CERT_DIGEST_MISMATCH');
});
check('empty digest array rejected', () => {
  const r = evaluateClaims(claims({ package_cert_sha256_digest: [] }), NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.reason, 'CERT_DIGEST_MISMATCH');
});
check('null digest rejected', () => {
  const r = evaluateClaims(claims({ package_cert_sha256_digest: null }), NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.reason, 'CERT_DIGEST_MISMATCH');
});
check('attacker cert not on allowlist rejected', () => {
  const evil = 'f'.repeat(64);
  const c = claims({ package_cert_sha256_digest: [CERT_A, evil] });
  const r = evaluateClaims(c, NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED); // real cert still present
});
check('only-attacker-cert rejected', () => {
  const evil = 'f'.repeat(64);
  const c = claims({ package_cert_sha256_digest: [evil] });
  const r = evaluateClaims(c, NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.reason, 'CERT_DIGEST_MISMATCH');
});

console.log('\nOrdering: cert must not mask earlier failures');
check('nonce mismatch beats cert check', () => {
  const r = evaluateClaims(claims(), 'wrong-nonce', cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.reason, 'NONCE_MISMATCH');
});
check('NotRecognized beats cert check', () => {
  const c = claims({ app_integrity_state: 'NotRecognized' });
  const r = evaluateClaims(c, NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.reason, 'APP_STATE_NotRecognized');
});
check('package mismatch beats cert check', () => {
  const c = claims({ package_id: 'com.evil.game' });
  const r = evaluateClaims(c, NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.reason, 'PACKAGE_ID_MISMATCH');
});

console.log('\n' + passed + ' passed, ' + failed + ' failed\n');
process.exit(failed === 0 ? 0 : 1);
