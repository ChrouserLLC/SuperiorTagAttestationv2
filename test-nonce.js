/**
 * Local test for nonce single-use / replay / expiry enforcement.
 * Run: node test-nonce.js
 */
const { issueNonce, consumeNonce } = require('./lib/nonceStore');

let pass = 0, fail = 0;
function check(name, condition) {
  if (condition) { console.log('  PASS  ' + name); pass++; }
  else { console.log('  FAIL  ' + name); fail++; }
}

(async () => {
  console.log('\n--- nonce store ---');

  // 1. Issue returns a distinct, long, random nonce.
  const n1 = await issueNonce('sessionA', 300);
  check('issue returns a nonce', typeof n1 === 'string' && n1.length > 20);
  const n2 = await issueNonce('sessionA', 300);
  check('nonces are unique', n1 !== n2);

  // 2. First use succeeds.
  const first = await consumeNonce(n1, 'sessionA');
  check('first consume succeeds', first.ok === true);

  // 3. Replay of the same nonce fails.
  const replay = await consumeNonce(n1, 'sessionA');
  check('REPLAY is rejected', replay.ok === false);
  check('replay reason is explicit', replay.reason === 'NONCE_UNKNOWN_OR_USED');

  // 4. Session mismatch is rejected.
  const n3 = await issueNonce('sessionA', 300);
  const wrongSession = await consumeNonce(n3, 'sessionB');
  check('session mismatch rejected', wrongSession.ok === false);

  // 5. Expired nonce is rejected.
  const n4 = await issueNonce('sessionA', 0);
  await new Promise((r) => setTimeout(r, 20));
  const expired = await consumeNonce(n4, 'sessionA');
  check('expired nonce rejected', expired.ok === false);

  // 6. Garbage input is rejected without throwing.
  const bad = await consumeNonce('not-a-real-nonce', 'sessionA');
  check('unknown nonce rejected', bad.ok === false);
  const nullish = await consumeNonce(null, 'sessionA');
  check('null nonce rejected', nullish.ok === false);

  console.log('\n--- policy evaluation ---');
  const { evaluateClaims } = require('./lib/metaVerify');
  const { getConfig, VERDICT } = require('./lib/policy');
  const cfg = getConfig();
  cfg.expectedPackageId = 'com.example.game';
  cfg.expectedCertSha256 = ['aabbcc'];
  cfg.allowUnevaluatedDevice = false;

  const goodClaims = {
    nonce: 'N',
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 600,
    app_integrity_state: 'StoreRecognized',
    device_integrity_state: 'PASSED',
    package_id: 'com.example.game',
    package_cert_sha256_digest: 'aabbcc',
  };

  check('good token -> VERIFIED',
    evaluateClaims(goodClaims, 'N', cfg).verdict === VERDICT.VERIFIED);

  check('nonce mismatch -> INVALID',
    evaluateClaims({ ...goodClaims, nonce: 'other' }, 'N', cfg).verdict === VERDICT.INVALID_ATTESTATION);

  check('expired token -> INVALID',
    evaluateClaims({ ...goodClaims, exp: 1 }, 'N', cfg).verdict === VERDICT.INVALID_ATTESTATION);

  check('NotRecognized -> UNRECOGNIZED_APPLICATION',
    evaluateClaims({ ...goodClaims, app_integrity_state: 'NotRecognized' }, 'N', cfg).verdict === VERDICT.UNRECOGNIZED_APPLICATION);

  check('wrong package -> UNRECOGNIZED_APPLICATION',
    evaluateClaims({ ...goodClaims, package_id: 'com.evil.game' }, 'N', cfg).verdict === VERDICT.UNRECOGNIZED_APPLICATION);

  check('wrong cert -> UNRECOGNIZED_APPLICATION',
    evaluateClaims({ ...goodClaims, package_cert_sha256_digest: 'deadbeef' }, 'N', cfg).verdict === VERDICT.UNRECOGNIZED_APPLICATION);

  check('device FAILED -> UNTRUSTED_DEVICE',
    evaluateClaims({ ...goodClaims, device_integrity_state: 'FAILED' }, 'N', cfg).verdict === VERDICT.UNTRUSTED_DEVICE);

  check('device NotEvaluated -> UNTRUSTED_DEVICE (strict)',
    evaluateClaims({ ...goodClaims, device_integrity_state: 'NotEvaluated' }, 'N', cfg).verdict === VERDICT.UNTRUSTED_DEVICE);

  const lenient = { ...cfg, allowUnevaluatedDevice: true };
  check('device NotEvaluated -> VERIFIED (lenient)',
    evaluateClaims({ ...goodClaims, device_integrity_state: 'NotEvaluated' }, 'N', lenient).verdict === VERDICT.VERIFIED);

  check('missing claims -> INVALID', evaluateClaims(null, 'N', cfg).verdict === VERDICT.INVALID_ATTESTATION);

  console.log('\n--- fail mode ---');
  check('default fail mode is closed', getConfig().failMode === 'closed');

  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail === 0 ? 0 : 1);
})();
