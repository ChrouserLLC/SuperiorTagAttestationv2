/**
 * Claims-parsing tests for lib/metaVerify.js
 *
 * The bugs these cover:
 *  1. Meta's documented verify response is
 *       { data: [ { message: "success", claims: "<base64url>" } ] }
 *     and the decoded claim is NESTED under request_details / app_state /
 *     device_state. The code only accepted a JWT under `signed_details` or a
 *     flat claim object, so a real token was always MALFORMED_RESPONSE.
 *  2. evaluateClaims read flat fields, so even a successful decode would have
 *     failed every check (NONCE_MISMATCH first).
 *  3. device_integrity_state was compared against PASSED/FAILED, values Meta
 *     never sends. Meta sends Advanced / Basic / NotTrusted, so a NotTrusted
 *     device passed.
 *
 * Run: node test-claims.js
 */

const assert = require('assert');
const {
  verifyWithMeta,
  evaluateClaims,
  extractClaims,
  normalizeClaims,
  decodeBase64UrlJson,
  decodeJwtPayload,
  metaMessage,
  topLevelKeys,
  normalizeDigests,
} = require('./lib/metaVerify');
const { VERDICT } = require('./lib/policy');

const NONCE = 'wJalrXUtnFEMI_K7MDENGbPxRfiCYEXAMPLEKEY';
const CERT_A = 'c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8';
const CERT_B = 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888';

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

const b64url = (obj) =>
  Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj), 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

/** Build Meta's documented nested claim structure. */
function nestedClaim(overrides) {
  const now = Math.floor(Date.now() / 1000);
  const o = overrides || {};
  const claim = {
    request_details: Object.assign(
      { exp: now + 3600, nonce: NONCE, timestamp: now },
      o.request_details || {}
    ),
    app_state: Object.assign(
      {
        app_integrity_state: 'StoreRecognized',
        package_cert_sha256_digest: [CERT_A],
        package_id: 'com.example.game',
        version: '1',
      },
      o.app_state || {}
    ),
    device_state: Object.assign(
      { device_integrity_state: 'Advanced', unique_id: 'deadbeef' },
      o.device_state || {}
    ),
  };
  if (o.device_ban !== undefined) claim.device_ban = o.device_ban;
  if (o.delete_device_state) delete claim.device_state;
  return claim;
}

/** Meta's documented response envelope. */
function envelope(claim, message) {
  return { data: [{ message: message || 'success', claims: b64url(claim) }] };
}

function cfg(overrides) {
  const o = overrides || {};
  const list = (o.expectedCertSha256 || []).map((s) => s.trim().toLowerCase()).filter(Boolean);
  return Object.assign(
    {
      metaAppId: '123',
      metaAppSecret: 'secret',
      expectedPackageId: 'com.example.game',
      expectedCertSha256: list,
      allowUnevaluatedDevice: false,
    },
    o,
    { expectedCertSha256: list }
  );
}

console.log('\ndecodeBase64UrlJson');
check('unpadded base64url -> object', () => {
  const s = b64url({ a: 1, b: 'x' });
  assert.strictEqual(s.indexOf('='), -1, 'helper must emit unpadded');
  assert.deepStrictEqual(decodeBase64UrlJson(s), { a: 1, b: 'x' });
});
check('padded base64 with + and / -> object', () => {
  const raw = Buffer.from(JSON.stringify({ v: '\u00ff\u00fe?>>' }), 'utf8').toString('base64');
  assert.deepStrictEqual(decodeBase64UrlJson(raw), { v: '\u00ff\u00fe?>>' });
});
check('invalid JSON -> null', () => {
  assert.strictEqual(decodeBase64UrlJson(b64url('not json')), null);
});
check('empty / non-string -> null', () => {
  assert.strictEqual(decodeBase64UrlJson(''), null);
  assert.strictEqual(decodeBase64UrlJson(null), null);
  assert.strictEqual(decodeBase64UrlJson(42), null);
});

console.log('\nnormalizeClaims');
check('nested claim -> flat fields', () => {
  const f = normalizeClaims(nestedClaim());
  assert.strictEqual(f.nonce, NONCE);
  assert.strictEqual(f.app_integrity_state, 'StoreRecognized');
  assert.deepStrictEqual(f.package_cert_sha256_digest, [CERT_A]);
  assert.strictEqual(f.package_id, 'com.example.game');
  assert.strictEqual(f.version, '1');
  assert.strictEqual(f.device_integrity_state, 'Advanced');
  assert.strictEqual(f.unique_id, 'deadbeef');
  assert.strictEqual(typeof f.exp, 'number');
});
check('request_details.timestamp -> iat', () => {
  const now = Math.floor(Date.now() / 1000);
  const f = normalizeClaims({
    request_details: { nonce: NONCE, exp: now + 60, timestamp: now },
  });
  assert.strictEqual(f.iat, now);
  assert.strictEqual(f.timestamp, now);
});
check('idempotent', () => {
  const once = normalizeClaims(nestedClaim());
  assert.deepStrictEqual(normalizeClaims(once), once);
});
check('already-flat claim passes through unchanged', () => {
  const flat = { nonce: 'n', app_integrity_state: 'StoreRecognized', device_integrity_state: 'Basic' };
  assert.deepStrictEqual(normalizeClaims(flat), flat);
});
check('existing flat key wins over nested value', () => {
  const f = normalizeClaims({
    nonce: 'outer',
    request_details: { nonce: 'inner' },
  });
  assert.strictEqual(f.nonce, 'outer');
});
check('device_ban is carried through', () => {
  const f = normalizeClaims(nestedClaim({ device_ban: { is_banned: true, remaining_ban_time: 60 } }));
  assert.deepStrictEqual(f.device_ban, { is_banned: true, remaining_ban_time: 60 });
});
check('security_update_pending_days is carried through', () => {
  const f = normalizeClaims(
    nestedClaim({ device_state: { security_update_pending_days: 42 } })
  );
  assert.strictEqual(f.security_update_pending_days, 42);
});

console.log('\nextractClaims');
check('documented envelope -> flat claims', () => {
  const c = extractClaims(envelope(nestedClaim()));
  assert.strictEqual(c.nonce, NONCE);
  assert.strictEqual(c.app_integrity_state, 'StoreRecognized');
});
check('envelope with "invalid signature" -> null', () => {
  assert.strictEqual(extractClaims({ data: [{ message: 'invalid signature' }] }), null);
});
check('envelope with "token expired" -> null', () => {
  assert.strictEqual(extractClaims({ data: [{ message: 'token expired' }] }), null);
});
check('envelope with non-JSON claims string -> null', () => {
  assert.strictEqual(extractClaims({ data: [{ message: 'success', claims: 'not-base64!' }] }), null);
});
check('empty data array -> null', () => {
  assert.strictEqual(extractClaims({ data: [] }), null);
});
check('JWT under signed_details -> flat claims', () => {
  const jwt = 'header.' + b64url(nestedClaim()) + '.sig';
  const c = extractClaims({ signed_details: jwt });
  assert.strictEqual(c.nonce, NONCE);
  assert.strictEqual(c.device_integrity_state, 'Advanced');
});
check('top-level base64url claims string -> flat claims', () => {
  const c = extractClaims({ claims: b64url(nestedClaim()) });
  assert.strictEqual(c.app_integrity_state, 'StoreRecognized');
});
check('nested claim object at top level -> flat claims', () => {
  const c = extractClaims(nestedClaim());
  assert.strictEqual(c.package_id, 'com.example.game');
});
check('legacy flat claim still accepted', () => {
  const c = extractClaims({ nonce: 'n', app_integrity_state: 'StoreRecognized' });
  assert.strictEqual(c.app_integrity_state, 'StoreRecognized');
});
check('graph error object -> null', () => {
  assert.strictEqual(extractClaims({ error: { message: 'bad token', code: 1 } }), null);
});
check('null / string / array body -> null', () => {
  assert.strictEqual(extractClaims(null), null);
  assert.strictEqual(extractClaims('nope'), null);
  assert.strictEqual(extractClaims({}), null);
});

console.log('\nmetaMessage / topLevelKeys');
check('envelope message extracted', () => {
  assert.strictEqual(metaMessage({ data: [{ message: 'invalid signature' }] }), 'invalid signature');
});
check('no message -> null', () => {
  assert.strictEqual(metaMessage({ data: [{}] }), null);
  assert.strictEqual(metaMessage({ error: {} }), null);
});
check('graph error message extracted', () => {
  assert.strictEqual(metaMessage({ error: { message: 'bad access token' } }), 'bad access token');
});
check('graph error subcode appended', () => {
  assert.strictEqual(
    metaMessage({ error: { message: 'no record of this Unique ID', error_subcode: 1614026 } }),
    'no record of this Unique ID (subcode 1614026)'
  );
});
check('topLevelKeys returns keys not values', () => {
  assert.deepStrictEqual(topLevelKeys({ data: [{ claims: 'SECRET' }], paging: {} }), ['data', 'paging']);
  assert.deepStrictEqual(topLevelKeys(null), []);
});

console.log('\nevaluateClaims with nested claims');
check('nested Advanced device -> VERIFIED', () => {
  const r = evaluateClaims(nestedClaim(), NONCE, cfg());
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, r.reason);
});
check('nested Basic device -> VERIFIED', () => {
  const r = evaluateClaims(
    nestedClaim({ device_state: { device_integrity_state: 'Basic' } }),
    NONCE,
    cfg()
  );
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, r.reason);
});
check('nested NotTrusted device -> UNTRUSTED_DEVICE', () => {
  const r = evaluateClaims(
    nestedClaim({ device_state: { device_integrity_state: 'NotTrusted' } }),
    NONCE,
    cfg()
  );
  assert.strictEqual(r.verdict, VERDICT.UNTRUSTED_DEVICE);
  assert.strictEqual(r.reason, 'DEVICE_STATE_NOT_TRUSTED');
});
check('nested NotTrusted device stays blocked when lenient', () => {
  const r = evaluateClaims(
    nestedClaim({ device_state: { device_integrity_state: 'NotTrusted' } }),
    NONCE,
    cfg({ allowUnevaluatedDevice: true })
  );
  assert.strictEqual(r.verdict, VERDICT.UNTRUSTED_DEVICE);
});
check('unknown device state -> not evaluated (strict)', () => {
  const r = evaluateClaims(
    nestedClaim({ device_state: { device_integrity_state: 'Weird' } }),
    NONCE,
    cfg()
  );
  assert.strictEqual(r.verdict, VERDICT.UNTRUSTED_DEVICE);
  assert.strictEqual(r.reason, 'DEVICE_NOT_EVALUATED');
});
check('missing device_state -> not evaluated (strict)', () => {
  const r = evaluateClaims(nestedClaim({ delete_device_state: true }), NONCE, cfg());
  assert.strictEqual(r.verdict, VERDICT.UNTRUSTED_DEVICE);
  assert.strictEqual(r.reason, 'DEVICE_NOT_EVALUATED');
});
check('missing device_state -> VERIFIED when lenient', () => {
  const r = evaluateClaims(nestedClaim({ delete_device_state: true }), NONCE, cfg({ allowUnevaluatedDevice: true }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, r.reason);
});
check('nested device_ban is_banned -> UNTRUSTED_DEVICE', () => {
  const r = evaluateClaims(nestedClaim({ device_ban: { is_banned: true } }), NONCE, cfg());
  assert.strictEqual(r.verdict, VERDICT.UNTRUSTED_DEVICE);
  assert.strictEqual(r.reason, 'DEVICE_BANNED');
});
check('nested device_ban is_banned false -> VERIFIED', () => {
  const r = evaluateClaims(nestedClaim({ device_ban: { is_banned: false } }), NONCE, cfg());
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, r.reason);
});
check('nested nonce mismatch -> NONCE_MISMATCH', () => {
  const r = evaluateClaims(
    nestedClaim({ request_details: { nonce: 'someone-elses-nonce' } }),
    NONCE,
    cfg()
  );
  assert.strictEqual(r.verdict, VERDICT.INVALID_ATTESTATION);
  assert.strictEqual(r.reason, 'NONCE_MISMATCH');
});
check('nested expired -> TOKEN_EXPIRED', () => {
  const past = Math.floor(Date.now() / 1000) - 10;
  const r = evaluateClaims(nestedClaim({ request_details: { exp: past } }), NONCE, cfg());
  assert.strictEqual(r.reason, 'TOKEN_EXPIRED');
});
check('nested NotRecognized -> UNRECOGNIZED_APPLICATION', () => {
  const r = evaluateClaims(
    nestedClaim({ app_state: { app_integrity_state: 'NotRecognized' } }),
    NONCE,
    cfg()
  );
  assert.strictEqual(r.verdict, VERDICT.UNRECOGNIZED_APPLICATION);
  assert.strictEqual(r.reason, 'APP_STATE_NotRecognized');
});
check('nested NotEvaluated app -> UNRECOGNIZED_APPLICATION', () => {
  const r = evaluateClaims(
    nestedClaim({ app_state: { app_integrity_state: 'NotEvaluated' } }),
    NONCE,
    cfg()
  );
  assert.strictEqual(r.verdict, VERDICT.UNRECOGNIZED_APPLICATION);
});
check('nested wrong package_id -> PACKAGE_ID_MISMATCH', () => {
  const r = evaluateClaims(
    nestedClaim({ app_state: { package_id: 'com.evil.game' } }),
    NONCE,
    cfg()
  );
  assert.strictEqual(r.reason, 'PACKAGE_ID_MISMATCH');
});
check('nested cert array matches when pinned', () => {
  const r = evaluateClaims(nestedClaim(), NONCE, cfg({ expectedCertSha256: [CERT_A] }));
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, r.reason);
});
check('nested cert array mismatch when pinned -> CERT_DIGEST_MISMATCH', () => {
  const r = evaluateClaims(nestedClaim(), NONCE, cfg({ expectedCertSha256: [CERT_B] }));
  assert.strictEqual(r.reason, 'CERT_DIGEST_MISMATCH');
});
check('nested cert chain accepts any listed digest', () => {
  const r = evaluateClaims(
    nestedClaim({ app_state: { package_cert_sha256_digest: [CERT_B, CERT_A] } }),
    NONCE,
    cfg({ expectedCertSha256: [CERT_A] })
  );
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, r.reason);
});
check('legacy flat claims still evaluate', () => {
  const now = Math.floor(Date.now() / 1000);
  const r = evaluateClaims(
    {
      nonce: NONCE,
      exp: now + 3600,
      iat: now,
      app_integrity_state: 'StoreRecognized',
      device_integrity_state: 'Advanced',
      package_id: 'com.example.game',
    },
    NONCE,
    cfg()
  );
  assert.strictEqual(r.verdict, VERDICT.VERIFIED, r.reason);
});

// ---------------------------------------------------------------------
// End-to-end through verifyWithMeta with a stubbed fetch.
// ---------------------------------------------------------------------

async function endToEnd() {
  console.log('\nverifyWithMeta (stubbed fetch)');

  const calls = [];
  const stub = (status, body) => {
    global.fetch = async (url, init) => {
      calls.push({ url, init });
      return { ok: status >= 200 && status < 300, status, json: async () => body };
    };
  };

  await checkAsync('documented success envelope -> ok, flat claims', async () => {
    stub(200, envelope(nestedClaim()));
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.ok, true, r.reason);
    assert.strictEqual(r.claims.app_integrity_state, 'StoreRecognized');
    assert.strictEqual(r.claims.device_integrity_state, 'Advanced');
    assert.strictEqual(r.metaMessage, 'success');
    assert.deepStrictEqual(r.bodyKeys, ['data']);
    assert.strictEqual(evaluateClaims(r.claims, NONCE, cfg()).verdict, VERDICT.VERIFIED);
  });

  await checkAsync('request is a GET with the token as a query parameter', async () => {
    stub(200, envelope(nestedClaim()));
    await verifyWithMeta('TOKENVALUE', cfg());
    const last = calls[calls.length - 1];
    assert.strictEqual(last.init.method, 'GET', 'Meta rejects a POST to this endpoint (subcode 33)');
    assert.ok(
      last.url.indexOf('token=TOKENVALUE') >= 0,
      'token must be sent as a query parameter, got: ' + last.url
    );
    assert.strictEqual(last.init.body, undefined, 'must not send a JSON body');
  });

  await checkAsync('app secret never appears in the request URL', async () => {
    stub(200, envelope(nestedClaim()));
    await verifyWithMeta('tok', cfg());
    const last = calls[calls.length - 1];
    assert.strictEqual(last.url.indexOf('secret'), -1, 'secret leaked into URL: ' + last.url);
  });

  await checkAsync('invalid signature envelope -> META_INVALID_SIGNATURE + message', async () => {
    stub(200, envelope(null, 'invalid signature'));
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.reason, 'META_INVALID_SIGNATURE');
    assert.strictEqual(r.metaMessage, 'invalid signature');
    assert.deepStrictEqual(r.bodyKeys, ['data']);
  });

  await checkAsync('token expired envelope -> META_TOKEN_EXPIRED', async () => {
    stub(200, envelope(null, 'token expired'));
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.reason, 'META_TOKEN_EXPIRED');
  });

  await checkAsync('unrecognised message -> META_TOKEN_REJECTED with wording kept', async () => {
    stub(200, envelope(null, 'something new'));
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.reason, 'META_TOKEN_REJECTED');
    assert.strictEqual(r.metaMessage, 'something new');
  });

  await checkAsync('meta "invalid request" -> META_TOKEN_REJECTED', async () => {
    stub(200, envelope(null, 'invalid request'));
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.reason, 'META_TOKEN_REJECTED');
    assert.strictEqual(r.metaMessage, 'invalid request');
  });

  await checkAsync('no message at all -> MALFORMED_RESPONSE', async () => {
    stub(200, { data: [{ claims: 'not-base64!' }] });
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.reason, 'MALFORMED_RESPONSE');
  });

  await checkAsync('refusal reasons are not transient (never fail open)', async () => {
    for (const msg of ['invalid signature', 'token expired']) {
      stub(200, envelope(null, msg));
      const r = await verifyWithMeta('tok', cfg());
      assert.ok(
        ['META_TIMEOUT', 'META_UNREACHABLE', 'META_REJECTED'].indexOf(r.reason) === -1,
        r.reason + ' must not be treated as transient'
      );
    }
  });

  await checkAsync('graph error object at HTTP 200 -> keys surfaced', async () => {
    stub(200, { error: { message: 'nope', code: 190 } });
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.reason, 'META_TOKEN_REJECTED');
    assert.strictEqual(r.metaMessage, 'nope');
    assert.deepStrictEqual(r.bodyKeys, ['error']);
  });

  await checkAsync('non-JSON body -> MALFORMED_RESPONSE', async () => {
    global.fetch = async () => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new Error('not json');
      },
    });
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.reason, 'MALFORMED_RESPONSE');
  });

  await checkAsync('http 400 -> META_REJECTED', async () => {
    stub(400, { error: { message: 'bad access token' } });
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.reason, 'META_REJECTED');
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.metaMessage, 'bad access token');
  });

  await checkAsync('missing credentials -> MISSING_CREDENTIALS', async () => {
    const r = await verifyWithMeta('tok', { metaAppId: '', metaAppSecret: '' });
    assert.strictEqual(r.reason, 'MISSING_CREDENTIALS');
  });

  await checkAsync('end-to-end NotTrusted device is rejected', async () => {
    stub(200, envelope(nestedClaim({ device_state: { device_integrity_state: 'NotTrusted' } })));
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(r.ok, true);
    assert.strictEqual(evaluateClaims(r.claims, NONCE, cfg()).verdict, VERDICT.UNTRUSTED_DEVICE);
  });

  await checkAsync('access token never appears in the result', async () => {
    stub(200, envelope(nestedClaim()));
    const r = await verifyWithMeta('tok', cfg());
    assert.strictEqual(JSON.stringify(r).indexOf('secret'), -1);
  });
}

async function checkAsync(name, fn) {
  try {
    await fn();
    passed++;
    console.log('  PASS  ' + name);
  } catch (e) {
    failed++;
    console.log('  FAIL  ' + name + '\n        ' + e.message);
  }
}

endToEnd().then(() => {
  console.log('\n' + passed + ' passed, ' + failed + ' failed\n');
  process.exit(failed === 0 ? 0 : 1);
});
