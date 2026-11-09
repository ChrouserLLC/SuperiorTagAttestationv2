/**
 * Verifies the 429 retry in lib/webhookLog.js.
 *
 * Discord rate-limits a single webhook to roughly 5 requests per 2 seconds. The
 * client batches a launch's worth of events, so bursts are normal and every
 * unanswered 429 is a log line the user never sees. These tests stub fetch and
 * assert the retry behaviour - including that it really waits - rather than
 * trusting it.
 *
 * Timers are left REAL on purpose: "did it back off?" is a question about
 * elapsed time, and a stubbed clock cannot answer it.
 */

const path = require('path');

process.env.LOG_WEBHOOK_URL = 'https://discord.com/api/webhooks/123/token';
process.env.LOG_REDACT_SECRETS = 'false';

let calls = 0;

function stubFetch(responses) {
  calls = 0;
  global.fetch = async () => {
    const spec = responses[Math.min(calls, responses.length - 1)];
    calls += 1;
    return {
      status: spec.status,
      ok: spec.status >= 200 && spec.status < 300,
      json: async () => spec.body || {},
      text: async () => spec.text || '',
    };
  };
}

// The clamp constant this test asserts against.
const MAX_RETRY_WAIT_MS = 3000;

const wh = require(path.join(__dirname, 'lib', 'webhookLog.js'));

const results = [];
function check(name, cond, detail) {
  results.push({ name, ok: !!cond, detail });
  console.log((cond ? '  PASS  ' : '  FAIL  ') + name + (cond ? '' : '  <-- ' + detail));
}

async function timed(fn) {
  const t0 = Date.now();
  const value = await fn();
  return { value, elapsed: Date.now() - t0 };
}

(async () => {
  console.log('429 hardening');

  // 429 twice then success -> exactly 3 posts, and it waited in between.
  stubFetch([
    { status: 429, body: { retry_after: 0.25 } },
    { status: 429, body: { retry_after: 0.25 } },
    { status: 204 },
  ]);
  let { value: r, elapsed } = await timed(() => wh.notify('retry.event', 'INFO', { a: 1 }));
  check('429,429,204 -> delivered', r && r.status === 204, JSON.stringify(r));
  check('429,429,204 -> retried twice (3 posts)', calls === 3, 'calls=' + calls);
  check('429,429,204 -> backed off (~500ms of waits)', elapsed >= 400, 'elapsed=' + elapsed + 'ms');

  // Retries are bounded: a permanently rate-limited webhook must not loop forever.
  stubFetch([{ status: 429, body: { retry_after: 0.1 } }]);
  ({ value: r } = await timed(() => wh.notify('retry.always429', 'WARN', { b: 2 })));
  check('permanent 429 -> bounded attempts (1 + 3 retries = 4 posts)', calls === 4, 'calls=' + calls);
  check('permanent 429 -> gives up with the 429 status', r && r.status === 429, JSON.stringify(r));

  // A huge retry_after must be clamped, or one busy channel pins the serverless
  // function open for an hour.
  stubFetch([{ status: 429, body: { retry_after: 3600 } }, { status: 204 }]);
  ({ value: r, elapsed } = await timed(() => wh.notify('retry.clamp', 'INFO', { c: 3 })));
  check('huge retry_after (1h) -> still delivers', r && r.status === 204, JSON.stringify(r));
  check(
    'huge retry_after -> clamped to ~' + MAX_RETRY_WAIT_MS + 'ms, not an hour',
    elapsed >= MAX_RETRY_WAIT_MS - 250 && elapsed <= MAX_RETRY_WAIT_MS + 2000,
    'elapsed=' + elapsed + 'ms'
  );

  // 429 with an unparseable body must fall back to the default wait, not crash.
  calls = 0;
  global.fetch = async () => {
    calls += 1;
    if (calls === 1) {
      return { status: 429, ok: false, json: async () => { throw new Error('not json'); }, text: async () => '' };
    }
    return { status: 204, ok: true, json: async () => ({}), text: async () => '' };
  };
  ({ value: r } = await timed(() => wh.notify('retry.badbody', 'INFO', { d: 4 })));
  check('429 with non-JSON body -> still retries and delivers', r && r.status === 204, JSON.stringify(r));

  // Non-429 failures must NOT be retried: a 400 is a real config error, and
  // retrying it just triples the noise.
  stubFetch([{ status: 400, text: 'bad payload' }]);
  ({ value: r } = await timed(() => wh.notify('retry.400', 'ERROR', { e: 5 })));
  check('400 -> not retried (1 post)', calls === 1, 'calls=' + calls);
  check('400 -> status surfaced', r && r.status === 400, JSON.stringify(r));

  // A network failure must still resolve rather than reject into the handler.
  calls = 0;
  global.fetch = async () => { calls += 1; throw new Error('ENOTFOUND'); };
  ({ value: r } = await timed(() => wh.notify('retry.netfail', 'ERROR', { f: 6 })));
  check('network failure -> resolves with an error, does not throw', r && !!r.error, JSON.stringify(r));

  // A bare webhook ID is a misconfiguration that would otherwise burn the retry
  // budget on an unparseable URL. It must be rejected without any network call.
  calls = 0;
  stubFetch([{ status: 204 }]);
  const saved = process.env.LOG_WEBHOOK_URL;
  process.env.LOG_WEBHOOK_URL = '1561840338035937290';
  ({ value: r } = await timed(() => wh.notify('retry.bareid', 'ERROR', { g: 7 })));
  process.env.LOG_WEBHOOK_URL = saved;
  check('bare webhook ID -> skipped, no network call', r && r.skipped === 'INVALID_WEBHOOK_URL' && calls === 0,
    JSON.stringify(r) + ' calls=' + calls);

  const failed = results.filter((x) => !x.ok).length;
  console.log('\n' + results.length + ' checks, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})();
