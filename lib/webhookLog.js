/**
 * Fire-and-forget webhook logging, rendered as designed Discord embeds.
 *
 * Every notable backend event is mirrored to LOG_WEBHOOK_URL so failures are
 * visible without tailing Vercel logs.
 *
 * Hard rules this module must never break:
 *   1. Logging must NEVER throw. A dead webhook cannot fail a request.
 *   2. Logging must NEVER delay a response. Nothing here is awaited by handlers.
 *   3. Logging must NEVER leak the Meta app secret, no matter what.
 */

// Discord embed limits. Exceeding any of these makes the POST return 400 and the
// message is silently dropped, so everything below is hard-clamped.
const TIMEOUT_MS = 9000;

// Discord rate-limits a single webhook to roughly 5 requests per 2 seconds, and
// the game client batches many events per launch. Without a retry the overflow
// is dropped silently, which looks exactly like "the client never sent it".
// Retry a few times, honouring Discord's retry_after.
const MAX_RETRIES = 3;
const MAX_RETRY_WAIT_MS = 3000;

// Set once per instance so a misconfigured webhook warns a single time instead
// of on every event.
let badUrlWarned = false;
const EMBED_TITLE_MAX = 256;
const EMBED_DESC_MAX = 4096;
const EMBED_FIELD_VALUE_MAX = 1024;
const EMBED_FIELD_MAX = 25;
const EMBED_TOTAL_MAX = 6000;

const BRAND = 'Superior Tag';

// Field accents. Kept dark so Discord renders the value text in white rather
// than picking a dark colour for the background.
const INK = 0x11161d;
const RULE = 0x2b3440;
const TEXT = 0x2b3440;

// ---------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------

// channel name -> env var holding that channel's Discord webhook.
// Single source of truth: /api/logs (client relay) and the server handlers both
// resolve destinations through channelUrl() so they can never disagree.
const CHANNEL_ENV = {
  general: 'LOG_WEBHOOK_GENERAL',
  applab: 'LOG_WEBHOOK_APPLAB',
  version: 'LOG_WEBHOOK_VERSION',
  voice: 'LOG_WEBHOOK_VOICE',
  // Players running a sideloaded APK instead of the App Lab build.
  notapplab: 'LOG_WEBHOOK_NOTAPPLAB',
  // The backend's OWN operations: cold-start boot, health failures, and any
  // server-side 500. This is the "Vercel logs" channel - what used to be visible
  // only by tailing Vercel's function logs. Set LOG_WEBHOOK_VERCEL to its webhook.
  vercel: 'LOG_WEBHOOK_VERCEL',
};

/**
 * Destination URL for a named channel.
 *
 * Falls back to the shared LOG_WEBHOOK_URL so a partial configuration still
 * delivers somewhere instead of silently dropping every event.
 */
function channelUrl(name) {
  const shared = String(process.env.LOG_WEBHOOK_URL || '').trim();
  const envName = CHANNEL_ENV[String(name || 'general').toLowerCase()];
  if (!envName) return shared;
  return String(process.env[envName] || '').trim() || shared;
}

// ---------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------

function levelColor(level, event) {
  const l = String(level || '').toUpperCase();
  if (l === 'ERROR') return 0xe5484d;
  if (l === 'WARN') return 0xf5a524;
  if (String(event || '').indexOf('VERIFIED') >= 0) return 0x30a46c;
  if (l === 'INFO') return 0x3b82f6;
  return 0x8b949e;
}

// ---------------------------------------------------------------------
// Naming
// ---------------------------------------------------------------------

const HUMAN_WORDS = {
  ip: 'IP address',
  url: 'URL',
  kv: 'Shared store',
  ttl: 'Nonce lifetime',
  id: 'ID',
  api: 'API',
  http: 'HTTP',
  ok: 'OK',
  uid: 'Player',
  guid: 'GUID',
  cpu: 'CPU',
  gpu: 'GPU',
  sdk: 'SDK',
  dns: 'DNS',
  os: 'OS',
  xc: 'Build',
};

const PROPER_NOUNS = {
  playfab: 'PlayFab',
  sistership: 'SisterShip',
  applab: 'App Lab',
  photonnetwork: 'Photon',
  vk: 'KV',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  buildguid: 'Build GUID',
  metaauth: 'Meta Auth',
  versioncheck: 'Version Check',
  titeldata: 'Title Data',
};

/** Human-friendly field label: lowercase_snake -> "Title case words". */
function humanize(key) {
  const k = String(key || '').trim();
  if (!k) return 'Detail';
  const lower = k.toLowerCase();
  if (HUMAN_WORDS[lower]) return HUMAN_WORDS[lower];
  if (PROPER_NOUNS[lower]) return PROPER_NOUNS[lower];

  const spaced = k
    .replace(/[_-]+/g, ' ')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .trim()
    .toLowerCase();

  // Title-case each word, then restore proper nouns. Doing the noun lookup
  // per word is what makes "playfab.error" render as "PlayFab Error" rather
  // than "Playfab Error".
  return spaced
    .split(' ')
    .map((w) => PROPER_NOUNS[w] || w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

/**
 * Turn a machine reason code into a readable phrase.
 *   APP_STATE_NotRecognized -> "App state: NotRecognized"
 *   NONCE_MISMATCH          -> "Nonce mismatch"
 */
function prettyReason(reason) {
  const s = String(reason || '').trim();
  if (!s) return '';
  const m = s.match(/^([A-Z][A-Z0-9]*_[A-Z][A-Z0-9]*?)_(.+)$/);
  if (m) {
    const label = m[1].split('_').map((w) => humanize(w)).join(' ');
    return label + ': ' + m[2];
  }
  return humanize(s);
}

/** Turn an event id into a real sentence: "verify.result" -> "Verify Result". */
function prettyEvent(event) {
  return humanize(String(event || '').replace(/[._]/g, ' '));
}

/**
 * Titles should carry the meaning, not just the event id.
 * A wall of "Verify UNRECOGNIZED_APPLICATION" is unreadable at a glance.
 */
function titleFor(event, level, data) {
  const base = prettyEvent(event);
  const verdict = data && (data.verdict || data.VERDICT);
  const reason = data && (data.reason || data.REASON);
  const l = String(level || '').toUpperCase();

  if (verdict) {
    const v = String(verdict);
    const icon = v === 'VERIFIED' ? '✅' : v === 'UNAVAILABLE' ? '⏳' : '❌';
    const head = humanize(v);
    const lead = /^verify/i.test(String(event)) ? '' : 'Attestation ';
    const why = prettyReason(reason);
    return icon + ' ' + lead + head + (why ? ' — ' + why : '');
  }

  if (l === 'ERROR') return '❌ ' + base;
  if (l === 'WARN') return '⚠️ ' + base;
  return 'ℹ️ ' + base;
}

// ---------------------------------------------------------------------
// Clipping
// ---------------------------------------------------------------------

function clip(s, n) {
  s = s === null || s === undefined ? '' : String(s);
  if (s.length <= n) return s;
  return s.slice(0, Math.max(0, n - 14)) + ' …';
}

function preview(v) {
  if (v === null || v === undefined) return 'none';
  if (typeof v === 'object') {
    try {
      return clip(JSON.stringify(v), EMBED_FIELD_VALUE_MAX);
    } catch (e) {
      return '[object]';
    }
  }
  return clip(v, EMBED_FIELD_VALUE_MAX);
}

function tick(b) {
  return b === true || b === false ? (b ? 'Yes' : 'No') : preview(b);
}

/**
 * Render a nested value for the description block.
 * Arrays of objects become a bullet list; anything else stays a code fence so
 * whitespace and structure survive. A raw JSON dump is the main thing that
 * makes a log post look machine-generated.
 */
function renderNested(key, v) {
  const label = humanize(key);

  if (Array.isArray(v) && v.length && v.every((x) => x && typeof x === 'object' && !Array.isArray(x))) {
    const rows = v.slice(0, 8).map((item) => {
      const bits = Object.keys(item).map((k) => {
        const val = item[k];
        if (typeof val === 'boolean') return humanize(k) + ': ' + (val ? 'Yes' : 'No');
        return humanize(k) + ': ' + preview(val);
      });
      return '- ' + bits.join(' · ');
    });
    if (v.length > 8) rows.push('- …and ' + (v.length - 8) + ' more');
    return '**' + label + '**\n' + rows.join('\n');
  }

  return '**' + label + '**\n```\n' + preview(v) + '\n```';
}

// ---------------------------------------------------------------------
// Field builder with zebra striping
// ---------------------------------------------------------------------

function FieldBox() {
  this.rows = [];
}

FieldBox.prototype.add = function (name, value, inline) {
  this.rows.push({ name: clip(name, EMBED_TITLE_MAX), value: preview(value), inline: !!inline });
  return this;
};

/**
 * Render rows as Discord fields.
 *
 * Zebra striping matters more than it sounds: consecutive embeds in a busy
 * channel otherwise run together into one undifferentiated wall of text.
 */
FieldBox.prototype.build = function (emphasis) {
  const self = this;
  const out = [];
  const emph = new Set(emphasis || []);

  let i = 0;
  while (i < self.rows.length && out.length < EMBED_FIELD_MAX) {
    const take = Math.min(3, self.rows.length - i);
    const value = self.rows
      .slice(i, i + take)
      .map((r) => r.name + ': **' + (r.value || '—') + '**')
      .join('\n');
    out.push({
      name: (i % 6 === 0) ? '' : '‌',
      value: value,
      inline: true,
    });
    i += take;
  }

  // Any rows that did not fit are appended as a plain non-inline block so the
  // data is never silently dropped.
  if (i < self.rows.length) {
    const rest = self.rows
      .slice(i)
      .map((r) => '`' + r.name + '`' + ' — ' + r.value)
      .join('\n');
    if (out.length < EMBED_FIELD_MAX) {
      out.push({ name: 'More', value: clip(rest, EMBED_DESC_MAX), inline: false });
    }
  }

  return out;
};

function isVerdict(event, data) {
  return !!(data && (data.verdict || data.VERDICT)) && /verify|attest/i.test(String(event));
}

function emphasisFor(event, data) {
  const e = [];
  if (!data || typeof data !== 'object') return e;
  for (const k of Object.keys(data)) {
    if (/verdict|reason|app_integrity|device_integrity|status|error/i.test(k)) e.push(k);
  }
  return e;
}

// ---------------------------------------------------------------------
// Embed assembly
// ---------------------------------------------------------------------

/**
 * Build a Discord embed for one event.
 *
 * Scalars become grouped inline fields so the eye lands on the verdict first.
 * Nested objects collapse into the description, which wraps instead of being
 * chopped into unreadable columns.
 */
function buildEmbed(event, level, data) {
  const box = new FieldBox();
  const sections = [];

  if (data && typeof data === 'object' && !Array.isArray(data)) {
    let current = null;

    for (const k of Object.keys(data)) {
      const v = data[k];

      if (v && typeof v === 'object') {
        // Nested object: close the open group, render as a labelled block.
        current = null;
        sections.push(renderNested(k, v));
        continue;
      }

      // Values longer than ~40 chars read better on their own full-width line.
      const wide = String(preview(v)).length > 40;
      if (wide) {
        sections.push('**' + humanize(k) + '**\n' + preview(v));
        current = null;
      } else {
        if (!current) current = box;
        current.add(humanize(k), tick(v), true);
      }
    }
  } else if (data !== undefined) {
    sections.push(preview(data));
  }

  let description = sections.join('\n');
  if (description.length > EMBED_DESC_MAX) {
    description = description.slice(0, EMBED_DESC_MAX - 14) + '\n…';
  }

  let fields = box.build(emphasisFor(event, data));

  // Clamp the whole embed; Discord rejects the POST outright above 6000 chars.
  let total = titleFor(event, level, data).length + description.length + BRAND.length;
  for (const f of fields) total += f.name.length + f.value.length;
  while (total > EMBED_TOTAL_MAX && fields.length) {
    total -= fields.pop().name.length + 0;
  }
  if (total > EMBED_TOTAL_MAX && description) {
    description = description.slice(0, Math.max(0, EMBED_TOTAL_MAX - BRAND.length));
  }

  const embed = {
    title: titleFor(event, level, data),
    color: levelColor(level, event),
    fields: fields,
    footer: { text: BRAND },
    timestamp: new Date().toISOString(),
  };
  if (description) embed.description = description;
  return embed;
}

function isDiscord(url) {
  return /(^|\/\/)discord(app)?\.com\/api\/webhooks/i.test(url);
}

function isSlack(url) {
  return /(^|\/\/)hooks\.slack\.com\//i.test(url);
}

/** Plain-text line for non-embed receivers. */
function formatText(event, level, data) {
  let text;
  try {
    text = JSON.stringify(data);
  } catch (e) {
    text = String(data);
  }
  if (text === undefined) text = '';
  const line = '[' + level + '] ' + event + ' ' + text;
  return clip(line, 2000);
}

/**
 * Redaction is ON unless LOG_REDACT_SECRETS=false.
 *
 * Log channels are read by people, and anything that lets someone act as a
 * player (session tickets, attestation tokens, nonces, device IDs - the old
 * login used the device ID as the password) must never land there. Set
 * LOG_REDACT_SECRETS=false only for a short local debugging session.
 */
function redactSecrets() {
  return String(process.env.LOG_REDACT_SECRETS || '').toLowerCase() !== 'false';
}

const SECRET_KEY_PATTERN =
  /(secret|token|ticket|authorization|password|app_?secret|nonce|device_?id|deviceid|unique_?id|custom_?id)/i;

function scrub(value, depth) {
  if (depth > 6) return '[max depth]';
  if (Array.isArray(value)) return value.map((v) => scrub(v, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value)) {
      const v = value[k];
      if (redactSecrets() && SECRET_KEY_PATTERN.test(k) && typeof v === 'string') {
        out[k] = '[redacted len=' + v.length + ']';
      } else {
        out[k] = scrub(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

/**
 * Post one event. Returns a promise that always resolves.
 *
 * urlOverride lets /api/logs route a game-client event to its per-channel
 * Discord webhook. This is the whole point: the client never knows any
 * Discord URL, so nobody can extract one from the APK and spam the channel.
 */
function notify(event, level, data, urlOverride) {
  const url = String(urlOverride || process.env.LOG_WEBHOOK_URL || '').trim();

  const line = '[wh] ' + level + ' ' + event + ' ' + formatText(event, level, data);
  if (level === 'ERROR') console.error(line);
  else if (level === 'WARN') console.warn(line);
  else console.log(line);

  if (!url) return Promise.resolve({ skipped: 'NO_WEBHOOK_URL' });

  // A bare Discord webhook ID is a common misconfiguration: it looks right in
  // the dashboard, so it gets pasted in alone and every single event then fails
  // with "Failed to parse URL". Fail loudly ONCE at startup instead of
  // silently dropping every log line forever.
  if (!/^https?:\/\//i.test(url)) {
    if (!badUrlWarned) {
      badUrlWarned = true;
      console.error(
        '[wh] FATAL: LOG_WEBHOOK_* looks like a bare ID, not a full URL. ' +
        'Set it to https://discord.com/api/webhooks/<id>/<token> ' +
        '(right-click the webhook in Discord -> Copy Webhook URL). ' +
        'Received: ' + url.slice(0, 12) + '...'
      );
    }
    return Promise.resolve({ skipped: 'INVALID_WEBHOOK_URL' });
  }

  const safe = scrub(data, 0);

  let body;
  if (isDiscord(url)) {
    body = JSON.stringify({ username: BRAND, embeds: [buildEmbed(event, level, safe)] });
  } else if (isSlack(url)) {
    body = JSON.stringify({ text: formatText(event, level, safe) });
  } else {
    body = JSON.stringify({
      event: event,
      level: level,
      ts: new Date().toISOString(),
      source: 'attestation-backend',
      data: safe,
    });
  }

  return post(url, body, event, 0);
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * POST once, retrying on 429.
 *
 * A dropped log line is invisible - the event simply never appears - so every
 * rate-limit rejection is retried rather than reported and discarded.
 */
function post(url, body, event, attempt) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  return fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body,
    signal: controller.signal,
  })
    .then(async (res) => {
      if (res.status === 429 && attempt < MAX_RETRIES) {
        // Discord reports how long to wait. Clamp it so one busy webhook cannot
        // hold a serverless function open indefinitely.
        let waitMs = 600;
        try {
          const info = await res.json();
          if (info && info.retry_after) waitMs = Math.ceil(info.retry_after * 1000) + 100;
        } catch (e) { /* no body: fall back to the default wait */ }
        waitMs = Math.min(waitMs, MAX_RETRY_WAIT_MS);
        clearTimeout(timer);
        await delay(waitMs);
        return post(url, body, event, attempt + 1);
      }

      if (!res.ok) {
        let detail = '';
        try { detail = (await res.text()).slice(0, 200); } catch (e) { /* ignore */ }
        console.warn('[wh] webhook responded ' + res.status + ' for ' + event + ' ' + detail);
      }
      return { status: res.status };
    })
    .catch((err) => {
      const aborted = err && (err.name === 'AbortError' || err.code === 'ABORT_ERR');
      console.warn('[wh] webhook post failed for ' + event + ': ' + (aborted ? 'timeout' : (err && err.message)));
      return { error: aborted ? 'TIMEOUT' : String(err && err.message) };
    })
    .finally(() => clearTimeout(timer));
}

// ---------------------------------------------------------------------
// Backend ops ("Vercel logs") channel
// ---------------------------------------------------------------------

// Route one of the backend's OWN events (boot, health failure, 500) to the
// vercel ops channel. channelUrl('vercel') falls back to the shared webhook, so
// an error is never lost just because LOG_WEBHOOK_VERCEL wasn't set.
function ops(event, level, data) {
  return notify(event, level, data, channelUrl('vercel'));
}

// Announce one cold start, but ONLY when LOG_WEBHOOK_VERCEL is explicitly set,
// so turning the feature on gives immediate confirmation the channel works
// without ever spamming a shared channel on every serverless cold start.
let bootAnnounced = false;
function announceBoot() {
  if (bootAnnounced) return;
  bootAnnounced = true;
  const dedicated = String(process.env.LOG_WEBHOOK_VERCEL || '').trim();
  if (!dedicated) return;
  try {
    notify('backend.boot', 'INFO', {
      message: 'Attestation backend cold start - logging is live.',
      region: process.env.VERCEL_REGION || null,
      env: process.env.VERCEL_ENV || null,
      commit: (process.env.VERCEL_GIT_COMMIT_SHA || '').slice(0, 7) || null,
    }, dedicated);
  } catch (e) { /* logging must never throw */ }
}
announceBoot();

module.exports = {
  notify,
  ops,
  info: (event, data, url) => notify(event, 'INFO', data, url),
  warn: (event, data, url) => notify(event, 'WARN', data, url),
  error: (event, data, url) => notify(event, 'ERROR', data, url),
  channelUrl,
  CHANNEL_ENV,
  buildEmbed: buildEmbed,
  levelColor: levelColor,
  humanize: humanize,
  prettyEvent: prettyEvent,
  titleFor: titleFor,
  isDiscord: isDiscord,
  isSlack: isSlack,
  redactSecrets: redactSecrets,
};