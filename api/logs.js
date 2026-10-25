/**
 * POST /api/logs
 *
 * Relay for game-client diagnostics. The Unity client posts structured events
 * HERE, and this endpoint forwards them to the matching Discord webhook.
 *
 * Why this exists: a Discord webhook URL compiled into an APK is public. Anyone
 * can unzip the build, grep the URL out of it, and post garbage to your channel
 * forever - and read every log line, including player ids and device ids. So
 * the client never sees a Discord URL. It only ever sees this endpoint.
 *
 * Body (single event or batch):
 *   { channel, level, event, fields, count? }
 *   { entries: [ { channel, level, event, fields }, ... ] }
 *
 * fields is an object of plain values, or a string for free-form prose.
 * Returns { accepted, dropped } - never exposes any destination URL.
 */

const wh = require('../lib/webhookLog');
const { clientIp } = require('../lib/clientIp');

// channel name -> env var holding that channel's Discord webhook.
// Shared with lib/webhookLog so the relay and the server handlers can never
// disagree about where a channel lives.
const CHANNEL_ENV = wh.CHANNEL_ENV;

const LEVELS = new Set(['INFO', 'WARN', 'ERROR']);

// Per-IP limits. The client batches, so a single launch sends a handful of
// requests; these are generous for that but still bounded.
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 40;
const hits = new Map();

function rateLimited(ip) {
  const now = Date.now();
  const entry = hits.get(ip) || { count: 0, resetAt: now + RATE_WINDOW_MS };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + RATE_WINDOW_MS;
  }
  entry.count += 1;
  hits.set(ip, entry);
  return entry.count > RATE_MAX;
}

function resolveChannel(name) {
  const key = String(name || 'general').toLowerCase();
  // channelUrl already falls back to the shared webhook, so a partial
  // configuration still delivers instead of silently dropping events.
  return { key, url: wh.channelUrl(key) };
}

// Keep the payload bounded so this cannot be used as a free storage pipe.
const MAX_FIELD_CHARS = 2000;
const MAX_EVENTS_PER_REQUEST = 10;

function coerceEvent(raw) {
  if (!raw || typeof raw !== 'object') return null;

  const event = String(raw.event || '').slice(0, 120);
  if (!event) return null;

  const level = LEVELS.has(String(raw.level || '').toUpperCase())
    ? String(raw.level).toUpperCase()
    : 'INFO';

  let fields = raw.fields;
  if (fields === null || fields === undefined) fields = {};
  if (typeof fields === 'string') fields = { message: fields };
  if (typeof fields !== 'object' || Array.isArray(fields)) fields = { message: String(fields) };

  // Clamp each field, and cap how many keys survive.
  const trimmed = {};
  let kept = 0;
  for (const k of Object.keys(fields)) {
    if (kept >= 25) break;
    const v = fields[k];
    trimmed[k] = (typeof v === 'string') ? v.slice(0, MAX_FIELD_CHARS) : v;
    kept += 1;
  }

  return { event, level, fields: trimmed, channel: raw.channel };
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }

  const ip = clientIp(req);

  if (rateLimited(ip)) {
    return res.status(429).json({ error: 'RATE_LIMITED' });
  }

  const body = req.body || {};
  const incoming = Array.isArray(body.entries) ? body.entries : [body];
  if (incoming.length > MAX_EVENTS_PER_REQUEST) {
    return res.status(413).json({ error: 'TOO_MANY_EVENTS' });
  }

  const events = incoming.map(coerceEvent).filter(Boolean);
  if (!events.length) {
    return res.status(400).json({ error: 'NO_VALID_EVENTS' });
  }

  // Fire and forget from the client's perspective, but send SEQUENTIALLY per
  // destination. Posting a whole launch's events at one webhook concurrently is
  // what trips Discord's ~5-per-2s limit, and every 429 there loses a log line.
  const grouped = new Map();
  for (const e of events) {
    const ch = resolveChannel(e.channel);
    if (!grouped.has(ch.url)) grouped.set(ch.url, []);
    grouped.get(ch.url).push(e);
  }
  for (const [url, group] of grouped) {
    for (const e of group) {
      await wh.notify(e.event, e.level, e.fields, url);
    }
  }

  // Report WHICH channels have a destination, never the destination itself.
  // Easy to set these env vars on the wrong Vercel project, and without this
  // the failure mode is "accepted N, nothing appears", which looks like a bug
  // in the client rather than missing configuration.
  const configured = {};
  for (const name of Object.keys(CHANNEL_ENV)) {
    configured[name] = !!resolveChannel(name).url;
  }

  return res.status(200).json({ accepted: events.length, dropped: 0, configured });
};