/**
 * The caller's IP, for rate limiting.
 *
 * On Vercel, x-real-ip and x-vercel-forwarded-for are set by the platform and
 * cannot be supplied by the client. The FIRST entry of x-forwarded-for, which
 * these handlers used before, is whatever the client chose to send, so a
 * client could put a fresh fake IP on every request and never be rate limited.
 */
function clientIp(req) {
  const h = (req && req.headers) || {};
  const pick = (v) => (v || '').toString().split(',')[0].trim();
  return (
    pick(h['x-real-ip']) ||
    pick(h['x-vercel-forwarded-for']) ||
    // Last resort: the right-most x-forwarded-for entry is the one appended by
    // the nearest proxy, not the one the client wrote.
    (h['x-forwarded-for'] || '').toString().split(',').map((s) => s.trim()).filter(Boolean).pop() ||
    (req && req.socket && req.socket.remoteAddress) ||
    'unknown'
  );
}

module.exports = { clientIp };
