/**
 * GET /api/status
 *
 * Public health endpoint consumed by the status page. Performs live checks
 * rather than reporting static state.
 */

const { runAllChecks } = require('../lib/health');
const wh = require('../lib/webhookLog');

// Health failures are the backend's OWN operations, so they go to the Vercel
// ops channel (channelUrl('vercel'), which falls back to the shared webhook).
const ops = {
  error: (event, data) => wh.error(event, data, wh.channelUrl('vercel')),
};

module.exports = async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Allow', 'GET, HEAD');
    return res.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  }

  try {
    const result = await runAllChecks();

    // Cache nothing: this must always reflect live state.
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');

    // Report unhealthy as HTTP 503 so monitors and uptime checks see it.
    const httpStatus = result.status === 'HEALTHY' ? 200 : 503;

    // Only report problems. This endpoint is polled on a timer, so logging the
    // healthy case would bury the events that actually matter.
    if (result.status !== 'HEALTHY') {
      const failing = (result.checks || [])
        .filter((c) => !c.ok)
        .map((c) => ({ id: c.id, detail: c.detail, critical: c.critical }));
      ops.error('status.unhealthy', { status: result.status, failing });
    }

    return res.status(httpStatus).json(result);
  } catch (err) {
    ops.error('status.threw', { error: err && err.message });
    return res.status(503).json({
      status: 'ERROR',
      checks: [],
      error: 'Health check failed to run',
      checkedAt: new Date().toISOString(),
    });
  }
};
