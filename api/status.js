/**
 * GET /api/status
 *
 * Public health endpoint consumed by the status page. Performs live checks
 * rather than reporting static state.
 */

const { runAllChecks } = require('../lib/health');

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
    return res.status(httpStatus).json(result);
  } catch (err) {
    return res.status(503).json({
      status: 'ERROR',
      checks: [],
      error: 'Health check failed to run',
      checkedAt: new Date().toISOString(),
    });
  }
};
