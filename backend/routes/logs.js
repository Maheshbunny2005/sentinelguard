/**
 * SentinelGuard - Log Routes
 */
const express = require('express');
const router = express.Router();

// GET /api/logs - fetch recent logs with filters
router.get('/', (req, res) => {
  const store = req.app.get('store');
  let logs = [...store.logs];

  // Filters
  const { ip, status, riskLevel, limit = 100, offset = 0 } = req.query;
  if (ip) logs = logs.filter(l => l.ip === ip);
  if (status) logs = logs.filter(l => String(l.status) === String(status));
  if (riskLevel) logs = logs.filter(l => l.riskLevel === riskLevel);

  const total = logs.length;
  const paginated = logs.slice(Number(offset), Number(offset) + Number(limit));

  res.json({ logs: paginated, total, offset: Number(offset), limit: Number(limit) });
});

// GET /api/logs/stats - traffic statistics
router.get('/stats', (req, res) => {
  const store = req.app.get('store');
  const logs = store.logs;

  // Count by risk level
  const riskBreakdown = logs.reduce((acc, log) => {
    acc[log.riskLevel] = (acc[log.riskLevel] || 0) + 1;
    return acc;
  }, {});

  // Count by threat type
  const threatBreakdown = logs
    .filter(l => l.threatType)
    .reduce((acc, log) => {
      acc[log.threatType] = (acc[log.threatType] || 0) + 1;
      return acc;
    }, {});

  // Top attacking IPs
  const ipCounts = logs.reduce((acc, log) => {
    acc[log.ip] = (acc[log.ip] || 0) + 1;
    return acc;
  }, {});
  const topIPs = Object.entries(ipCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, count]) => ({ ip, count }));

  res.json({
    total: store.stats.total,
    blocked: store.stats.blocked,
    threats: store.stats.threats,
    safe: store.stats.safe,
    riskBreakdown,
    threatBreakdown,
    topIPs
  });
});

module.exports = router;
