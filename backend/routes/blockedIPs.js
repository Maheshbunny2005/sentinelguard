/**
 * SentinelGuard - Blocked IP Routes
 */
const express = require('express');
const router = express.Router();

// GET /api/blocked - list all blocked IPs
router.get('/', (req, res) => {
  const store = req.app.get('store');
  const blocked = Array.from(store.blockedIPs.values());
  res.json({ blocked, count: blocked.length });
});

// POST /api/blocked - manually block an IP
router.post('/', (req, res) => {
  const store = req.app.get('store');
  const io = req.app.get('io');
  const { ip, reason } = req.body;

  if (!ip) return res.status(400).json({ error: 'IP address required' });
  if (store.blockedIPs.has(ip)) {
    return res.status(409).json({ error: 'IP already blocked' });
  }

  const entry = {
    ip,
    reason: reason || 'Manual block',
    blockedAt: new Date().toISOString(),
    requestCount: 0,
    riskScore: 1.0
  };

  store.blockedIPs.set(ip, entry);
  store.stats.blocked++;

  io.emit('ip_blocked', entry);
  io.emit('alert', {
    type: 'MANUAL_BLOCK',
    message: `🔒 Manually blocked IP: ${ip}`,
    severity: 'info',
    timestamp: new Date().toISOString()
  });

  res.status(201).json(entry);
});

// DELETE /api/blocked/:ip - unblock an IP
router.delete('/:ip', (req, res) => {
  const store = req.app.get('store');
  const io = req.app.get('io');
  const ip = decodeURIComponent(req.params.ip);

  if (!store.blockedIPs.has(ip)) {
    return res.status(404).json({ error: 'IP not found in block list' });
  }

  store.blockedIPs.delete(ip);
  if (store.stats.blocked > 0) store.stats.blocked--;

  io.emit('ip_unblocked', { ip });
  res.json({ message: `IP ${ip} unblocked successfully` });
});

module.exports = router;
