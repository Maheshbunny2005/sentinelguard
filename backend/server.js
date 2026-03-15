/**
 * SentinelGuard - Backend Server
 * Node.js + Express + Socket.io
 */

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const mongoose = require('mongoose');
const logRoutes = require('./routes/logs');
const blockedIPRoutes = require('./routes/blockedIPs');
const mlRoutes = require('./routes/ml');
const { generateLog } = require('./utils/logGenerator');
const { analyzeLog } = require('./utils/anomalyDetector');
const { BlockedIP } = require('./models');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST'] }
});

// Middleware
app.use(cors());
app.use(express.json());

// MongoDB Connection
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/sentinelguard';
mongoose.connect(MONGO_URI)
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => console.log('⚠️  MongoDB not available, using in-memory store:', err.message));

// In-memory fallback store
const store = {
  logs: [],
  blockedIPs: new Map(),
  stats: { total: 0, blocked: 0, threats: 0, safe: 0 }
};

app.set('store', store);
app.set('io', io);

// Routes
app.use('/api/logs', logRoutes);
app.use('/api/blocked', blockedIPRoutes);
app.use('/api/ml', mlRoutes);

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime(), timestamp: new Date() });
});

// WebSocket connection
io.on('connection', (socket) => {
  console.log(`🔌 Client connected: ${socket.id}`);

  // Send current stats on connect
  socket.emit('stats', store.stats);
  socket.emit('blocked_ips', Array.from(store.blockedIPs.values()));

  socket.on('disconnect', () => {
    console.log(`🔌 Client disconnected: ${socket.id}`);
  });
});

// Real-time log streaming engine
let streamInterval;

function startLogStreaming() {
  streamInterval = setInterval(async () => {
    const rawLog = generateLog();
    const analysis = analyzeLog(rawLog, store);

    const log = {
      ...rawLog,
      ...analysis,
      id: Date.now() + Math.random().toString(36).substr(2, 9)
    };

    // Store log (keep last 1000 in memory)
    store.logs.unshift(log);
    if (store.logs.length > 1000) store.logs.pop();

    // Update stats
    store.stats.total++;
    if (analysis.riskScore >= 0.7) store.stats.threats++;
    else store.stats.safe++;

    // Auto-block if high risk
    if (analysis.riskScore >= 0.85 && !store.blockedIPs.has(rawLog.ip)) {
      const blockEntry = {
        ip: rawLog.ip,
        reason: analysis.threatType || 'High risk score',
        blockedAt: new Date().toISOString(),
        requestCount: analysis.requestCount || 1,
        riskScore: analysis.riskScore
      };
      store.blockedIPs.set(rawLog.ip, blockEntry);
      store.stats.blocked++;

      // Emit block event
      io.emit('ip_blocked', blockEntry);
      io.emit('alert', {
        type: 'BLOCK',
        message: `🚫 Auto-blocked IP: ${rawLog.ip} — ${analysis.threatType}`,
        severity: 'critical',
        timestamp: new Date().toISOString()
      });
    }

    // Emit log to all clients
    io.emit('new_log', log);
    io.emit('stats', store.stats);

    // High-risk alert
    if (analysis.riskScore >= 0.7 && analysis.riskScore < 0.85) {
      io.emit('alert', {
        type: 'THREAT',
        message: `⚠️  Suspicious activity from ${rawLog.ip} — ${analysis.threatType}`,
        severity: 'warning',
        timestamp: new Date().toISOString()
      });
    }
  }, 800); // New log every 800ms
}

startLogStreaming();

const PORT = process.env.PORT || 4000;
server.listen(PORT, () => {
  console.log(`🛡️  SentinelGuard backend running on port ${PORT}`);
  console.log(`📡 WebSocket server ready`);
  console.log(`🔄 Log streaming started`);
});

module.exports = { app, io, store };
