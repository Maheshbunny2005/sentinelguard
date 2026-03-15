let mongoose;
try { mongoose = require('mongoose'); } catch { mongoose = null; }

const LogSchema = mongoose && new mongoose.Schema({
  timestamp: { type: Date, default: Date.now },
  ip: String,
  method: String,
  endpoint: String,
  status: Number,
  userAgent: String,
  responseTime: Number,
  bytes: Number,
  country: String,
  riskScore: Number,
  riskLevel: String,
  threatType: String,
  factors: [String],
  requestCount: Number
});

const BlockedIPSchema = mongoose && new mongoose.Schema({
  ip: { type: String, unique: true },
  reason: String,
  blockedAt: { type: Date, default: Date.now },
  requestCount: Number,
  riskScore: Number
});

module.exports = {
  Log: mongoose && mongoose.models.Log || (mongoose && mongoose.model('Log', LogSchema)),
  BlockedIP: mongoose && mongoose.models.BlockedIP || (mongoose && mongoose.model('BlockedIP', BlockedIPSchema))
};