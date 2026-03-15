const express = require('express');
const router = express.Router();
const { analyzeLog } = require('../utils/anomalyDetector');

const ML_API_URL = process.env.ML_API_URL || 'http://localhost:5001';

router.get('/status', async (req, res) => {
  try {
    const response = await fetch(`${ML_API_URL}/health`, { signal: AbortSignal.timeout(2000) });
    const data = await response.json();
    res.json({ available: true, ...data });
  } catch {
    res.json({ available: false, message: 'Using built-in JS scorer' });
  }
});

router.post('/predict', async (req, res) => {
  const features = req.body;
  if (!features) return res.status(400).json({ error: 'Feature object required' });
  try {
    const response = await fetch(`${ML_API_URL}/predict`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(features),
      signal: AbortSignal.timeout(3000)
    });
    const result = await response.json();
    return res.json({ source: 'python_ml', ...result });
  } catch {
    const store = req.app.get('store');
    const mockLog = { ip: features.ip || '0.0.0.0', method: features.method || 'GET', endpoint: features.endpoint || '/', status: features.status || 200, userAgent: features.userAgent || '', type: features.type || 'normal' };
    const result = analyzeLog(mockLog, store);
    return res.json({ source: 'js_fallback', ...result });
  }
});

router.get('/model-info', async (req, res) => {
  try {
    const response = await fetch(`${ML_API_URL}/model/info`, { signal: AbortSignal.timeout(2000) });
    const data = await response.json();
    res.json(data);
  } catch {
    res.json({ source: 'js_fallback', models: ['Rule-based Anomaly Detector'] });
  }
});

module.exports = router;