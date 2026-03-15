/**
 * SentinelGuard Anomaly Detector
 * Rule-based + statistical anomaly detection engine
 * Mirrors the Python ML model logic in JavaScript for real-time scoring
 */

// Threat signature patterns
const THREAT_SIGNATURES = {
  SQL_INJECTION: /('|--|;|\/\*|\*\/|xp_|exec|union|select|insert|update|delete|drop|create|alter)/i,
  XSS: /(<script|javascript:|onerror=|onload=|alert\(|document\.cookie)/i,
  PATH_TRAVERSAL: /(\.\.\/|\.\.\\|%2e%2e%2f|%252e)/i,
  SCANNER_UA: /(sqlmap|nikto|masscan|nmap|zgrab|dirbuster|gobuster|hydra|medusa)/i,
  SENSITIVE_ENDPOINTS: /(\/\.env|\/etc\/passwd|\/wp-admin|\/phpmyadmin|\/admin\/config|\/\.git)/i
};

// IP reputation tracking
const ipHistory = new Map();
const REQUEST_WINDOW_MS = 60000; // 1-minute window

function getIPHistory(ip, store) {
  if (!ipHistory.has(ip)) {
    ipHistory.set(ip, {
      requests: [],
      failedLogins: 0,
      threatScore: 0,
      firstSeen: Date.now()
    });
  }

  const history = ipHistory.get(ip);
  const now = Date.now();

  // Clean old requests outside window
  history.requests = history.requests.filter(t => now - t < REQUEST_WINDOW_MS);

  return history;
}

function calculateRiskScore(log, history) {
  let score = 0;
  const factors = [];

  // Factor 1: Request frequency (rate-based anomaly)
  const ratePerMinute = history.requests.length;
  if (ratePerMinute > 50) { score += 0.4; factors.push('high_rate'); }
  else if (ratePerMinute > 20) { score += 0.2; factors.push('elevated_rate'); }
  else if (ratePerMinute > 10) { score += 0.1; factors.push('moderate_rate'); }

  // Factor 2: Failed authentication pattern
  if (log.status === 401 && log.endpoint.includes('login')) {
    history.failedLogins++;
    if (history.failedLogins > 5) { score += 0.35; factors.push('brute_force'); }
    else if (history.failedLogins > 2) { score += 0.2; factors.push('failed_auth'); }
    else { score += 0.05; }
  }

  // Factor 3: Threat signatures in URL/UA
  if (THREAT_SIGNATURES.SQL_INJECTION.test(log.endpoint)) {
    score += 0.5; factors.push('sql_injection');
  }
  if (THREAT_SIGNATURES.XSS.test(log.endpoint)) {
    score += 0.4; factors.push('xss_attempt');
  }
  if (THREAT_SIGNATURES.PATH_TRAVERSAL.test(log.endpoint)) {
    score += 0.4; factors.push('path_traversal');
  }
  if (THREAT_SIGNATURES.SCANNER_UA.test(log.userAgent || '')) {
    score += 0.5; factors.push('scanner_detected');
  }

  // Factor 4: Sensitive endpoint access
  if (THREAT_SIGNATURES.SENSITIVE_ENDPOINTS.test(log.endpoint)) {
    score += 0.3; factors.push('sensitive_endpoint');
  }

  // Factor 5: HTTP method anomaly
  if (['DELETE', 'PUT', 'OPTIONS'].includes(log.method) && ratePerMinute > 5) {
    score += 0.15; factors.push('unusual_method');
  }

  // Factor 6: Status code patterns (4xx storm)
  if (log.status === 403 || log.status === 429) {
    score += 0.1; factors.push('access_denied');
  }

  // Factor 7: Known attack type from generator
  if (log.type === 'brute_force') score = Math.max(score, 0.65);
  if (log.type === 'scan') score = Math.max(score, 0.6);
  if (log.type === 'sql_injection') score = Math.max(score, 0.85);
  if (log.type === 'ddos') score = Math.max(score, 0.75);

  // Normalize to 0-1
  score = Math.min(1, score);

  return { score: parseFloat(score.toFixed(3)), factors };
}

function getThreatType(factors, type) {
  if (type === 'sql_injection' || factors.includes('sql_injection')) return 'SQL Injection';
  if (type === 'brute_force' || factors.includes('brute_force')) return 'Brute Force';
  if (type === 'ddos') return 'DDoS Flood';
  if (type === 'scan' || factors.includes('scanner_detected')) return 'Port/Dir Scan';
  if (factors.includes('path_traversal')) return 'Path Traversal';
  if (factors.includes('xss_attempt')) return 'XSS Attempt';
  if (factors.includes('sensitive_endpoint')) return 'Recon Probe';
  if (factors.includes('high_rate')) return 'Rate Abuse';
  return null;
}

function getRiskLevel(score) {
  if (score >= 0.85) return 'critical';
  if (score >= 0.65) return 'high';
  if (score >= 0.4) return 'medium';
  if (score >= 0.2) return 'low';
  return 'safe';
}

function analyzeLog(log, store) {
  const history = getIPHistory(log.ip, store);
  history.requests.push(Date.now());

  const { score, factors } = calculateRiskScore(log, history);
  const threatType = getThreatType(factors, log.type);
  const riskLevel = getRiskLevel(score);

  // Update threat score in history
  history.threatScore = (history.threatScore + score) / 2;

  return {
    riskScore: score,
    riskLevel,
    threatType,
    factors,
    requestCount: history.requests.length,
    isBlocked: store.blockedIPs?.has(log.ip) || false
  };
}

// Cleanup old IP histories periodically
setInterval(() => {
  const now = Date.now();
  for (const [ip, history] of ipHistory) {
    if (now - history.firstSeen > 3600000) { // 1 hour
      ipHistory.delete(ip);
    }
  }
}, 300000); // Every 5 minutes

module.exports = { analyzeLog, ipHistory };
