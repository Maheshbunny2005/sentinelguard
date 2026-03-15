/**
 * SentinelGuard Log Generator
 * Simulates realistic server logs with attack patterns
 */

const ENDPOINTS = [
  '/api/login', '/api/auth', '/admin/login', '/wp-admin', '/.env',
  '/api/users', '/api/data', '/dashboard', '/api/config',
  '/etc/passwd', '/admin', '/phpmyadmin', '/api/token',
  '/api/products', '/api/orders', '/health', '/metrics'
];

const METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'HEAD'];
const STATUS_CODES = [200, 200, 200, 201, 301, 400, 401, 403, 404, 429, 500, 503];
const USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/537.36',
  'curl/7.68.0', 'python-requests/2.28.0', 'Wget/1.21',
  'sqlmap/1.7 (https://sqlmap.org)', 'Nikto/2.1.6', 'masscan/1.3',
  'Mozilla/5.0 (compatible; Googlebot/2.1)',
  'Go-http-client/1.1', 'libwww-perl/6.43'
];

// Attack IP pools (separate from normal traffic)
const ATTACK_IPS = [
  '185.220.101.', '91.108.56.', '45.142.212.', '104.244.72.',
  '198.51.100.', '203.0.113.', '192.0.2.', '10.0.0.'
];

const NORMAL_IPS = [
  '172.16.', '192.168.1.', '10.10.', '74.125.', '151.101.',
  '13.226.', '52.84.', '104.18.', '34.102.'
];

// Track IP request rates for anomaly simulation
const ipRequestTracker = new Map();

function randomIP(pool) {
  const base = pool[Math.floor(Math.random() * pool.length)];
  return base + Math.floor(Math.random() * 254 + 1);
}

function generateNormalLog() {
  return {
    ip: randomIP(NORMAL_IPS),
    method: Math.random() > 0.3 ? 'GET' : 'POST',
    endpoint: ENDPOINTS[Math.floor(Math.random() * 6)], // Normal endpoints
    status: Math.random() > 0.1 ? 200 : 404,
    userAgent: USER_AGENTS[Math.floor(Math.random() * 2)],
    responseTime: Math.floor(Math.random() * 200 + 20),
    bytes: Math.floor(Math.random() * 5000 + 100),
    type: 'normal'
  };
}

function generateBruteForceLog() {
  const ip = randomIP(ATTACK_IPS);
  return {
    ip,
    method: 'POST',
    endpoint: '/api/login',
    status: 401,
    userAgent: USER_AGENTS[Math.floor(Math.random() * 3 + 2)],
    responseTime: Math.floor(Math.random() * 50 + 10),
    bytes: 200,
    type: 'brute_force',
    attackSignal: true
  };
}

function generateScanLog() {
  const ip = randomIP(ATTACK_IPS);
  const sensitiveEndpoints = ['/.env', '/etc/passwd', '/wp-admin', '/phpmyadmin', '/admin'];
  return {
    ip,
    method: 'GET',
    endpoint: sensitiveEndpoints[Math.floor(Math.random() * sensitiveEndpoints.length)],
    status: Math.random() > 0.5 ? 403 : 404,
    userAgent: USER_AGENTS[Math.floor(Math.random() * 4 + 4)],
    responseTime: Math.floor(Math.random() * 30 + 5),
    bytes: 100,
    type: 'scan',
    attackSignal: true
  };
}

function generateSQLInjectionLog() {
  const ip = randomIP(ATTACK_IPS);
  return {
    ip,
    method: 'POST',
    endpoint: "/api/users?id=1' OR '1'='1",
    status: 400,
    userAgent: USER_AGENTS[6],
    responseTime: Math.floor(Math.random() * 100 + 20),
    bytes: 300,
    type: 'sql_injection',
    attackSignal: true
  };
}

function generateDDoSLog() {
  const ip = `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
  return {
    ip,
    method: METHODS[Math.floor(Math.random() * METHODS.length)],
    endpoint: ENDPOINTS[Math.floor(Math.random() * ENDPOINTS.length)],
    status: 429,
    userAgent: 'flood-bot/1.0',
    responseTime: Math.floor(Math.random() * 20 + 1),
    bytes: 50,
    type: 'ddos',
    attackSignal: true
  };
}

function generateLog() {
  const rand = Math.random();
  let logData;

  // 70% normal traffic, 30% attack traffic
  if (rand < 0.70) {
    logData = generateNormalLog();
  } else if (rand < 0.80) {
    logData = generateBruteForceLog();
  } else if (rand < 0.88) {
    logData = generateScanLog();
  } else if (rand < 0.93) {
    logData = generateSQLInjectionLog();
  } else {
    logData = generateDDoSLog();
  }

  // Track request counts per IP
  const now = Date.now();
  const tracker = ipRequestTracker.get(logData.ip) || { count: 0, firstSeen: now };
  tracker.count++;
  ipRequestTracker.set(logData.ip, tracker);

  // Clean old entries (> 60 seconds)
  if (ipRequestTracker.size > 10000) {
    for (const [ip, data] of ipRequestTracker) {
      if (now - data.firstSeen > 60000) ipRequestTracker.delete(ip);
    }
  }

  return {
    timestamp: new Date().toISOString(),
    ...logData,
    requestCount: tracker.count,
    country: getRandomCountry()
  };
}

function getRandomCountry() {
  const countries = ['US', 'CN', 'RU', 'BR', 'DE', 'FR', 'IN', 'UK', 'TH', 'UA', 'NG', 'JP'];
  return countries[Math.floor(Math.random() * countries.length)];
}

module.exports = { generateLog, ipRequestTracker };
