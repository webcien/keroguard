/**
 * k6 load test script for KeroGuard Hub (Apache 2.4 + PHP-FPM, OpenLiteSpeed + LSAPI, or cPanel).
 * Usage:
 *   k6 run -e BASE_URL=https://verify.example.com -e ORIGIN=https://sitioa.com -e SITE_ID=kg_site_a tests/benchmarks/k6-hub.js
 */
import http from 'k6/http';
import { check } from 'k6';

const BASE_URL = __ENV.BASE_URL || 'http://keroguard.test:8080';
const ORIGIN = __ENV.ORIGIN || 'http://keroguard.test:8080';
const SITE_ID = __ENV.SITE_ID || 'kg_local_demo';

export const options = {
  scenarios: {
    challenge_burst: {
      executor: 'constant-arrival-rate',
      rate: 300,
      timeUnit: '1s',
      duration: '15s',
      preAllocatedVUs: 30,
      maxVUs: 80,
      exec: 'challengeScenario',
    },
    jwks_reads: {
      executor: 'constant-arrival-rate',
      rate: 50,
      timeUnit: '1s',
      duration: '15s',
      preAllocatedVUs: 5,
      maxVUs: 20,
      exec: 'jwksScenario',
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.001'],
    'http_req_duration{endpoint:challenge}': ['p(95)<50'],
    'http_req_duration{endpoint:public_key}': ['p(95)<20'],
  },
};

export function challengeScenario() {
  const res = http.post(
    `${BASE_URL}/kg/challenge`,
    JSON.stringify({ v: 1, siteId: SITE_ID, action: 'signup' }),
    {
      headers: { Origin: ORIGIN, 'Content-Type': 'text/plain' },
      tags: { endpoint: 'challenge' },
    },
  );
  check(res, {
    'challenge status 200': (r) => r.status === 200,
    'has cid and mac': (r) => r.body.includes('"cid"') && r.body.includes('"mac"'),
  });
}

export function jwksScenario() {
  const res = http.get(`${BASE_URL}/kg/public-key`, {
    tags: { endpoint: 'public_key' },
  });
  check(res, {
    'jwks status 200': (r) => r.status === 200,
    'has Ed25519 key': (r) => r.body.includes('"Ed25519"'),
  });
}
