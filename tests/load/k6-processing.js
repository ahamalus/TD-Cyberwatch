// k6 load test for TrustData MetaStudio (run against STAGING only).
//   k6 run -e BASE=https://staging.example.com -e KEY=tdms_test_xxx tests/load/k6-processing.js
// Uses the public API with a sandbox key: upload → job → poll → download. Thresholds encode the SLOs.
import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE = __ENV.BASE;
const H = { Authorization: `Bearer ${__ENV.KEY}` };
const pdf = open('./sample.pdf', 'b'); // place a small real PDF next to this script

export const options = {
  scenarios: {
    steady: { executor: 'ramping-vus', stages: [{ duration: '2m', target: 50 }, { duration: '5m', target: 50 }, { duration: '1m', target: 0 }] },
  },
  thresholds: {
    'http_req_failed{type:api}': ['rate<0.01'],
    'http_req_duration{type:api}': ['p(95)<800'],
    job_completion_seconds: ['p(95)<30'],
  },
};

import { Trend } from 'k6/metrics';
const jobTime = new Trend('job_completion_seconds');

export default function () {
  const up = http.post(`${BASE}/api/public/v1/files`, { file: http.file(pdf, 'sample.pdf', 'application/pdf') }, { headers: H, tags: { type: 'api' } });
  if (!check(up, { 'uploaded': (r) => r.status === 201 })) return;
  const file = up.json('data.uuid');
  const t0 = Date.now();
  const job = http.post(`${BASE}/api/public/v1/jobs`, JSON.stringify({ tool: 'compress-pdf', files: [file], params: { level: 'medium' } }),
    { headers: { ...H, 'Content-Type': 'application/json' }, tags: { type: 'api' } });
  if (!check(job, { 'queued': (r) => r.status === 202 })) return;
  const id = job.json('data.uuid');
  for (let i = 0; i < 120; i++) {
    sleep(1);
    const s = http.get(`${BASE}/api/public/v1/jobs/${id}`, { headers: H, tags: { type: 'api' } });
    const st = s.json('data.status');
    if (['completed', 'failed', 'cancelled', 'expired'].includes(st)) {
      jobTime.add((Date.now() - t0) / 1000);
      check(s, { 'completed': () => st === 'completed' });
      if (st === 'completed') {
        const out = s.json('data.outputs.0.uuid');
        const dl = http.get(`${BASE}/api/public/v1/jobs/${id}/outputs/${out}`, { headers: H, tags: { type: 'download' } });
        check(dl, { 'downloaded pdf': (r) => r.status === 200 && String.fromCharCode(...new Uint8Array(r.body.slice(0, 4))) === '%PDF' });
      }
      break;
    }
  }
}
