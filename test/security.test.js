// Security/validation tests: env is set BEFORE requiring the app (it reads
// env at module load). No outbound network is needed: blocked/invalid
// requests are rejected before any upstream fetch.
process.env.NODE_ENV = 'production';
process.env.FETCHSTREAM_API_KEY = 'test-fetchstream-key-0123456789';
process.env.RATE_LIMIT_MAX_PER_MIN = '1000';
delete process.env.TMDB_API_KEY;
delete process.env.HTTPS_PROXY;
delete process.env.WEBSHARE_API_KEY;

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');

const app = require('../api/index.js');
let server; let base;
const H = { 'x-api-key': 'test-fetchstream-key-0123456789' };

before(async () => {
  server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((r) => server.close(r)));

test('GET /health is public', async () => {
  const r = await fetch(`${base}/health`);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).ok, true);
});

test('API key is required when FETCHSTREAM_API_KEY is set', async () => {
  assert.equal((await fetch(`${base}/search?q=x`)).status, 401);
  assert.equal((await fetch(`${base}/search?q=x`, { headers: { 'x-api-key': 'wrong' } })).status, 401);
});

test('SSRF: private / metadata / off-allowlist URLs are rejected with 400', async () => {
  for (const bad of [
    'http://127.0.0.1:9/admin',
    'https://169.254.169.254/latest/meta-data/',
    'https://10.0.0.5/internal',
    'https://example.com/page',
    'http://localhost:3000/',
  ]) {
    const r = await fetch(`${base}/toonstream/episodes?url=${encodeURIComponent(bad)}`, { headers: H });
    assert.equal(r.status, 400, bad);
  }
  const r2 = await fetch(`${base}/animesalt/streams?url=${encodeURIComponent('https://192.168.1.1/x')}`, { headers: H });
  assert.equal(r2.status, 400);
});

test('TMDB endpoint validates season/episode and missing key', async () => {
  const bad = await fetch(`${base}/tmdb/episode-thumbnail?title=x&season=abc&episode=1`, { headers: H });
  assert.equal(bad.status, 400);
  const noKey = await fetch(`${base}/tmdb/episode-thumbnail?title=x&season=1&episode=1`, { headers: H });
  assert.equal(noKey.status, 503);
});
