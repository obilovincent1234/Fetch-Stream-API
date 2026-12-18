// Rate-limit test in its own process (env is read at module load).
process.env.NODE_ENV = 'production';
process.env.RATE_LIMIT_MAX_PER_MIN = '3';
delete process.env.FETCHSTREAM_API_KEY;
delete process.env.TMDB_API_KEY;

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');

const app = require('../api/index.js');
let server; let base;

before(async () => {
  server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((r) => server.close(r)));

test('rate limiter returns 429 after the per-minute budget', async () => {
  const statuses = [];
  for (let i = 0; i < 5; i++) {
    const r = await fetch(`${base}/search`); // no q -> immediate 400, still counted
    statuses.push(r.status);
  }
  assert.deepEqual(statuses.slice(0, 3), [400, 400, 400]);
  assert.ok(statuses.slice(3).includes(429), `expected a 429, got ${statuses}`);
});
