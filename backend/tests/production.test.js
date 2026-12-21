// Production deployment: the backend serves the built website next to the API.
// No database needed: only static files and routing are checked.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dist = fs.mkdtempSync(path.join(os.tmpdir(), 'xenonet-dist-'));
fs.mkdirSync(path.join(dist, 'assets'));
fs.writeFileSync(path.join(dist, 'index.html'), '<!doctype html><title>XenoNet test build</title>');
fs.writeFileSync(path.join(dist, 'assets', 'app-abc123.js'), 'console.log(1)');
fs.writeFileSync(path.join(dist, 'xenonet.svg'), '<svg xmlns="http://www.w3.org/2000/svg"/>');

process.env.XENONET_FRONTEND_DIST = dist;
process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_production';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const { createApp } = await import('../src/app.js');
const { env } = await import('../src/config/env.js');

let server;
let base;
before(async () => {
  server = createApp().listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  server.close();
  fs.rmSync(dist, { recursive: true, force: true });
});

test('listens on this PC only by default', () => {
  assert.equal(env.XENONET_BACKEND_HOST, process.env.XENONET_BACKEND_HOST ?? '127.0.0.1');
});

test('serves the website at / and for app routes', async () => {
  for (const p of ['/', '/incidents/abc', '/reports/incidents/123']) {
    const r = await fetch(base + p);
    assert.equal(r.status, 200, p);
    assert.match(await r.text(), /XenoNet test build/, p);
    assert.equal(r.headers.get('cache-control'), 'no-cache', p);
  }
});

test('fingerprinted assets are cached; other files are not', async () => {
  const js = await fetch(`${base}/assets/app-abc123.js`);
  assert.equal(js.status, 200);
  assert.match(js.headers.get('cache-control'), /immutable/);
  const svg = await fetch(`${base}/xenonet.svg`);
  assert.equal(svg.status, 200);
  assert.equal(svg.headers.get('cache-control'), 'no-cache');
});

test('API routes are never answered with the website', async () => {
  const r = await fetch(`${base}/api/does-not-exist`);
  assert.equal(r.status, 404);
  assert.match(r.headers.get('content-type'), /json/);
  const s = await fetch(`${base}/socket.io/unknown`);
  assert.notEqual(await s.text(), '<!doctype html><title>XenoNet test build</title>');
});

test('security headers allow plain-HTTP localhost', async () => {
  const csp = (await fetch(base + '/')).headers.get('content-security-policy');
  assert.ok(csp && csp.includes("default-src 'self'"), csp);
  assert.doesNotMatch(csp, /upgrade-insecure-requests/);
});

test('production refuses placeholder, short, repeated or shared secrets', async () => {
  const { productionProblems } = await import('../src/config/env.js');
  const good = {
    XENONET_JWT_SECRET: 'a3f9c2e81b7d4056f9e2a1c3b5d7e9f0a2c4e6b8d0f1a3c5',
    XENONET_INTERNAL_TOKEN: '9b8a7c6d5e4f30211f2e3d4c5b6a79881a2b3c4d5e6f7089',
    XENONET_AGENT_INGEST_KEY: '0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778',
  };
  assert.deepEqual(productionProblems(good), []);
  assert.match(productionProblems({ ...good, XENONET_JWT_SECRET: 'change-me-to-a-long-random-string' })[0], /placeholder/);
  assert.match(productionProblems({ ...good, XENONET_INTERNAL_TOKEN: 'abcdef0123456789' })[0], /32 characters/);
  assert.match(productionProblems({ ...good, XENONET_AGENT_INGEST_KEY: 'ab'.repeat(20) })[0], /not random/);
  assert.match(productionProblems({ ...good, XENONET_AGENT_INGEST_KEY: good.XENONET_INTERNAL_TOKEN }).at(-1), /all be different/);
});
