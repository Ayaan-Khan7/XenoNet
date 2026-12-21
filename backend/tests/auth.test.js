// Integration tests for Milestone 1: setup, login, roles, audit log.
// Uses a SEPARATE database (xenonet_test) that is wiped before and after.
// Run:  npm test      (MongoDB must be running)
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';

process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');

let server;
let base;

// Minimal cookie-aware client: each "browser" keeps its own session cookie.
function client() {
  let cookie = '';
  return async (method, path, body) => {
    const res = await fetch(base + path, {
      method,
      headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return { status: res.status, body: await res.json() };
  };
}

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
});

const admin = client();
const analyst = client();
const ADMIN = { name: 'Lab Admin', email: 'admin@xenonet.test', password: 'Sup3rSecretPass' };

test('fresh system needs setup', async () => {
  const r = await admin('GET', '/auth/setup-status');
  assert.equal(r.body.needsSetup, true);
});

test('setup is refused through a tunnel or proxy, even before any account exists', async () => {
  for (const h of [{ 'x-forwarded-for': '203.0.113.9' }, { 'cf-connecting-ip': '203.0.113.9' }, { forwarded: 'for=203.0.113.9' }]) {
    const status = await fetch(`${base}/auth/setup-status`, { headers: h }).then((r) => r.json());
    assert.equal(status.needsSetup, true);
    assert.equal(status.setupAllowedHere, false, JSON.stringify(h));
    const r = await fetch(`${base}/auth/setup`, {
      method: 'POST', headers: { 'content-type': 'application/json', ...h }, body: JSON.stringify(ADMIN),
    });
    assert.equal(r.status, 403, JSON.stringify(h));
    assert.match((await r.json()).error.message, /XenoNet PC itself/);
  }
  const direct = await admin('GET', '/auth/setup-status');
  assert.equal(direct.body.setupAllowedHere, true);
});

test('setup rejects a weak password', async () => {
  const r = await admin('POST', '/auth/setup', { ...ADMIN, password: 'short' });
  assert.equal(r.status, 400);
  assert.equal(r.body.error.details[0].field, 'password');
});

test('setup creates the first admin and signs them in', async () => {
  const r = await admin('POST', '/auth/setup', ADMIN);
  assert.equal(r.status, 201);
  assert.equal(r.body.user.role, 'admin');
  assert.equal(r.body.user.passwordHash, undefined, 'hash must never be returned');
  const me = await admin('GET', '/auth/me');
  assert.equal(me.body.user.email, ADMIN.email);
});

test('setup cannot be run twice', async () => {
  const r = await client()('POST', '/auth/setup', { ...ADMIN, email: 'evil@x.test' });
  assert.equal(r.status, 403);
});

test('wrong password gives a generic 401', async () => {
  const r = await client()('POST', '/auth/login', { email: ADMIN.email, password: 'wrong-password1' });
  assert.equal(r.status, 401);
  assert.equal(r.body.error.message, 'Invalid email or password');
});

test('admin creates an analyst; analyst cannot manage users', async () => {
  const created = await admin('POST', '/users', {
    name: 'Ana Lyst', email: 'analyst@xenonet.test', password: 'An4lystPassword', role: 'analyst',
  });
  assert.equal(created.status, 201);

  const login = await analyst('POST', '/auth/login', { email: 'analyst@xenonet.test', password: 'An4lystPassword' });
  assert.equal(login.status, 200);
  assert.equal((await analyst('GET', '/users')).status, 403);
  assert.equal((await analyst('GET', '/audit')).status, 403);
});

test('duplicate email is rejected with 409', async () => {
  const r = await admin('POST', '/users', {
    name: 'Dup', email: 'analyst@xenonet.test', password: 'An4lystPassword', role: 'viewer',
  });
  assert.equal(r.status, 409);
});

test('admin cannot demote themselves', async () => {
  const me = await admin('GET', '/auth/me');
  const r = await admin('PATCH', `/users/${me.body.user.id}`, { role: 'viewer' });
  assert.equal(r.status, 400);
});

test('anonymous health hides details', async () => {
  const r = await client()('GET', '/health');
  for (const s of r.body.services) assert.deepEqual(Object.keys(s).sort(), ['name', 'status']);
});

test('audit log recorded setup, logins and the failed attempt', async () => {
  const r = await admin('GET', '/audit?limit=50');
  assert.equal(r.status, 200);
  const actions = r.body.items.map((i) => `${i.action}:${i.outcome}`);
  assert.ok(actions.includes('auth.setup_admin_created:success'));
  assert.ok(actions.includes('auth.login:failure'));
  assert.ok(actions.includes('user.created:success'));
});
