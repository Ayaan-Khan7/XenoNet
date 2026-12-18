// Integration tests for Milestone 3: device inventory + diagnostics.
// Separate database (xenonet_test_devices). A tiny fake agent stands in for
// the Python agent, so these tests need neither Python nor network access.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

// ── fake agent (control API) ──
const agentCalls = [];
const fakeAgent = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => {
    const body = raw ? JSON.parse(raw) : {};
    agentCalls.push({ path: req.url, body, token: req.headers['x-xenonet-internal-token'] });
    res.setHeader('content-type', 'application/json');
    if (req.url === '/diagnostics/run') {
      return res.end(JSON.stringify({
        test: body.test, target: body.target, status: 'pass', observed: 'Reachable: 4/4 replies',
        measurements: { sent: 4, received: 4, lossPercent: 0, rttAvgMs: 12.5 }, raw: 'Reply from …',
      }));
    }
    if (req.url === '/discovery/sweep') {
      if (body.cidr !== '192.168.56.0/24') {
        res.statusCode = 403;
        return res.end(JSON.stringify({ detail: `${body.cidr} is not inside an authorized network` }));
      }
      return res.end(JSON.stringify({
        network: body.cidr, probed: 256, found: 1, agentId: 'agent-test', durationMs: 2000,
        devices: [{ ip: '192.168.56.101', mac: '08:00:27:aa:bb:cc', macRandomized: false }],
      }));
    }
    res.statusCode = 404;
    res.end('{}');
  });
});
await new Promise((r) => fakeAgent.listen(0, '127.0.0.1', r));

process.env.XENONET_AGENT_URL = `http://127.0.0.1:${fakeAgent.address().port}`;
process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_devices';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');
const { env } = await import('../src/config/env.js');
const { Device } = await import('../src/models/Device.js');
const { ProbeSample } = await import('../src/models/ProbeSample.js');
const { AuditLog } = await import('../src/models/AuditLog.js');
const { sweepDeviceStatus } = await import('../src/services/devices.js');

let server;
let base;
const jars = { admin: '', viewer: '' };

async function call(method, path, body, who = 'admin', headers = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', ...(jars[who] ? { cookie: jars[who] } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const set = res.headers.get('set-cookie');
  if (set && who) jars[who] = set.split(';')[0];
  return { status: res.status, body: await res.json() };
}

const now = new Date();
const iso = (d) => d.toISOString();
const ingest = (over) =>
  call('POST', '/ingest/batch', {
    agentId: 'agent-test', mode: 'live', sentAt: iso(now), flows: [], hostWindows: [], interfaceMetrics: [], ...over,
  }, null, { 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });

const dev = (over) => ({
  ip: '198.18.0.14', mac: '00:00:5e:00:53:01', macRandomized: false, hostname: null, method: 'arp_table',
  isSelf: false, isGateway: false, seenAt: iso(now), ...over,
});

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });
  await call('POST', '/users', { name: 'Vic', email: 'v@xenonet.test', password: 'Sup3rSecretPass', role: 'viewer' });
  await call('POST', '/auth/login', { email: 'v@xenonet.test', password: 'Sup3rSecretPass' }, 'viewer');
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
  fakeAgent.close();
});

const waitFor = async (fn, ms = 3000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('condition not met in time');
};

test('agent devices are stored once per MAC, with self/gateway flags', async () => {
  const r = await ingest({
    devices: [
      dev({ ip: '198.18.10.164', mac: 'aa:aa:aa:aa:aa:01', method: 'self', isSelf: true }),
      dev({ ip: '198.18.22.1', mac: 'aa:aa:aa:aa:aa:02', isGateway: true }),
      dev(),
      dev({ ip: '198.18.2.224', mac: '02:00:5e:00:53:02', macRandomized: true }),
    ],
  });
  assert.equal(r.status, 200);
  await ingest({ devices: [dev({ hostname: 'printer.lan' })] }); // seen again with a name
  const list = await call('GET', '/devices');
  assert.equal(list.body.summary.total, 4);
  assert.equal(list.body.items[0].isSelf, true); // self sorted first, then gateway
  assert.equal(list.body.items[1].isGateway, true);
  const printer = list.body.items.find((d) => d.ip === '198.18.0.14');
  assert.equal(printer.hostname, 'printer.lan');
  assert.equal(printer.source, 'live');
});

test('a host seen in traffic is merged into its MAC record when ARP later finds it', async () => {
  const win = { hostIp: '198.18.12.9', source: 'live', windowStart: iso(new Date(now - 60000)), windowEnd: iso(now), features: { flows_out: 3 } };
  await ingest({ hostWindows: [win] });
  let found = (await call('GET', '/devices?q=198.18.12.9')).body.items;
  assert.equal(found.length, 1);
  assert.equal(found[0].key, 'ip:198.18.12.9');
  assert.deepEqual(found[0].methods, ['traffic']);

  await ingest({ devices: [dev({ ip: '198.18.12.9', mac: 'cc:cc:cc:cc:cc:09' })] });
  found = (await call('GET', '/devices?q=198.18.12.9')).body.items;
  assert.equal(found.length, 1, 'IP-only record replaced, not duplicated');
  assert.equal(found[0].key, 'mac:cc:cc:cc:cc:cc:09');
  assert.deepEqual(found[0].methods.sort(), ['arp_table', 'traffic']);
});

test('devices go offline after 5 minutes unseen, and come back online with history', async () => {
  await Device.updateOne({ ip: '198.18.0.14' }, { $set: { lastSeen: new Date(Date.now() - 6 * 60_000) } });
  assert.equal(await sweepDeviceStatus(), 1);
  let d = (await call('GET', '/devices?status=offline')).body.items;
  assert.equal(d.length, 1);
  await ingest({ devices: [dev({ seenAt: iso(new Date()) })] });
  d = await Device.findOne({ ip: '198.18.0.14' }).lean();
  assert.equal(d.status, 'online');
  assert.deepEqual(d.history.map((h) => h.status), ['online', 'offline', 'online']);
});

test('device search treats input as text, not as a regular expression', async () => {
  const r = await call('GET', '/devices?q=' + encodeURIComponent('.*'));
  assert.equal(r.status, 200);
  assert.equal(r.body.items.length, 0);
});

test('malformed devices and probes are rejected', async () => {
  assert.equal((await ingest({ devices: [dev({ mac: 'zz:zz' })] })).status, 400);
  assert.equal((await ingest({ devices: [dev({ ip: '1.1.1.1; rm -rf /' })] })).status, 400);
  assert.equal((await ingest({ probes: [{ ts: iso(now), target: '1.1.1.1', targetKind: 'internet', reachable: true, lossPercent: 140,
    rttAvgMs: 1, rttMinMs: 1, rttMaxMs: 1, jitterMs: 0 }] })).status, 400);
});

test('probe samples are stored once and summarised as availability/latency/loss', async () => {
  const p = (minAgo, reachable, rtt, loss) => ({
    ts: iso(new Date(Date.now() - minAgo * 60_000)), target: '1.1.1.1', targetKind: 'internet', reachable,
    lossPercent: loss, rttAvgMs: rtt, rttMinMs: rtt, rttMaxMs: rtt, jitterMs: 0,
  });
  const probes = [p(3, true, 10, 0), p(2, true, 20, 0), p(1, false, null, 100), p(0.5, true, 30, 33.3)];
  await ingest({ probes });
  const again = await ingest({ probes });
  assert.equal(again.body.probes.duplicates, 4);
  const r = await call('GET', '/diagnostics/probes?minutes=60');
  const t = r.body.targets.find((x) => x.target === '1.1.1.1');
  assert.equal(t.samples, 4);
  assert.equal(t.availabilityPercent, 75);
  assert.equal(t.avgRttMs, 20);
  assert.equal(t.avgLossPercent, 33.3);
  assert.ok(r.body.series.length >= 1);
});

test('diagnostics: validated, run on the agent in the background, stored and audited', async () => {
  const bad = await call('POST', '/diagnostics', { test: 'ping', target: '8.8.8.8 & del C:\\' });
  assert.equal(bad.status, 400);
  assert.equal((await call('POST', '/diagnostics', { test: 'shell', target: 'x' })).status, 400);
  assert.equal((await call('POST', '/diagnostics', { test: 'tcp', target: '1.1.1.1' })).status, 400); // port missing
  assert.equal((await call('POST', '/diagnostics', { test: 'ping', target: '1.1.1.1', options: { cmd: 'x' } })).status, 400);
  assert.equal(agentCalls.filter((c) => c.path === '/diagnostics/run').length, 0, 'nothing invalid reached the agent');

  const r = await call('POST', '/diagnostics', { test: 'ping', target: '1.1.1.1', options: { count: 4 } });
  assert.equal(r.status, 202);
  assert.equal(r.body.result.status, 'running');
  const done = await waitFor(async () => {
    const d = await call('GET', `/diagnostics/${r.body.result._id}`);
    return d.body.result.status !== 'running' && d.body.result;
  });
  assert.equal(done.status, 'pass');
  assert.equal(done.measurements.rttAvgMs, 12.5);
  assert.equal(done.requestedBy.email, 'a@xenonet.test');
  const call0 = agentCalls.find((c) => c.path === '/diagnostics/run');
  assert.equal(call0.token, env.XENONET_INTERNAL_TOKEN, 'backend authenticates to the agent');
  assert.ok(await AuditLog.findOne({ action: 'diagnostic.run' }));
  assert.equal((await call('GET', '/diagnostics?test=ping')).body.total, 1);
});

test('diagnostic shows a clear error when the agent is unreachable', async () => {
  const saved = env.XENONET_AGENT_URL;
  env.XENONET_AGENT_URL = 'http://127.0.0.1:8199'; // nothing listens here
  try {
    const r = await call('POST', '/diagnostics', { test: 'interfaces' });
    const done = await waitFor(async () => {
      const d = (await call('GET', `/diagnostics/${r.body.result._id}`)).body.result;
      return d.status !== 'running' && d;
    });
    assert.equal(done.status, 'error');
    assert.match(done.observed, /agent is not running/);
  } finally {
    env.XENONET_AGENT_URL = saved;
  }
});

test('viewers can read but cannot run diagnostics, sweep or relabel', async () => {
  assert.equal((await call('GET', '/devices', null, 'viewer')).status, 200);
  assert.equal((await call('POST', '/diagnostics', { test: 'interfaces' }, 'viewer')).status, 403);
  assert.equal((await call('POST', '/devices/sweep', { cidr: '192.168.56.0/24' }, 'viewer')).status, 403);
  const id = (await call('GET', '/devices')).body.items[0]._id;
  assert.equal((await call('PATCH', `/devices/${id}`, { label: 'x' }, 'viewer')).status, 403);
});

test('sweep: unauthorized network refused (403, audited); lab network adds devices', async () => {
  const denied = await call('POST', '/devices/sweep', { cidr: '198.18.0.0/24' });
  assert.equal(denied.status, 403);
  assert.match(denied.body.error.message, /not inside an authorized network/);
  assert.ok(await AuditLog.findOne({ action: 'discovery.sweep', outcome: 'failure' }));

  const ok = await call('POST', '/devices/sweep', { cidr: '192.168.56.0/24' });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.found, 1);
  const d = await Device.findOne({ ip: '192.168.56.101' }).lean();
  assert.deepEqual(d.methods, ['arp_sweep']);

  assert.equal((await call('POST', '/devices/sweep', { cidr: '1.2.3.4; ls' })).status, 400);
});

test('device detail includes traffic summary and related diagnostics; label is audited', async () => {
  const d = await Device.findOne({ ip: '198.18.0.14' }).lean();
  const r = await call('PATCH', `/devices/${d._id}`, { label: 'Office printer' });
  assert.equal(r.body.device.label, 'Office printer');
  const detail = await call('GET', `/devices/${d._id}`);
  assert.equal(detail.status, 200);
  assert.equal(detail.body.device.history.length, 3);
  assert.deepEqual(Object.keys(detail.body.traffic24h).sort(), ['bytes', 'flows', 'uniquePeers', 'uniquePorts']);
  assert.ok(await AuditLog.findOne({ action: 'device.labelled' }));
  assert.equal((await call('GET', '/devices/not-an-id')).status, 400);
});
