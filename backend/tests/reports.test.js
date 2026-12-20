// Milestone 10: reports computed from stored data, with honest data-source labelling.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { randomUUID } from 'node:crypto';

const fake = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => {
    const body = raw ? JSON.parse(raw) : {};
    const send = (obj, code = 200) => { res.statusCode = code; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(obj)); };
    if (req.url === '/predict/flows') {
      return send({ modelTrainedAt: 't1', results: body.flows.map((f) => ({ id: f.id, label: f.features.syn_flag_count ? 'PortScan' : 'BENIGN', confidence: 0.95, probabilities: {}, explanation: [] })) });
    }
    if (req.url === '/predict/host-windows') return send({ modelTrainedAt: 't1', results: [] });
    if (req.url === '/models') return send({ flowClassifier: { available: false }, hostBaseline: { available: true, trainedAt: '2026-12-20T06:24:14+00:00', source: 'simulation' } });
    send({}, 404);
  });
});
await new Promise((r) => fake.listen(0, '127.0.0.1', r));

process.env.XENONET_AI_ENGINE_URL = `http://127.0.0.1:${fake.address().port}`;
process.env.XENONET_AGENT_URL = `http://127.0.0.1:${fake.address().port}`;
process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_reports';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');
const { env } = await import('../src/config/env.js');
const { AuditLog } = await import('../src/models/AuditLog.js');
const detection = await import('../src/services/detection.js');
const { tzString, durationText } = await import('../src/services/reports.js');

let server;
let base;
const jars = {};
const ids = {};
async function call(method, path, body, who = 'admin', headers = {}, raw = false) {
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', ...(jars[who] ? { cookie: jars[who] } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const set = res.headers.get('set-cookie');
  if (set && who) jars[who] = set.split(';')[0];
  return { status: res.status, headers: res.headers, body: raw ? await res.text() : await res.json() };
}
const iso = (d) => new Date(d).toISOString();
const scan = (src, dst, n, mode) => Array.from({ length: n }, (_, i) => ({
  flowId: randomUUID(), source: mode, startTs: iso(Date.now() - 20_000 + i - 500), endTs: iso(Date.now() - 20_000 + i), srcIp: src, srcPort: 40000, dstIp: dst, dstPort: i + 1,
  protocol: 'TCP', protoNum: 6, endReason: 'rst', tcpState: 'rejected', fwdPackets: 1, bwdPackets: 1, fwdBytes: 40, bwdBytes: 40, features: { syn_flag_count: 1 },
}));
async function ingest(mode, flows) {
  const r = await call('POST', '/ingest/batch', { agentId: 'agent-test', mode, sentAt: iso(Date.now()), flows, hostWindows: [], interfaceMetrics: [] },
    null, { 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  await detection.idle();
}

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });
  await call('POST', '/users', { name: 'viewer', email: 'viewer@xenonet.test', password: 'Sup3rSecretPass', role: 'viewer' });
  await call('POST', '/auth/login', { email: 'viewer@xenonet.test', password: 'Sup3rSecretPass' }, 'viewer');

  await ingest('simulation', scan('10.200.0.66', '10.200.0.10', 120, 'simulation')); // ≥100 detections: high
  await ingest('live', scan('192.168.56.20', '192.168.56.101', 10, 'live'));         // medium
  const live = (await call('GET', '/incidents?status=all&source=live')).body.items[0];
  ids.live = live._id;
  ids.sim = (await call('GET', '/incidents?status=all&source=simulation')).body.items[0]._id;
  await call('PATCH', `/incidents/${ids.live}`, { status: 'resolved', note: 'Scheduled lab scan; no action needed.' });
  await call('POST', `/incidents/${ids.sim}/actions`, { ip: '10.200.0.66', durationMinutes: 15, reason: 'Simulated containment test' });
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
  fake.close();
});

test('summary: counts from stored data, every day present, simulation flagged', async () => {
  assert.equal((await call('GET', '/reports/summary', null, null)).status, 401);
  assert.equal((await call('GET', '/reports/summary?days=31', null, 'viewer')).status, 400, 'detections are only kept 30 days');
  const r = await call('GET', '/reports/summary?days=7&tz=-330', null, 'viewer');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const s = r.body;
  assert.equal(s.range.timezone, '+05:30');
  assert.deepEqual([s.incidents.opened, s.incidents.activeNow, s.incidents.resolved], [2, 1, 1]);
  assert.deepEqual(s.incidents.bySeverity, { critical: 0, high: 1, medium: 1, low: 0 });
  assert.equal(typeof s.incidents.medianMinutesToClose, 'number');
  assert.ok(s.incidents.daily.length >= 7 && s.incidents.daily.length <= 8, `daily has ${s.incidents.daily.length} days`);
  assert.equal(s.incidents.daily.reduce((n, d) => n + d.incidents, 0), 2, 'per-day counts add up');
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date());
  assert.equal(s.incidents.daily.at(-1).day, today, 'the last day is today in the browser’s time zone');
  assert.deepEqual(s.detections.byLabel, [{ label: 'PortScan', total: 130, flow: 130, host: 0 }]);
  assert.deepEqual(s.topSources.map((h) => [h.ip, h.maxSeverity]), [['10.200.0.66', 'high'], ['192.168.56.20', 'medium']]);
  assert.deepEqual([s.containment.requested, s.containment.simulated], [1, 1]);
  assert.equal(s.dataSources.containsSimulation, true);
  assert.deepEqual([s.models.flowClassifier.trained, s.models.hostBaseline.source], [false, 'simulation']);

  const live = (await call('GET', '/reports/summary?days=7&source=live', null, 'viewer')).body;
  assert.deepEqual([live.incidents.opened, live.dataSources.containsSimulation, live.containment.requested], [1, false, 0]);
});

test('summary Markdown: labelled, tabulated, audited', async () => {
  const r = await call('GET', '/reports/summary?days=7&format=md', null, 'viewer', {}, true);
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-type'), /text\/markdown/);
  assert.match(r.headers.get('content-disposition'), /attachment; filename="xenonet-summary-\d{4}-\d\d-\d\d-7d\.md"/);
  const md = r.body;
  assert.match(md, /^# XenoNet security summary: last 7 days/);
  assert.match(md, /\*\*Contains SIMULATED data\*\*/);
  assert.match(md, /\| PortScan \| 130 \| 130 \| 0 \|/);
  assert.match(md, /Flow classifier: not trained/);
  assert.equal(await AuditLog.countDocuments({ action: 'report.exported' }), 1);
  const liveMd = (await call('GET', '/reports/summary?days=7&source=live&format=md', null, 'viewer', {}, true)).body;
  assert.doesNotMatch(liveMd, /SIMULATED/);
});

test('incident report: decision, hosts, detections, timeline, audit trail', async () => {
  assert.equal((await call('GET', '/reports/incidents/not-an-id', null, 'viewer')).status, 400);
  const j = (await call('GET', `/reports/incidents/${ids.live}`, null, 'viewer')).body;
  assert.equal(j.incident.ref, 'INC-0002');
  assert.deepEqual(j.detections.byLabel.map((d) => [d.label, d.n]), [['PortScan', 10]]);
  assert.ok(new Date(j.incident.events[0].at) <= new Date(j.incident.events.at(-1).at), 'timeline in chronological order');
  assert.ok(j.audit.some((a) => a.action === 'incident.updated'));
  assert.ok(j.audit.every((a) => a.at && !Number.isNaN(Date.parse(a.at))), 'every audit entry has its time');

  const md = (await call('GET', `/reports/incidents/${ids.live}?format=md`, null, 'viewer', {}, true)).body;
  assert.match(md, /^# INC-0002: Port scan from 192\.168\.56\.20 against 192\.168\.56\.101/);
  assert.match(md, /Resolved by a@xenonet\.test, .*: Scheduled lab scan; no action needed\./);
  assert.match(md, /\| 192\.168\.56\.101 \| target \| not in inventory \|/);
  assert.match(md, /_No investigation was run\._/);
  assert.doesNotMatch(md, /SIMULATED/);

  const simMd = (await call('GET', `/reports/incidents/${ids.sim}?format=md`, null, 'viewer', {}, true)).body;
  assert.match(simMd, /\*\*Contains SIMULATED data\*\*/);
  assert.match(simMd, /\| 10\.200\.0\.66 \| 15 \| yes \| pending approval \|/);
  const simJson = (await call('GET', `/reports/incidents/${ids.sim}`, null, 'viewer')).body;
  assert.ok(simJson.audit.some((a) => a.action === 'action.requested'), 'containment audit entries included');
});

test('tzString', () => {
  assert.equal(tzString(-330), '+05:30');
  assert.equal(tzString(300), '-05:00');
  assert.equal(tzString(0), '+00:00');
  assert.deepEqual([durationText(null), durationText(0), durationText(90), durationText(4320)], ['—', '0 min', '1.5 h', '3 days']);
});
