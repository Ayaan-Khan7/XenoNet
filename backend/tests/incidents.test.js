// Milestone 7: incident correlation, severity escalation and the analyst workflow.
// A fake AI engine labels flows/windows by simple feature rules, so these tests
// check correlation logic, not model quality.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { randomUUID } from 'node:crypto';

const fakeEngine = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => {
    const body = raw ? JSON.parse(raw) : {};
    res.setHeader('content-type', 'application/json');
    if (req.url === '/predict/flows') {
      return res.end(JSON.stringify({
        modelTrainedAt: '2026-12-19T10:00:00+00:00',
        results: body.flows.map((f) => {
          const label = f.features.syn_flag_count === 1 ? 'PortScan' : f.features.psh_flag_count === 1 ? 'BruteForce' : 'BENIGN';
          return { id: f.id, label, confidence: label === 'BENIGN' ? 0.99 : 0.95, probabilities: {}, explanation: [] };
        }),
      }));
    }
    if (req.url === '/predict/host-windows') {
      return res.end(JSON.stringify({
        modelTrainedAt: '2026-12-19T10:00:00+00:00',
        results: body.windows.map((w) => {
          const odd = w.features.unique_dst_ports > 100 || w.features.flows_in > 100;
          return { id: w.id, score: odd ? 0.8 : 0.3, threshold: 0.6, percentile: odd ? 100 : 30, isAnomaly: odd,
            reasons: odd ? ['beyond_baseline_range'] : [], beyondRange: odd ? [{ feature: 'x', value: 200, baselineMax: 2 }] : [], explanation: [] };
        }),
      }));
    }
    res.statusCode = 404;
    res.end('{}');
  });
});
await new Promise((r) => fakeEngine.listen(0, '127.0.0.1', r));

process.env.XENONET_AI_ENGINE_URL = `http://127.0.0.1:${fakeEngine.address().port}`;
process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_incidents';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');
const { env } = await import('../src/config/env.js');
const { Incident } = await import('../src/models/Incident.js');
const { Detection } = await import('../src/models/Detection.js');
const { AuditLog } = await import('../src/models/AuditLog.js');
const detection = await import('../src/services/detection.js');
const { computeSeverity, makeTitle } = await import('../src/services/incidents.js');

let server;
let base;
const jars = {};
const ids = {};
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

const iso = (d) => new Date(d).toISOString();
const flow = (src, dst, port, features, at = Date.now(), source = 'simulation') => ({
  flowId: randomUUID(), source, startTs: iso(at - 500), endTs: iso(at), srcIp: src, srcPort: 40000, dstIp: dst, dstPort: port,
  protocol: 'TCP', protoNum: 6, endReason: 'rst', tcpState: 'rejected', fwdPackets: 1, bwdPackets: 1, fwdBytes: 40, bwdBytes: 40, features,
});
const SCAN = { syn_flag_count: 1 };
const BRUTE = { psh_flag_count: 1 };
const win = (hostIp, features, at = Date.now(), source = 'simulation') => ({
  hostIp, source, windowStart: iso(at - 60_000), windowEnd: iso(at), features,
});
async function ingest(over) {
  const r = await call('POST', '/ingest/batch', { agentId: 'agent-test', mode: 'simulation', sentAt: iso(Date.now()),
    flows: [], hostWindows: [], interfaceMetrics: [], ...over }, null, { 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  await detection.idle();
}

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });
  for (const [who, role] of [['analyst', 'analyst'], ['viewer', 'viewer']]) {
    const r = await call('POST', '/users', { name: who, email: `${who}@xenonet.test`, password: 'Sup3rSecretPass', role });
    ids[who] = r.body.user?.id ?? r.body.id;
    await call('POST', '/auth/login', { email: `${who}@xenonet.test`, password: 'Sup3rSecretPass' }, who);
  }
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
  fakeEngine.close();
});

test('one port scan becomes ONE incident, not hundreds of alerts', async () => {
  const t0 = Date.now() - 120_000;
  // 200 scan probes over 4 batches, then the scanner's and the victim's host anomalies
  for (let b = 0; b < 4; b += 1) {
    await ingest({ flows: Array.from({ length: 50 }, (_, i) => flow('10.200.0.66', '10.200.0.10', b * 50 + i + 1, SCAN, t0 + b * 1000 + i)) });
  }
  await ingest({ hostWindows: [win('10.200.0.66', { unique_dst_ports: 200 }, t0 + 60_000), win('10.200.0.10', { flows_in: 200 }, t0 + 60_000)] });

  const list = (await call('GET', '/incidents', null, 'viewer')).body;
  assert.equal(list.total, 1, 'all 202 detections correlate into one incident');
  const inc = list.items[0];
  ids.scan = inc._id;
  assert.equal(inc.ref, 'INC-0001');
  assert.equal(inc.detectionCount, 202);
  assert.deepEqual(inc.kinds, { flow: 200, hostActor: 1, hostTarget: 1 });
  assert.deepEqual(inc.targets.map((t) => [t.ip, t.detections, t.flows]), [['10.200.0.10', 201, 200]]);
  assert.equal(inc.title, 'Port scan from 10.200.0.66 against 10.200.0.10');
  assert.equal(inc.source, 'simulation');
  // base medium (PortScan) +1 for volume / both models agreeing
  assert.equal(inc.severityBase, 'medium');
  assert.equal(inc.severity, 'high');
  assert.ok(inc.severityReasons.some((r) => r.includes('both models agree')));

  const d = (await call('GET', `/incidents/${inc._id}`, null, 'viewer')).body;
  assert.equal(d.detectionsStored, 202);
  assert.equal(d.incident.ports.length, 200);
  const roles = await Detection.aggregate([{ $group: { _id: '$incidentRole', n: { $sum: 1 } } }]);
  assert.deepEqual(Object.fromEntries(roles.map((r) => [r._id, r.n])), { actor: 201, target: 1 });
  // one timeline entry per batch, not per detection
  assert.equal(d.incident.events.filter((e) => ['created', 'detections_added'].includes(e.type)).length, 5);
});

test('host baseline only: targets come from recorded flows, victim joins the same incident', async () => {
  // The flows are NOT flagged by the flow model (no syn flag in the fake engine) – like today, with no RF trained.
  const at = Date.now() - 30_000;
  const quiet = { psh_flag_count: 0 };
  await ingest({ flows: [
    ...Array.from({ length: 150 }, (_, i) => flow('10.200.0.55', '10.200.0.20', i + 1, quiet, at + i)),
    ...Array.from({ length: 3 }, (_, i) => flow('10.200.0.55', '10.200.0.21', 80, quiet, at + i)),
    flow('10.200.0.20', '10.200.0.55', 5555, quiet, at), // one reply-ish flow the other way
  ] });
  // victim listed FIRST in the batch: ordering must still put the actor first
  await ingest({ hostWindows: [win('10.200.0.20', { flows_in: 150 }, at + 30_000), win('10.200.0.55', { unique_dst_ports: 150 }, at + 30_000)] });
  const items = (await call('GET', '/incidents?ip=10.200.0.55')).body.items;
  assert.equal(items.length, 1, 'one incident for the scan');
  const inc = items[0];
  assert.equal(inc.primaryIp, '10.200.0.55');
  assert.deepEqual(inc.kinds, { flow: 0, hostActor: 1, hostTarget: 1 });
  assert.deepEqual(inc.targets.map((t) => [t.ip, t.detections, t.flows]), [['10.200.0.20', 1, 150], ['10.200.0.21', 0, 3]]);
  assert.equal(inc.title, 'Unusual behaviour of 10.200.0.55');
  assert.equal((await call('GET', '/incidents?ip=10.200.0.20')).body.total, 1, 'victim did not open its own incident');
});

test('attack progression (scan, then brute force) escalates to critical', async () => {
  await ingest({ flows: Array.from({ length: 5 }, () => flow('10.200.0.66', '10.200.0.10', 22, BRUTE)) });
  const d = (await call('GET', `/incidents/${ids.scan}`)).body.incident;
  assert.equal(d.severity, 'critical');
  assert.ok(d.severityReasons.some((r) => r.includes('attack progression')));
  assert.equal(d.title, 'Port scan and login brute force from 10.200.0.66 against 10.200.0.10');
  assert.ok(d.events.some((e) => e.type === 'severity_changed' && e.message === 'Severity high → critical'));
});

test('different hosts, different data sources and old activity get separate incidents', async () => {
  const before = await Incident.countDocuments();
  await ingest({ flows: [flow('10.200.0.77', '10.200.0.10', 80, SCAN)] });
  await ingest({ flows: [flow('10.200.0.66', '10.200.0.10', 81, SCAN, Date.now(), 'replay')] });
  const all = (await call('GET', '/incidents?status=all')).body.items;
  assert.equal(all.length, before + 2, 'one new incident per host / data source');
  assert.equal(all.find((i) => i.primaryIp === '10.200.0.77').severity, 'medium', 'single detection: no escalation');
  assert.ok(all.some((i) => i.primaryIp === '10.200.0.66' && i.source === 'replay'), 'replay never joins a simulation incident');

  // The same scanner 3 hours later (outside the 60-min window) opens a new incident linked to the old one
  const old = Date.now() - 3 * 3600_000;
  await ingest({ flows: [flow('10.200.0.88', '10.200.0.10', 80, SCAN, old)] });
  await ingest({ flows: [flow('10.200.0.88', '10.200.0.10', 81, SCAN)] });
  const two = (await call('GET', '/incidents?status=all&ip=10.200.0.88')).body.items;
  assert.equal(two.length, 2);
  assert.equal(String(two[0].relatedIncident), String(two[1]._id));
});

test('workflow: permissions, transitions, required notes, assignment, override', async () => {
  const path = `/incidents/${ids.scan}`;
  assert.equal((await call('PATCH', path, { status: 'investigating' }, 'viewer')).status, 403, 'viewers are read-only');
  assert.equal((await call('PATCH', path, {}, 'analyst')).status, 400, 'nothing to change');
  const noNote = await call('PATCH', path, { status: 'resolved' }, 'analyst');
  assert.equal(noNote.status, 400);
  assert.match(noNote.body.error.message, /note/);

  assert.equal((await call('PATCH', path, { status: 'investigating', assignedTo: ids.analyst }, 'analyst')).status, 200);
  assert.equal((await call('PATCH', path, { assignedTo: ids.viewer }, 'analyst')).status, 400, 'viewers cannot be assignees');
  assert.equal((await call('PATCH', path, { severity: 'low' }, 'analyst')).status, 400, 'override needs a reason');
  const ov = await call('PATCH', path, { severity: 'medium', severityReason: 'Lab exercise, scheduled' }, 'analyst');
  assert.equal(ov.body.incident.severity, 'medium');
  await call('POST', `${path}/notes`, { text: 'Confirmed with the lab owner.' }, 'analyst');
  const res = await call('PATCH', path, { status: 'resolved', note: 'Planned lab test; no action needed.' }, 'analyst');
  assert.equal(res.status, 200);
  assert.equal((await call('PATCH', path, { status: 'contained' }, 'analyst')).status, 400, 'resolved can only be reopened');

  const d = (await call('GET', path)).body;
  assert.equal(d.incident.assignedTo.name, 'analyst');
  assert.equal(d.incident.resolution.by, 'analyst@xenonet.test');
  assert.deepEqual(d.transitions, ['open']);
  const types = d.incident.events.map((e) => e.type);
  for (const t of ['status_changed', 'assigned', 'note', 'severity_changed']) assert.ok(types.includes(t), t);
  assert.ok(d.incident.severityReasons.at(-1).includes('set to medium by analyst@xenonet.test'));
  assert.equal(await AuditLog.countDocuments({ action: 'incident.updated' }), 3, 'one per successful change request');
  assert.equal(await AuditLog.countDocuments({ action: 'incident.note' }), 1);
});

test('false positive with suppression absorbs repeats quietly', async () => {
  const id = (await call('GET', '/incidents?ip=10.200.0.77')).body.items[0]._id;
  await call('PATCH', `/incidents/${id}`, { status: 'false_positive', note: 'Our vulnerability scanner.', suppressHours: 24 }, 'analyst');
  const before = await Incident.countDocuments();
  await ingest({ flows: [flow('10.200.0.77', '10.200.0.11', 443, SCAN)] });
  assert.equal(await Incident.countDocuments(), before, 'no new incident');
  const inc = await Incident.findById(id);
  assert.equal(inc.status, 'false_positive');
  assert.equal(inc.detectionCount, 2);
  assert.ok(inc.events.some((e) => e.type === 'detections_added' && /absorbed/.test(e.message)));
});

test('merge: a victim anomaly that arrived first is folded into the attacker incident', async () => {
  await ingest({ hostWindows: [win('10.200.0.30', { flows_in: 300 })] }); // victim first: its own incident
  await ingest({ flows: [flow('10.200.0.99', '10.200.0.31', 22, SCAN)] });
  const victim = (await call('GET', '/incidents?ip=10.200.0.30')).body.items[0];
  const attacker = (await call('GET', '/incidents?ip=10.200.0.99')).body.items[0];
  assert.equal(victim.title, 'Unusual behaviour of 10.200.0.30');

  const replayInc = (await call('GET', '/incidents?source=replay')).body.items[0];
  assert.equal((await call('POST', `/incidents/${attacker._id}/merge`, { from: replayInc._id }, 'analyst')).status, 400);

  const m = await call('POST', `/incidents/${attacker._id}/merge`, { from: victim._id }, 'analyst');
  assert.equal(m.status, 200);
  assert.equal(m.body.incident.detectionCount, 2);
  assert.ok(m.body.incident.targets.some((t) => t.ip === '10.200.0.30'));
  const gone = (await call('GET', `/incidents/${victim._id}`)).body;
  assert.equal(gone.incident.status, 'merged');
  assert.equal(gone.related[0].ref, attacker.ref);
  assert.equal(await Detection.countDocuments({ incidentId: victim._id }), 0);
  assert.equal((await call('PATCH', `/incidents/${victim._id}`, { status: 'open' }, 'analyst')).status, 409);
});

test('summary, filters and assignable users', async () => {
  const s = (await call('GET', '/incidents/summary', null, 'viewer')).body;
  assert.equal(s.byStatus.resolved, 1);
  assert.equal(s.byStatus.false_positive, 1);
  assert.equal(s.byStatus.merged, 1);
  assert.ok(s.active >= 3);
  assert.equal((await call('GET', '/incidents?assigned=me', null, 'analyst')).body.total, 0, 'the assigned one is resolved');
  assert.equal((await call('GET', '/incidents/assignable-users', null, 'viewer')).status, 403);
  const users = (await call('GET', '/incidents/assignable-users', null, 'analyst')).body.users;
  assert.deepEqual(users.map((u) => u.role).sort(), ['admin', 'analyst']);
});

test('severity and title rules are pure functions', () => {
  const inc = (over) => ({ countsBySeverity: { critical: 0, high: 0, medium: 1, low: 0 }, detectionCount: 1, targets: [],
    otherTargetDetections: 0, kinds: { flow: 1, hostActor: 0, hostTarget: 0 }, labelFirstSeen: {}, countsByLabel: { PortScan: 1 },
    primaryIp: '10.0.0.5', ...over });
  assert.equal(computeSeverity(inc()).severity, 'medium');
  const wide = inc({ targets: Array.from({ length: 12 }, (_, i) => ({ ip: `10.0.0.${i + 10}` })) });
  assert.equal(computeSeverity(wide).severity, 'high');
  assert.equal(makeTitle(wide), 'Port scan from 10.0.0.5 against 12 hosts');
  const crit = inc({ countsBySeverity: { critical: 1, high: 0, medium: 0, low: 0 }, detectionCount: 500 });
  assert.equal(computeSeverity(crit).severity, 'critical', 'never above critical');
  assert.equal(makeTitle(inc({ countsByLabel: { Anomaly: 3 } })), 'Unusual behaviour of 10.0.0.5');
});
