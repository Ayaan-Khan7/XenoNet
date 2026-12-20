// Milestone 9: automation rules and approved, time-limited containment.
// A fake AI engine flags flows with syn_flag_count=1 as PortScan; a fake agent
// records containment calls (no real firewall is touched).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { randomUUID } from 'node:crypto';

const agent = { blocks: new Map(), calls: [], refuse: null, diagnostics: [] };
const fake = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => {
    const body = raw ? JSON.parse(raw) : {};
    const send = (obj, code = 200) => { res.statusCode = code; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(obj)); };
    if (req.url === '/predict/flows') {
      return send({ modelTrainedAt: 't1', results: body.flows.map((f) => ({ id: f.id, label: f.features.syn_flag_count ? 'PortScan' : 'BENIGN', confidence: 0.95, probabilities: {}, explanation: [] })) });
    }
    if (req.url === '/predict/host-windows') return send({ modelTrainedAt: 't1', results: body.windows.map((w) => ({ id: w.id, score: 0.1, threshold: 0.6, percentile: 10, isAnomaly: false, reasons: [], beyondRange: [], explanation: [] })) });
    if (req.url === '/health') return send({ mode: 'live', containment: { available: true, reason: null, active: agent.blocks.size } });
    if (req.url === '/containment/block') {
      agent.calls.push(['block', body]);
      if (agent.refuse) return send({ detail: agent.refuse }, 409);
      const now = new Date();
      const entry = { ip: body.ip, appliedAt: now.toISOString(), expiresAt: new Date(now.getTime() + body.minutes * 60_000).toISOString() };
      agent.blocks.set(body.actionId, entry);
      return send({ actionId: body.actionId, rule: `XenoNet-${body.actionId}`, ...entry });
    }
    if (req.url === '/containment/unblock') {
      agent.calls.push(['unblock', body]);
      const had = agent.blocks.delete(body.actionId);
      return send({ actionId: body.actionId, removed: had, reason: body.reason });
    }
    if (req.url === '/containment/blocks') return send({ available: true, blocks: [...agent.blocks].map(([actionId, b]) => ({ actionId, ...b })) });
    if (req.url === '/diagnostics/run') { agent.diagnostics.push(body); return send({ status: 'pass', observed: 'ok', target: body.target }); }
    send({}, 404);
  });
});
await new Promise((r) => fake.listen(0, '127.0.0.1', r));

process.env.XENONET_AI_ENGINE_URL = `http://127.0.0.1:${fake.address().port}`;
process.env.XENONET_AGENT_URL = `http://127.0.0.1:${fake.address().port}`;
process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_automation';
process.env.XENONET_LAB_CIDRS = '192.168.56.0/24';
process.env.XENONET_MAX_BLOCK_MINUTES = '240';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');
const { env } = await import('../src/config/env.js');
const { AuditLog } = await import('../src/models/AuditLog.js');
const { Device } = await import('../src/models/Device.js');
const { AutomationRun } = await import('../src/models/AutomationRule.js');
const { ResponseAction } = await import('../src/models/ResponseAction.js');
const detection = await import('../src/services/detection.js');
const containment = await import('../src/services/responseActions.js');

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
const scan = (src, dst, n, mode, at = Date.now() - 20_000) => Array.from({ length: n }, (_, i) => ({
  flowId: randomUUID(), source: mode, startTs: iso(at + i - 500), endTs: iso(at + i), srcIp: src, srcPort: 40000, dstIp: dst, dstPort: i + 1,
  protocol: 'TCP', protoNum: 6, endReason: 'rst', tcpState: 'rejected', fwdPackets: 1, bwdPackets: 1, fwdBytes: 40, bwdBytes: 40, features: { syn_flag_count: 1 },
}));
async function ingest(mode, flows) {
  const r = await call('POST', '/ingest/batch', { agentId: 'agent-test', mode, sentAt: iso(Date.now()), flows, hostWindows: [], interfaceMetrics: [] },
    null, { 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  await detection.idle();
}
const incidentFor = async (ip) => (await call('GET', `/incidents?status=all&ip=${ip}`)).body.items[0];

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });
  for (const role of ['analyst', 'viewer']) {
    const r = await call('POST', '/users', { name: role, email: `${role}@xenonet.test`, password: 'Sup3rSecretPass', role });
    ids[role] = r.body.user?.id ?? r.body.id;
    await call('POST', '/auth/login', { email: `${role}@xenonet.test`, password: 'Sup3rSecretPass' }, role);
  }
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
  fake.close();
});

const simRule = {
  name: 'Contain simulated scans', trigger: { event: 'incident_opened', minSeverity: 'medium', labels: ['PortScan'], sources: ['simulation'] },
  actions: [
    { type: 'add_note', params: { text: 'Auto-triage: port scan seen.' } },
    { type: 'set_investigating', params: {} },
    { type: 'request_block', params: { durationMinutes: 30 } },
  ],
};

test('rules: admin-only changes, validated actions', async () => {
  assert.equal((await call('POST', '/automation/rules', simRule, 'analyst')).status, 403);
  assert.equal((await call('POST', '/automation/rules', { ...simRule, actions: [{ type: 'run_diagnostic', params: { test: 'tcp', target: 'source' } }] })).status, 400, 'tcp needs a port');
  assert.equal((await call('POST', '/automation/rules', { ...simRule, actions: [{ type: 'request_block', params: { durationMinutes: 600 } }] })).status, 400, 'above max duration');
  assert.equal((await call('POST', '/automation/rules', { ...simRule, actions: [{ type: 'shell', params: { cmd: 'whoami' } }] })).status, 400, 'fixed action list only');
  assert.equal((await call('POST', '/automation/rules', { ...simRule, actions: [{ type: 'assign', params: { userId: ids.viewer } }] })).status, 400, 'viewers cannot be assignees');
  const r = await call('POST', '/automation/rules', simRule);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  ids.simRule = r.body.rule._id;
  assert.equal((await call('GET', '/automation/rules', null, 'viewer')).body.rules.length, 1);
  assert.equal(await AuditLog.countDocuments({ action: 'rule.created' }), 1);
});

test('a matching rule fires once per incident; a block request waits for approval', async () => {
  await ingest('simulation', scan('10.200.0.66', '10.200.0.10', 20, 'simulation'));
  const inc = await incidentFor('10.200.0.66');
  ids.simInc = inc._id;
  assert.equal(inc.status, 'investigating');
  const d = (await call('GET', `/incidents/${inc._id}`)).body.incident;
  const types = d.events.map((e) => e.type);
  for (const t of ['note', 'status_changed', 'containment', 'automation']) assert.ok(types.includes(t), t);
  const act = await ResponseAction.findOne({ incidentId: inc._id });
  assert.deepEqual([act.status, act.simulated, act.target, act.durationMinutes, act.requestedBy.kind], ['pending_approval', true, '10.200.0.66', 30, 'system']);
  ids.simAction = act._id.toString();

  await ingest('simulation', scan('10.200.0.66', '10.200.0.10', 5, 'simulation'));
  assert.equal(await AutomationRun.countDocuments(), 1, 'more detections on the same incident do not fire the rule again');
  assert.equal(agent.calls.length, 0, 'nothing reached the agent');
});

test('simulated approval runs the workflow without touching the agent', async () => {
  const path = `/actions/${ids.simAction}`;
  assert.equal((await call('POST', `${path}/approve`, {}, 'analyst')).status, 403, 'only admins approve');
  const r = await call('POST', `${path}/approve`, { note: 'ok' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.action.status, 'active');
  assert.ok(new Date(r.body.action.expiresAt) > new Date());
  assert.equal(agent.calls.length, 0);
  assert.equal((await call('POST', `${path}/rollback`, { note: 'x' }, 'analyst')).status, 400, 'a reason is required');
  const rb = await call('POST', `${path}/rollback`, { note: 'Lab test over' }, 'analyst');
  assert.equal(rb.body.action.status, 'rolled_back');
  assert.equal((await call('POST', `${path}/rollback`, { note: 'again' }, 'analyst')).status, 409);
});

test('live block: lab-only, one per address, applied by the agent, expires automatically', async () => {
  await ingest('live', scan('192.168.56.20', '192.168.56.101', 10, 'live'));
  const inc = await incidentFor('192.168.56.20');
  ids.liveInc = inc._id;
  const req = (ip, extra = {}) => call('POST', `/incidents/${inc._id}/actions`, { ip, durationMinutes: 15, reason: 'Stop the lab scan', ...extra }, 'analyst');
  assert.equal((await call('POST', `/incidents/${inc._id}/actions`, { ip: '192.168.56.20', durationMinutes: 15, reason: 'x y z' }, 'viewer')).status, 403);
  const notInvolved = await req('192.168.56.50');
  assert.equal(notInvolved.status, 400);
  assert.match(notInvolved.body.error.message, /not involved/);
  assert.equal((await req('192.168.56.20', { durationMinutes: 241 })).status, 400, 'above XENONET_MAX_BLOCK_MINUTES');

  const r = await req('192.168.56.20');
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.action.simulated, false);
  assert.equal((await req('192.168.56.20')).status, 409, 'one open block per address');
  assert.equal(agent.calls.length, 0, 'nothing is applied before approval');

  const ap = await call('POST', `/actions/${r.body.action._id}/approve`, { note: 'Approved for the lab' });
  assert.equal(ap.body.action.status, 'active', JSON.stringify(ap.body));
  assert.deepEqual(agent.calls[0], ['block', { actionId: r.body.action._id, ip: '192.168.56.20', minutes: 15 }]);
  assert.equal(new Date(ap.body.action.expiresAt).toISOString(), agent.blocks.get(r.body.action._id).expiresAt);

  await containment.tick(new Date(Date.now() + 16 * 60_000));
  const after = await ResponseAction.findById(r.body.action._id);
  assert.equal(after.status, 'expired');
  assert.deepEqual(agent.calls.at(-1), ['unblock', { actionId: r.body.action._id, reason: 'expired' }]);
  assert.equal(agent.blocks.size, 0);
  for (const a of ['action.requested', 'action.approved', 'action.expired']) assert.ok(await AuditLog.exists({ action: a }), a);
  const tl = (await call('GET', `/incidents/${inc._id}`)).body.incident.events.filter((e) => e.type === 'containment').map((e) => e.message);
  assert.equal(tl.length, 3);
  assert.match(tl[0], /expired: lifted automatically/, "newest first");
});

test('refusals: outside the lab, gateway, this PC, replayed data; agent failures are recorded', async () => {
  await ingest('live', scan('10.9.9.9', '192.168.56.101', 5, 'live'));
  const outside = await incidentFor('10.9.9.9');
  const r = await call('POST', `/incidents/${outside._id}/actions`, { ip: '10.9.9.9', durationMinutes: 15, reason: 'outside lab' }, 'analyst');
  assert.equal(r.status, 400);
  assert.match(r.body.error.message, /XENONET_LAB_CIDRS/);

  const now = new Date();
  await Device.create([
    { key: 'ip:192.168.56.2', ip: '192.168.56.2', isGateway: true, source: 'live', firstSeen: now, lastSeen: now },
    { key: 'ip:192.168.56.1', ip: '192.168.56.1', isSelf: true, source: 'live', firstSeen: now, lastSeen: now },
  ]);
  assert.match(await containment.targetProblem('192.168.56.2'), /gateway/);
  assert.match(await containment.targetProblem('192.168.56.1'), /this PC/);
  assert.match(await containment.targetProblem('192.168.56.255'), /broadcast/);
  assert.match(await containment.targetProblem('198.18.22.1'), /XENONET_LAB_CIDRS/);
  assert.equal(await containment.targetProblem('192.168.56.20'), null);
  assert.deepEqual(containment.labNetworks('10.0.0.0/8,192.168.56.0/24').map((n) => n.cidr), ['192.168.56.0/24'], 'networks larger than /24 are ignored');

  await ingest('replay', scan('192.168.56.30', '192.168.56.101', 5, 'replay'));
  const replay = await incidentFor('192.168.56.30');
  const rr = await call('POST', `/incidents/${replay._id}/actions`, { ip: '192.168.56.30', durationMinutes: 15, reason: 'replayed' }, 'analyst');
  assert.equal(rr.status, 400);
  assert.match(rr.body.error.message, /replayed/);

  agent.refuse = 'the agent is not running as Administrator, so it cannot change Windows Firewall';
  const req = await call('POST', `/incidents/${ids.liveInc}/actions`, { ip: '192.168.56.101', durationMinutes: 10, reason: 'contain the target' }, 'analyst');
  const ap = await call('POST', `/actions/${req.body.action._id}/approve`, {});
  agent.refuse = null;
  assert.equal(ap.body.action.status, 'failed');
  assert.match(ap.body.action.error, /Administrator/);
  assert.ok(await AuditLog.exists({ action: 'action.failed', outcome: 'failure' }));
});

test('reject needs a reason; unapproved requests are cancelled; reconcile fixes disagreements', async () => {
  const mk = (ip) => call('POST', `/incidents/${ids.liveInc}/actions`, { ip, durationMinutes: 10, reason: 'test request' }, 'analyst');
  const a = (await mk('192.168.56.20')).body.action;
  assert.equal((await call('POST', `/actions/${a._id}/reject`, {})).status, 400);
  assert.equal((await call('POST', `/actions/${a._id}/reject`, { note: 'Not needed' })).body.action.status, 'rejected');

  const b = (await mk('192.168.56.20')).body.action;
  await containment.tick(new Date(Date.now() + (env.XENONET_APPROVAL_TIMEOUT_MINUTES + 1) * 60_000));
  assert.equal((await ResponseAction.findById(b._id)).status, 'cancelled');

  // DB says active but the agent lost it; the agent holds a block the DB doesn't know.
  const c = (await mk('192.168.56.20')).body.action;
  await call('POST', `/actions/${c._id}/approve`, {});
  agent.blocks.delete(c._id);
  agent.blocks.set('ffffffffffffffffffffffff', { ip: '192.168.56.77', appliedAt: iso(Date.now()), expiresAt: iso(Date.now() + 60_000) });
  const rec = await containment.reconcile();
  assert.deepEqual(rec, { ended: [c._id], liftedOnAgent: ['ffffffffffffffffffffffff'] });
  assert.equal((await ResponseAction.findById(c._id)).status, 'expired');
  assert.equal(agent.blocks.size, 0);
});

test('live rule runs a diagnostic through the normal path; status endpoint', async () => {
  const rule = await call('POST', '/automation/rules', {
    name: 'Ping live scanners', trigger: { event: 'incident_opened', minSeverity: 'low', sources: ['live'] },
    actions: [{ type: 'run_diagnostic', params: { test: 'ping', target: 'source' } }, { type: 'assign', params: { userId: ids.analyst } }],
  });
  assert.equal(rule.status, 201);
  await ingest('live', scan('192.168.56.40', '192.168.56.101', 5, 'live'));
  const inc = await incidentFor('192.168.56.40');
  assert.equal(inc.assignedTo?.name, 'analyst');
  await new Promise((r) => setTimeout(r, 200));
  assert.deepEqual(agent.diagnostics.at(-1), { test: 'ping', target: '192.168.56.40', options: {} });
  const runs = (await call('GET', '/automation/runs', null, 'viewer')).body.runs;
  assert.deepEqual(runs[0].results.map((x) => x.outcome), ['done', 'done']);
  assert.equal(runs[0].incident.ref, inc.ref);

  const st = (await call('GET', '/automation/status', null, 'viewer')).body;
  assert.deepEqual([st.agent.available, st.labCidrs, st.maxBlockMinutes], [true, ['192.168.56.0/24'], 240]);
  assert.equal((await call('DELETE', `/automation/rules/${rule.body.rule._id}`, null, 'analyst')).status, 403);
  assert.equal((await call('DELETE', `/automation/rules/${rule.body.rule._id}`)).status, 200);
});
