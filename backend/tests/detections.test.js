// Integration tests for Milestone 5: ML detections pipeline (backend side).
// A fake AI engine returns fixed predictions, so these tests check the plumbing,
// not model quality (that is tested in ai-engine/tests).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { randomUUID } from 'node:crypto';

let engineMode = 'ok'; // ok | not_trained
const engineCalls = [];
const fakeEngine = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => {
    const body = raw ? JSON.parse(raw) : {};
    engineCalls.push({ path: req.url, body });
    res.setHeader('content-type', 'application/json');
    if (engineMode === 'not_trained' && req.url.startsWith('/predict')) {
      res.statusCode = 409;
      return res.end(JSON.stringify({ detail: 'flow classifier not trained yet' }));
    }
    if (req.url === '/predict/flows') {
      return res.end(JSON.stringify({
        modelTrainedAt: '2026-12-18T10:00:00+00:00',
        results: body.flows.map((f) => (f.features.syn_flag_count === 1
          ? { id: f.id, label: 'PortScan', confidence: f.features.rst_flag_count === 1 ? 0.97 : 0.6,
              probabilities: { PortScan: 0.97 }, explanation: [{ feature: 'syn_flag_count', value: 1, typical: 0, deviation: 10 }] }
          : { id: f.id, label: 'BENIGN', confidence: 0.99, probabilities: {}, explanation: [] })),
      }));
    }
    if (req.url === '/predict/host-windows') {
      return res.end(JSON.stringify({
        results: body.windows.map((w) => ({
          id: w.id, score: w.features.unique_dst_ports > 100 ? 0.8 : 0.4, threshold: 0.6,
          percentile: w.features.unique_dst_ports > 100 ? 100 : 40, isAnomaly: w.features.unique_dst_ports > 100,
          reasons: w.features.unique_dst_ports > 100 ? ['isolation_forest', 'beyond_baseline_range'] : [],
          beyondRange: w.features.unique_dst_ports > 100 ? [{ feature: 'unique_dst_ports', value: 200, baselineMax: 4 }] : [],
          explanation: w.features.unique_dst_ports > 100 ? [{ feature: 'unique_dst_ports', value: 200, typical: 2, deviation: 99 }] : [],
        })),
      }));
    }
    if (req.url === '/models/host-baseline/train') {
      return res.end(JSON.stringify({ model: { model: 'host_iforest', windows: body.windows.length, source: body.source } }));
    }
    if (req.url === '/models') return res.end(JSON.stringify({ flowClassifier: { available: true }, hostBaseline: { available: false } }));
    res.statusCode = 404;
    res.end('{}');
  });
});
await new Promise((r) => fakeEngine.listen(0, '127.0.0.1', r));

process.env.XENONET_AI_ENGINE_URL = `http://127.0.0.1:${fakeEngine.address().port}`;
process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_detections';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');
const { env } = await import('../src/config/env.js');
const { Detection } = await import('../src/models/Detection.js');
const { AuditLog } = await import('../src/models/AuditLog.js');
const detection = await import('../src/services/detection.js');

let server;
let base;
const jars = { admin: '', analyst: '' };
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
const flow = (over = {}) => ({
  flowId: randomUUID(), source: 'simulation', startTs: iso(new Date(now - 1000)), endTs: iso(now),
  srcIp: '10.200.0.66', srcPort: 40000, dstIp: '10.200.0.10', dstPort: 22, protocol: 'TCP', protoNum: 6,
  endReason: 'rst', tcpState: 'rejected', fwdPackets: 1, bwdPackets: 1, fwdBytes: 40, bwdBytes: 40,
  features: { syn_flag_count: 1, rst_flag_count: 1 }, ...over,
});
const window = (hostIp, minutesAgo, ports) => ({
  hostIp, source: 'simulation', windowStart: iso(new Date(now - (minutesAgo + 1) * 60_000)),
  windowEnd: iso(new Date(now - minutesAgo * 60_000)), features: { unique_dst_ports: ports, flows_out: ports },
});
const ingest = (over) => call('POST', '/ingest/batch', {
  agentId: 'agent-test', mode: 'simulation', sentAt: iso(now), flows: [], hostWindows: [], interfaceMetrics: [], ...over,
}, null, { 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });
  await call('POST', '/users', { name: 'Ana', email: 'n@xenonet.test', password: 'Sup3rSecretPass', role: 'analyst' });
  await call('POST', '/auth/login', { email: 'n@xenonet.test', password: 'Sup3rSecretPass' }, 'analyst');
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
  fakeEngine.close();
});

test('severity rules are fixed and explainable', () => {
  assert.equal(detection.flowSeverity('PortScan', 0.95), 'medium');
  assert.equal(detection.flowSeverity('DDoS', 0.95), 'high');
  assert.equal(detection.flowSeverity('DDoS', 0.75), 'medium'); // lower confidence → one step down
  assert.equal(detection.flowSeverity('Heartbleed', 0.9), 'critical');
  const iso = ['isolation_forest'];
  assert.equal(detection.hostSeverity({ percentile: 99.6, score: 0.61, threshold: 0.6, reasons: iso }), 'low');
  assert.equal(detection.hostSeverity({ percentile: 99.95, score: 0.7, threshold: 0.6, reasons: iso }), 'medium');
  const beyond = [{ feature: 'failed_conn_out', value: 198, baselineMax: 0 }];
  assert.equal(detection.hostSeverity({ percentile: 99, score: 0.5, threshold: 0.6, reasons: ['beyond_baseline_range'], beyondRange: beyond }), 'medium');
  assert.equal(detection.hostSeverity({ percentile: 100, score: 0.8, threshold: 0.6, reasons: [...iso, 'beyond_baseline_range'], beyondRange: beyond }), 'high');
});

test('ingested flows and windows are analysed in the background and stored as detections', async () => {
  const scan = [flow(), flow({ dstPort: 23 }), flow({ features: { syn_flag_count: 1, rst_flag_count: 0 } })]; // last: conf 0.6 < 0.7
  const benign = flow({ srcIp: '10.200.0.11', tcpState: 'closed', features: { syn_flag_count: 0 } });
  const r = await ingest({ flows: [...scan, benign], hostWindows: [window('10.200.0.66', 1, 200), window('10.200.0.11', 1, 2)] });
  assert.equal(r.status, 200, 'ingestion answers without waiting for the AI engine');
  await detection.idle();

  const list = (await call('GET', '/detections')).body;
  assert.equal(list.total, 3, '2 confident PortScan flows + 1 host anomaly; benign & low-confidence skipped');
  const flowDet = list.items.find((d) => d.kind === 'flow');
  assert.equal(flowDet.label, 'PortScan');
  assert.equal(flowDet.severity, 'medium');
  assert.equal(flowDet.source, 'simulation', 'data source label travels with the detection');
  assert.equal(flowDet.explanation[0].feature, 'syn_flag_count');
  assert.equal(flowDet.modelTrainedAt, '2026-12-18T10:00:00+00:00', 'model version recorded');
  const hostDet = list.items.find((d) => d.kind === 'host');
  assert.equal(hostDet.hostIp, '10.200.0.66');
  assert.equal(hostDet.percentile, 100);
  assert.equal(hostDet.severity, 'high');
  assert.deepEqual(hostDet.reasons, ['isolation_forest', 'beyond_baseline_range']);
});

test('partial host windows (agent start-up/shutdown) are stored but not analysed', async () => {
  const before = engineCalls.filter((c) => c.path === '/predict/host-windows').length;
  const w = { ...window('10.200.0.77', 30, 300), partial: true };
  assert.equal((await ingest({ hostWindows: [w] })).status, 200);
  await detection.idle();
  assert.equal(engineCalls.filter((c) => c.path === '/predict/host-windows').length, before);
  assert.equal(await Detection.countDocuments({ hostIp: '10.200.0.77' }), 0);
});

test('re-sent batches do not create duplicate detections', async () => {
  const f = flow();
  await ingest({ flows: [f] });
  await ingest({ flows: [f] });
  await detection.idle();
  assert.equal(await Detection.countDocuments({ refId: f.flowId }), 1);
});

test('detail returns the evidence the model used', async () => {
  const items = (await call('GET', '/detections?kind=host')).body.items;
  const d = (await call('GET', `/detections/${items[0]._id}`)).body;
  assert.equal(d.evidence.hostIp, '10.200.0.66');
  assert.equal(d.evidence.features.unique_dst_ports, 200);
  const fl = (await call('GET', '/detections?kind=flow&limit=1')).body.items[0];
  const fd = (await call('GET', `/detections/${fl._id}`)).body;
  assert.equal(fd.evidence.flowId, fl.refId);
});

test('summary and filters', async () => {
  const s = (await call('GET', '/detections/summary')).body;
  assert.equal(s.total, 4);
  assert.deepEqual(s.byLabel.map((l) => l.label).sort(), ['Anomaly', 'PortScan']);
  assert.equal(s.topHosts[0].ip, '10.200.0.66');
  assert.equal((await call('GET', '/detections?source=live')).body.total, 0);
  assert.equal((await call('GET', '/detections?ip=10.200.0.66&kind=flow')).body.total, 3);
  assert.equal((await call('GET', '/detections?label=Port$can')).status, 400);
});

test('untrained model: status says so, ingestion unaffected', async () => {
  engineMode = 'not_trained';
  try {
    const r = await ingest({ flows: [flow()] });
    assert.equal(r.status, 200);
    await detection.idle();
    const st = (await call('GET', '/ml/status')).body;
    assert.equal(st.analysis.flowModel.state, 'not_trained');
  } finally {
    engineMode = 'ok';
  }
});

test('AI engine down: status shows it, ingestion still works', async () => {
  const saved = env.XENONET_AI_ENGINE_URL;
  env.XENONET_AI_ENGINE_URL = 'http://127.0.0.1:8199';
  try {
    assert.equal((await ingest({ flows: [flow()] })).status, 200);
    await detection.idle();
    assert.equal(detection.status.flowModel.state, 'error');
    assert.match(detection.status.flowModel.reason, /not running/);
    assert.equal((await call('GET', '/ml/status')).body.engineError, 'AI engine is not running');
  } finally {
    env.XENONET_AI_ENGINE_URL = saved;
  }
});

test('baseline training: admin only, needs ≥ 100 windows, audited', async () => {
  assert.equal((await call('POST', '/ml/baseline', { source: 'simulation' }, 'analyst')).status, 403);
  const few = await call('POST', '/ml/baseline', { source: 'simulation', hours: 1 });
  assert.equal(few.status, 400);
  assert.match(few.body.error.message, /at least 100/);

  await ingest({ hostWindows: Array.from({ length: 120 }, (_, i) => window(`10.200.0.${(i % 5) + 10}`, i + 2, 2)) });
  const ok = await call('POST', '/ml/baseline', { source: 'simulation', hours: 3 });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  const sent = engineCalls.findLast((c) => c.path === '/models/host-baseline/train').body;
  assert.equal(sent.source, 'simulation');
  assert.equal(sent.requestedBy, 'a@xenonet.test');
  assert.ok(sent.windows.length >= 100);
  assert.ok(await AuditLog.findOne({ action: 'ml.baseline.train', outcome: 'success' }));
});
