// Milestone 8: AI investigation – evidence collection, storage, follow-up questions
// and running proposed diagnostics. A fake AI engine records the evidence it gets
// (the backend's job is to collect correct evidence); the real mock writer and the
// grounding check are tested in ai-engine/tests/test_llm.py.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { randomUUID } from 'node:crypto';

const seen = { investigate: [], ask: [], diagnostics: [] };
let engineDown = false;
const fake = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => {
    const body = raw ? JSON.parse(raw) : {};
    const send = (obj, status = 200) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(obj)); };
    if (req.url === '/predict/flows') {
      return send({ modelTrainedAt: 't1', results: body.flows.map((f) => ({ id: f.id, label: f.features.syn_flag_count ? 'PortScan' : 'BENIGN', confidence: 0.95, probabilities: {},
        explanation: f.features.syn_flag_count ? [{ feature: 'syn_flag_count', value: 1, typical: 0, deviation: 3 }] : [] })) });
    }
    if (req.url === '/predict/host-windows') {
      return send({ modelTrainedAt: 't1', results: body.windows.map((w) => {
        const odd = w.features.unique_dst_ports > 100;
        return { id: w.id, score: odd ? 0.8 : 0.3, threshold: 0.6, percentile: odd ? 100 : 30, isAnomaly: odd, reasons: odd ? ['beyond_baseline_range'] : [],
          beyondRange: odd ? [{ feature: 'unique_dst_ports', value: w.features.unique_dst_ports, baselineMax: 12 }] : [], explanation: [] };
      }) });
    }
    if (req.url === '/models') {
      return send({ flowClassifier: { available: true, trainedAt: 't1', labEvaluation: null }, hostBaseline: { available: true, source: 'live' } });
    }
    if (req.url === '/llm/status') return send({ provider: 'mock', implemented: true, isMock: true, description: 'Mock provider' });
    if (req.url === '/llm/investigate') {
      if (engineDown) return send({ detail: "LLM provider 'anthropic' is not implemented in this version" }, 503);
      seen.investigate.push(body.evidence);
      const inc = body.evidence.find((e) => e.kind === 'incident');
      return send({ provider: 'mock', isMock: true, validation: { passed: true, removed: 0, issues: [] }, report: {
        summary: { text: `${inc.facts.ref} summary`, evidence: [inc.id] },
        findings: [{ text: 'finding', evidence: [inc.id] }],
        hypotheses: [{ text: 'hypothesis', likelihood: 'high', evidence: [inc.id], against: [] }],
        nextSteps: [
          { kind: 'diagnostic', text: 'Ping the source', evidence: [inc.id], diagnostic: { test: 'ping', target: inc.facts.primaryIp, options: {} } },
          { kind: 'review', text: 'Ask the owner', evidence: [inc.id] },
          { kind: 'diagnostic', text: 'Bad proposal', evidence: [inc.id], diagnostic: { test: 'ping', target: 'x; rm -rf /', options: {} } },
        ],
        limitations: ['Mock'],
      } });
    }
    if (req.url === '/llm/ask') {
      seen.ask.push(body);
      return send({ provider: 'mock', isMock: true, answer: { text: `answer to: ${body.question}`, evidence: ['E1'] }, validation: { passed: true, issues: [] } });
    }
    if (req.url === '/diagnostics/run') {
      seen.diagnostics.push(body);
      return send({ status: 'pass', observed: `${body.target} answered 4/4 pings`, measurements: { sent: 4, received: 4 }, target: body.target });
    }
    send({}, 404);
  });
});
await new Promise((r) => fake.listen(0, '127.0.0.1', r));

process.env.XENONET_AI_ENGINE_URL = `http://127.0.0.1:${fake.address().port}`;
process.env.XENONET_AGENT_URL = `http://127.0.0.1:${fake.address().port}`;
process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_investigations';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');
const { env } = await import('../src/config/env.js');
const { AuditLog } = await import('../src/models/AuditLog.js');
const { Device } = await import('../src/models/Device.js');
const detection = await import('../src/services/detection.js');
const { portRanges } = await import('../src/services/investigations.js');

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
const flow = (src, dst, port, features, at, source) => ({
  flowId: randomUUID(), source, startTs: iso(at - 500), endTs: iso(at), srcIp: src, srcPort: 40000, dstIp: dst, dstPort: port,
  protocol: 'TCP', protoNum: 6, endReason: 'rst', tcpState: port <= 45 ? 'rejected' : 'established', fwdPackets: 1, bwdPackets: 1, fwdBytes: 40, bwdBytes: 40, features,
});
async function ingest(mode, over) {
  const r = await call('POST', '/ingest/batch', { agentId: 'agent-test', mode, sentAt: iso(Date.now()), flows: [], hostWindows: [], interfaceMetrics: [], ...over },
    null, { 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  await detection.idle();
}
const waitFor = async (fn, ms = 5000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { const v = await fn(); if (v) return v; await new Promise((r) => setTimeout(r, 50)); }
  throw new Error('timed out');
};

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });
  for (const role of ['analyst', 'viewer']) {
    await call('POST', '/users', { name: role, email: `${role}@xenonet.test`, password: 'Sup3rSecretPass', role });
    await call('POST', '/auth/login', { email: `${role}@xenonet.test`, password: 'Sup3rSecretPass' }, role);
  }
  // A live lab scan: 50 probes (ports 1–50; 45 rejected, 5 established) plus the scanner's host window.
  const t0 = Date.now() - 90_000;
  await Device.create({ key: 'mac:08:00:27:aa:bb:cc', ip: '192.168.56.20', mac: '08:00:27:aa:bb:cc', hostname: 'kali-lab', source: 'live', firstSeen: new Date(t0), lastSeen: new Date() });
  await ingest('live', { flows: Array.from({ length: 50 }, (_, i) => flow('192.168.56.20', '192.168.56.101', i + 1, { syn_flag_count: 1 }, t0 + i * 10, 'live')) });
  await ingest('live', { hostWindows: [{ hostIp: '192.168.56.20', source: 'live', windowStart: iso(t0 - 10_000), windowEnd: iso(t0 + 50_000), features: { unique_dst_ports: 150, failed_conn_out: 45, flows_out: 50 } }] });
  // A simulated one, to check simulation rules.
  const t1 = Date.now() - 60_000;
  await ingest('simulation', { flows: Array.from({ length: 5 }, (_, i) => flow('10.200.0.66', '10.200.0.10', i + 1, { syn_flag_count: 1 }, t1 + i, 'simulation')) });
  const items = (await call('GET', '/incidents?status=all')).body.items;
  ids.live = items.find((i) => i.source === 'live')._id;
  ids.sim = items.find((i) => i.source === 'simulation')._id;
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
  fake.close();
});

test('evidence is collected from stored data, with every figure precomputed', async () => {
  assert.equal((await call('POST', `/incidents/${ids.live}/investigations`, null, 'viewer')).status, 403, 'viewers cannot run investigations');
  const r = await call('POST', `/incidents/${ids.live}/investigations`, null, 'analyst');
  assert.equal(r.status, 201, JSON.stringify(r.body));
  ids.inv = r.body.investigation._id;
  assert.equal(r.body.investigation.isMock, true);
  assert.equal(r.body.investigation.incident.ref, 'INC-0001');

  const ev = seen.investigate.at(-1);
  assert.deepEqual(ev.map((e) => e.id), ev.map((_, i) => `E${i + 1}`), 'ids are E1, E2, … in order');
  const kinds = ev.map((e) => e.kind);
  assert.deepEqual(kinds, ['incident', 'detections', 'detections', 'traffic', 'host_windows', 'host', 'host', 'model', 'data_source']);
  const by = (kind, n = 0) => ev.filter((e) => e.kind === kind)[n].facts;
  assert.equal(by('incident').primaryIp, '192.168.56.20');
  assert.deepEqual(by('incident').targets, ['192.168.56.101']);
  assert.deepEqual(by('incident').labels, ['PortScan 50', 'Anomaly 1']);
  assert.match(by('incident').firstSeen, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC$/);
  const scan = by('detections');
  assert.equal(scan.count, 50);
  assert.equal(scan.ports, '1–50');
  assert.equal(scan.meanConfidencePct, 95);
  assert.deepEqual(scan.topSignals, ['syn flag count 1 (typical 0)']);
  assert.deepEqual(by('detections', 1).topSignals, ['unique dst ports 150 (baseline maximum 12)']);
  const t = by('traffic');
  assert.deepEqual([t.flowsOut, t.flowsIn, t.distinctDestinations, t.distinctDstPorts, t.rejected, t.established, t.failedPct, t.retained],
    [50, 0, 1, 50, 45, 5, 90, true]);
  assert.equal(by('host_windows').peakUniqueDstPorts, 150);
  assert.deepEqual([by('host').hostname, by('host').role, by('host').inInventory], ['kali-lab', 'source', true]);
  assert.deepEqual([by('host', 1).ip, by('host', 1).role, by('host', 1).inInventory], ['192.168.56.101', 'target', false]);
  assert.deepEqual([by('model').flowClassifier, by('model').flowLabTested, by('model').minConfidencePct], ['trained', false, 70]);
  assert.equal(by('data_source').source, 'live');

  const d = (await call('GET', `/incidents/${ids.live}`, null, 'viewer')).body;
  assert.ok(d.incident.events.some((e) => e.type === 'investigation' && e.message.includes('mock provider, not an AI model')));
  assert.equal(await AuditLog.countDocuments({ action: 'investigation.created', outcome: 'success' }), 1);
  const list = (await call('GET', `/incidents/${ids.live}/investigations`, null, 'viewer')).body.items;
  assert.equal(list.length, 1);
  assert.equal(list[0].findings, 1);
  const recent = (await call('GET', '/investigations', null, 'viewer')).body.items;
  assert.deepEqual([recent.length, recent[0].incident.ref, recent[0].evidence], [1, 'INC-0001', undefined]);
});

test('follow-up questions are stored with the conversation history', async () => {
  const path = `/investigations/${ids.inv}/questions`;
  assert.equal((await call('POST', path, { question: 'Why?' }, 'viewer')).status, 403);
  assert.equal((await call('POST', path, { question: '  ' }, 'analyst')).status, 400);
  assert.equal((await call('POST', path, { question: 'Which ports?' }, 'analyst')).status, 201);
  const r = await call('POST', path, { question: 'Is it reachable?' }, 'analyst');
  assert.equal(r.body.entry.answer.text, 'answer to: Is it reachable?');
  const sent = seen.ask.at(-1);
  assert.deepEqual(sent.history.map((h) => h.role), ['analyst', 'assistant']);
  assert.equal(sent.evidence.length, 9, 'questions use the stored evidence snapshot');
  const inv = (await call('GET', `/investigations/${ids.inv}`, null, 'viewer')).body.investigation;
  assert.deepEqual(inv.questions.map((q) => q.by.email), ['analyst@xenonet.test', 'analyst@xenonet.test']);
});

test('proposed diagnostics run only on request, validated, and feed the next investigation', async () => {
  const step = (n) => `/investigations/${ids.inv}/steps/${n}/run`;
  assert.equal((await call('POST', step(0), null, 'viewer')).status, 403);
  assert.equal((await call('POST', step(1), null, 'analyst')).status, 400, 'a review step has no diagnostic');
  const bad = await call('POST', step(2), null, 'analyst');
  assert.equal(bad.status, 400, 'proposals go through the same validation as typed diagnostics');
  assert.equal(seen.diagnostics.length, 0, 'nothing ran before an analyst asked');

  const r = await call('POST', step(0), null, 'analyst');
  assert.equal(r.status, 202, JSON.stringify(r.body));
  const inv = await waitFor(async () => {
    const i = (await call('GET', `/investigations/${ids.inv}`)).body.investigation;
    return i.diagnosticsRun[0]?.result?.status === 'pass' && i;
  });
  assert.deepEqual(seen.diagnostics, [{ test: 'ping', target: '192.168.56.20', options: {} }]);
  assert.equal(inv.diagnosticsRun[0].by.email, 'analyst@xenonet.test');
  assert.equal(await AuditLog.countDocuments({ action: 'diagnostic.run' }), 1);
  assert.equal(await AuditLog.countDocuments({ action: 'investigation.diagnostic' }), 1);

  // A new investigation includes the result as evidence.
  assert.equal((await call('POST', `/incidents/${ids.live}/investigations`, null, 'analyst')).status, 201);
  const diag = seen.investigate.at(-1).find((e) => e.kind === 'diagnostic');
  assert.equal(diag.facts.status, 'pass');
  assert.equal(diag.facts.observed, '192.168.56.20 answered 4/4 pings');
  assert.equal((await call('GET', `/incidents/${ids.live}/investigations`)).body.items.length, 2, 'earlier reports are kept');
});

test('simulated incidents never run diagnostics; engine failures are reported', async () => {
  const r = await call('POST', `/incidents/${ids.sim}/investigations`, null, 'analyst');
  assert.equal(r.status, 201);
  const run = await call('POST', `/investigations/${r.body.investigation._id}/steps/0/run`, null, 'analyst');
  assert.equal(run.status, 400);
  assert.match(run.body.error.message, /simulated/);
  assert.equal(seen.diagnostics.length, 1);
  assert.equal(seen.investigate.at(-1).find((e) => e.kind === 'data_source').facts.source, 'simulation');

  engineDown = true;
  const down = await call('POST', `/incidents/${ids.live}/investigations`, null, 'analyst');
  engineDown = false;
  assert.equal(down.status, 503);
  assert.match(down.body.error.message, /not implemented/);
  assert.equal(await AuditLog.countDocuments({ action: 'investigation.created', outcome: 'failure' }), 1);

  const st = (await call('GET', '/llm/status', null, 'viewer')).body;
  assert.equal(st.reachable, true);
  assert.equal(st.isMock, true);
});

test('host-anomaly-only incident: evidence covers the whole flagged window', async () => {
  // Detections from a host window are dated at its END; its flows happened during the minute before.
  const end = Date.now() - 5_000;
  await ingest('live', { flows: Array.from({ length: 30 }, (_, i) => flow('192.168.56.30', '192.168.56.101', 1000 + i, { syn_flag_count: 0 }, end - 55_000 + i * 100, 'live')) });
  await ingest('live', { hostWindows: [{ hostIp: '192.168.56.30', source: 'live', windowStart: iso(end - 60_000), windowEnd: iso(end), features: { unique_dst_ports: 130, flows_out: 30 } }] });
  const inc = (await call('GET', '/incidents?ip=192.168.56.30')).body.items[0];
  assert.ok(inc, 'incident opened');
  const r = await call('POST', `/incidents/${inc._id}/investigations`, null, 'analyst');
  assert.equal(r.status, 201);
  const ev = seen.investigate.at(-1);
  const traffic = ev.find((e) => e.kind === 'traffic');
  assert.ok(traffic, 'flows from the start of the window are found');
  assert.equal(traffic.facts.flowsOut, 30);
  assert.equal(ev.find((e) => e.kind === 'host_windows')?.facts.peakUniqueDstPorts, 130, 'the window itself is found');
});

test('portRanges collapses runs', () => {
  assert.equal(portRanges([443, 1, 2, 3, 80, 22, 23]), '1–3, 22–23, 80, 443');
  assert.equal(portRanges([]), '');
});
