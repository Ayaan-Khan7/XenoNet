// Integration tests for Milestone 2: agent ingestion + monitoring read APIs.
// Uses a separate database (xenonet_test_ingest), wiped before and after.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_ingest';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { env } = await import('../src/config/env.js');
const { NetworkMetric } = await import('../src/models/NetworkMetric.js');

let server;
let base;
let cookie = '';

async function call(method, path, body, headers = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const set = res.headers.get('set-cookie');
  if (set) cookie = set.split(';')[0];
  return { status: res.status, body: await res.json() };
}
const agentHeaders = () => ({ 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });

const now = new Date();
const flow = (over = {}) => ({
  flowId: randomUUID(),
  source: 'simulation',
  startTs: new Date(now - 2000).toISOString(),
  endTs: now.toISOString(),
  srcIp: '10.200.0.66',
  srcPort: 51515,
  dstIp: '10.200.0.10',
  dstPort: 23,
  protocol: 'TCP',
  protoNum: 6,
  endReason: 'rst',
  tcpState: 'rejected',
  fwdPackets: 1,
  bwdPackets: 1,
  fwdBytes: 40,
  bwdBytes: 40,
  features: { destination_port: 23, flow_duration: 400, syn_flag_count: 1, rst_flag_count: 1 },
  ...over,
});
const batch = (over = {}) => ({
  agentId: 'agent-test',
  mode: 'simulation',
  sentAt: now.toISOString(),
  flows: [flow(), flow({ dstPort: 22, tcpState: 'reset' }), flow({ protocol: 'UDP', protoNum: 17, dstPort: 53, tcpState: null, srcIp: '10.200.0.11' })],
  hostWindows: [{
    hostIp: '10.200.0.66', source: 'simulation', windowStart: new Date(now - 60000).toISOString(), windowEnd: now.toISOString(),
    features: { flows_out: 2, unique_dst_ports: 2, failed_conn_out: 1 },
  }],
  interfaceMetrics: [{
    ts: now.toISOString(), iface: 'Wi-Fi', source: 'system', bytesSentPerSec: 1200, bytesRecvPerSec: 54000,
    packetsSentPerSec: 10, packetsRecvPerSec: 40, errorsIn: 0, errorsOut: 0, dropsIn: 0, dropsOut: 0, linkSpeedMbps: 300,
  }],
  agentStats: { packetsSeen: 10 },
  ...over,
});

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await mongoose.connection.dropDatabase();
  await NetworkMetric.createCollection(); // time-series collection must exist before inserts
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
});

test('ingest rejects a missing or wrong agent key', async () => {
  assert.equal((await call('POST', '/ingest/batch', batch())).status, 401);
  assert.equal((await call('POST', '/ingest/batch', batch(), { 'x-xenonet-agent-key': 'nope' })).status, 401);
});

test('ingest rejects malformed flows', async () => {
  const bad = batch({ flows: [flow({ srcIp: 'not-an-ip; rm -rf' })] });
  const r = await call('POST', '/ingest/batch', bad, agentHeaders());
  assert.equal(r.status, 400);
  assert.match(r.body.error.details[0].field, /flows\.0\.srcIp/);
});

let firstBatch;
test('ingest stores flows, host windows and metrics', async () => {
  firstBatch = batch();
  const r = await call('POST', '/ingest/batch', firstBatch, agentHeaders());
  assert.equal(r.status, 200);
  assert.equal(r.body.flows.inserted, 3);
  assert.equal(r.body.hostWindows.inserted, 1);
  assert.equal(r.body.metrics.inserted, 1);
});

test('re-sending the same batch is idempotent (no duplicate flows)', async () => {
  const r = await call('POST', '/ingest/batch', firstBatch, agentHeaders());
  assert.equal(r.status, 200);
  assert.equal(r.body.flows.inserted, 0);
  assert.equal(r.body.flows.duplicates, 3);
  assert.equal(r.body.hostWindows.inserted, 0);
  assert.equal(r.body.metrics.inserted, 0);
  assert.equal(r.body.metrics.duplicates, 1);
});

test('monitoring APIs require sign-in', async () => {
  const saved = cookie;
  cookie = '';
  assert.equal((await call('GET', '/monitoring/summary')).status, 401);
  cookie = saved;
});

test('summary aggregates the stored flows', async () => {
  const r = await call('GET', '/monitoring/summary?minutes=5');
  assert.equal(r.status, 200);
  assert.equal(r.body.totals.flows, 3);
  assert.equal(r.body.totals.bytes, 240);
  assert.equal(r.body.totals.uniqueSources, 2);
  assert.deepEqual(r.body.protocols.map((p) => p.protocol).sort(), ['TCP', 'UDP']);
  assert.equal(r.body.agents[0].agentId, 'agent-test');
  assert.equal(r.body.agents[0].online, true);
});

test('flow list filters by IP and state; detail includes features', async () => {
  const r = await call('GET', '/monitoring/flows?ip=10.200.0.66&tcpState=rejected');
  assert.equal(r.body.total, 1);
  assert.equal(r.body.items[0].features, undefined, 'list omits feature vectors');
  const d = await call('GET', `/monitoring/flows/${r.body.items[0].flowId}`);
  assert.equal(d.body.flow.features.syn_flag_count, 1);
});

test('metrics and host windows are queryable', async () => {
  const m = await call('GET', '/monitoring/metrics?minutes=5');
  assert.equal(m.body.items.length, 1);
  assert.equal(m.body.items[0].iface, 'Wi-Fi');
  const w = await call('GET', '/monitoring/host-windows?hostIp=10.200.0.66');
  assert.equal(w.body.items[0].features.unique_dst_ports, 2);
});
