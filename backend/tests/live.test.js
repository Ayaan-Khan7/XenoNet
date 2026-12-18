// Integration tests for Milestone 4: timeline, throughput and network-map APIs.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

process.env.XENONET_MONGO_URI = 'mongodb://127.0.0.1:27017/xenonet_test_live';
process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = process.env.TEST_LOG_LEVEL || 'silent';

const mongoose = (await import('mongoose')).default;
const { createApp } = await import('../src/app.js');
const { resetDatabase } = await import('./helpers.js');
const { env } = await import('../src/config/env.js');
const { bucketMs } = await import('../src/controllers/liveController.js');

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

const now = new Date();
const iso = (d) => d.toISOString();
const flow = (srcIp, dstIp, over = {}) => ({
  flowId: randomUUID(), source: 'live', startTs: iso(new Date(now - 1000)), endTs: iso(now),
  srcIp, srcPort: 50000, dstIp, dstPort: 443, protocol: 'TCP', protoNum: 6, endReason: 'fin', tcpState: 'closed',
  fwdPackets: 5, bwdPackets: 5, fwdBytes: 600, bwdBytes: 400, features: {}, ...over,
});
const dev = (ip, mac, over = {}) => ({
  ip, mac, macRandomized: false, hostname: null, method: 'arp_table', isSelf: false, isGateway: false, seenAt: iso(now), ...over,
});
const metric = (secAgo, sent, recv, iface = 'Wi-Fi') => ({
  ts: iso(new Date(Date.now() - secAgo * 1000)), iface, source: 'system', bytesSentPerSec: sent, bytesRecvPerSec: recv,
  packetsSentPerSec: 1, packetsRecvPerSec: 2, errorsIn: 0, errorsOut: 0, dropsIn: 0, dropsOut: 0, linkSpeedMbps: 300,
});

before(async () => {
  await mongoose.connect(process.env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
  await resetDatabase();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}/api`;
  await call('POST', '/auth/setup', { name: 'Admin', email: 'a@xenonet.test', password: 'Sup3rSecretPass' });

  const r = await call('POST', '/ingest/batch', {
    agentId: 'agent-test', mode: 'live', sentAt: iso(now), hostWindows: [],
    devices: [
      dev('192.168.1.10', 'aa:00:00:00:00:10', { method: 'self', isSelf: true }),
      dev('192.168.1.1', 'aa:00:00:00:00:01', { isGateway: true }),
      dev('192.168.1.20', 'aa:00:00:00:00:20'),
      dev('192.168.1.30', 'aa:00:00:00:00:30'),
    ],
    flows: [
      flow('192.168.1.10', '93.184.216.34'),
      flow('192.168.1.10', '93.184.216.35'),
      flow('192.168.1.10', '192.168.1.20', { dstPort: 445 }),
      flow('192.168.1.20', '192.168.1.10', { dstPort: 22, tcpState: 'rejected', fwdBytes: 40, bwdBytes: 40 }),
    ],
    interfaceMetrics: [metric(5, 1000, 3000), metric(5, 500, 500, 'Ethernet'), metric(3, 3000, 5000)],
  }, { 'x-xenonet-agent-key': env.XENONET_AGENT_INGEST_KEY });
  assert.equal(r.status, 200);
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.close();
});

test('bucket sizes are "nice" and give at most ~60 points', () => {
  assert.equal(bucketMs(15), 15_000);
  assert.equal(bucketMs(60), 60_000);
  assert.equal(bucketMs(24 * 60), 30 * 60_000);
});

test('timeline counts flows, bytes and failed connections, with zero-filled buckets', async () => {
  const r = await call('GET', '/monitoring/timeline?minutes=15');
  assert.equal(r.status, 200);
  assert.equal(r.body.bucketSeconds, 15);
  assert.ok(r.body.points.length >= 60 && r.body.points.length <= 62);
  const sum = (k) => r.body.points.reduce((s, p) => s + p[k], 0);
  assert.equal(sum('flows'), 4);
  assert.equal(sum('bytes'), 3080);
  assert.equal(sum('failed'), 1);
  assert.equal((await call('GET', '/monitoring/timeline?minutes=15&source=simulation')).body.points.reduce((s, p) => s + p.flows, 0), 0);
});

test('throughput averages per interface then sums interfaces; missing data stays null', async () => {
  const r = await call('GET', '/monitoring/throughput?minutes=15');
  assert.deepEqual(r.body.interfaces.sort(), ['Ethernet', 'Wi-Fi']);
  const withData = r.body.points.filter((p) => p.sentBps !== null);
  const total = withData.reduce((s, p) => s + p.sentBps, 0);
  // Wi-Fi samples (1000, 3000) are in the same or adjacent buckets; Ethernet adds 500.
  assert.ok(total === 2000 + 500 || total === 1000 + 500 + 3000, `unexpected total ${total}`);
  assert.ok(r.body.points.some((p) => p.sentBps === null), 'empty buckets are null, not 0');
});

test('map: devices are nodes, local traffic is links, everything else is "Internet"', async () => {
  const r = await call('GET', '/monitoring/map?minutes=15');
  assert.equal(r.status, 200);
  const { nodes, links, internet } = r.body;
  assert.equal(nodes[0].isSelf, true);
  assert.equal(nodes[1].isGateway, true);
  assert.equal(nodes.length, 4);
  const self = nodes.find((n) => n.ip === '192.168.1.10');
  assert.equal(self.internetPeers, 2);
  assert.equal(self.internetBytes, 2000);
  assert.equal(internet.peers, 2);
  assert.equal(links.length, 1);
  assert.deepEqual([links[0].a, links[0].b], ['192.168.1.10', '192.168.1.20']);
  assert.equal(links[0].flows, 2);
  assert.equal(links[0].failed, 1);
  const peer = nodes.find((n) => n.ip === '192.168.1.20');
  assert.equal(peer.failedOut, 1);
});

test('map limit hides the least relevant devices and reports how many', async () => {
  const r = await call('GET', '/monitoring/map?minutes=15&limit=10');
  assert.equal(r.body.hiddenDevices, 0);
  assert.equal((await call('GET', '/monitoring/map?limit=3')).status, 400); // min 10
  assert.equal((await call('GET', '/monitoring/timeline?minutes=99999')).status, 400);
});
