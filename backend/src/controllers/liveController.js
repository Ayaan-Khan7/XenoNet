// Time-series and topology APIs for the Live Monitoring page and Network Map.
// Every series is bucketed server-side to ~60 points, so a 24-hour window is
// as cheap to draw as a 15-minute one.
import { z } from 'zod';
import { NetworkEvent } from '../models/NetworkEvent.js';
import { NetworkMetric } from '../models/NetworkMetric.js';
import { Device } from '../models/Device.js';

const FAILED_STATES = ['rejected', 'no_response', 'reset'];
const TARGET_POINTS = 60;

export const rangeQuery = z.object({
  minutes: z.coerce.number().int().min(5).max(24 * 60).default(15),
  source: z.enum(['live', 'replay', 'simulation']).optional(),
});

// Bucket size: at least 10 s, rounded to a "nice" value so axis ticks are clean.
const NICE_MS = [10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600].map((s) => s * 1000);
export function bucketMs(minutes) {
  const raw = (minutes * 60_000) / TARGET_POINTS;
  return NICE_MS.find((b) => b >= raw) ?? NICE_MS.at(-1);
}
const bucketExpr = (field, ms) => ({
  $toDate: { $subtract: [{ $toLong: field }, { $mod: [{ $toLong: field }, ms] }] },
});

// Fill empty buckets with zeros so gaps read as "no traffic", not as a straight line.
function fillBuckets(rows, since, ms, empty) {
  const byT = new Map(rows.map((r) => [new Date(r.t).getTime(), r]));
  const out = [];
  const start = Math.floor(since.getTime() / ms) * ms;
  for (let t = start; t <= Date.now(); t += ms) out.push(byT.get(t) ?? { t: new Date(t), ...empty });
  return out;
}

// GET /api/monitoring/timeline?minutes=60  – flows, bytes and failed connections per bucket
// (by time of arrival at the backend, the same clock the summary uses).
export async function timeline(req, res) {
  const { minutes, source } = req.valid.query;
  const since = new Date(Date.now() - minutes * 60_000);
  const ms = bucketMs(minutes);
  const rows = await NetworkEvent.aggregate([
    { $match: { ingestedAt: { $gte: since }, ...(source ? { source } : {}) } },
    {
      $group: {
        _id: bucketExpr('$ingestedAt', ms),
        flows: { $sum: 1 },
        bytes: { $sum: { $add: ['$fwdBytes', '$bwdBytes'] } },
        failed: { $sum: { $cond: [{ $in: ['$tcpState', FAILED_STATES] }, 1, 0] } },
      },
    },
    { $project: { _id: 0, t: '$_id', flows: 1, bytes: 1, failed: 1 } },
  ]);
  res.json({ minutes, bucketSeconds: ms / 1000, points: fillBuckets(rows, since, ms, { flows: 0, bytes: 0, failed: 0 }) });
}

// GET /api/monitoring/throughput?minutes=60  – interface rates (psutil, always real)
// Average per interface within a bucket, then summed across interfaces.
export async function throughput(req, res) {
  const { minutes } = req.valid.query;
  const since = new Date(Date.now() - minutes * 60_000);
  const ms = bucketMs(minutes);
  const rows = await NetworkMetric.aggregate([
    { $match: { ts: { $gte: since } } },
    {
      $group: {
        _id: { t: bucketExpr('$ts', ms), iface: '$meta.iface' },
        sent: { $avg: '$bytesSentPerSec' },
        recv: { $avg: '$bytesRecvPerSec' },
        pktSent: { $avg: '$packetsSentPerSec' },
        pktRecv: { $avg: '$packetsRecvPerSec' },
        errors: { $max: { $add: ['$errorsIn', '$errorsOut', '$dropsIn', '$dropsOut'] } },
      },
    },
    {
      $group: {
        _id: '$_id.t',
        sentBps: { $sum: '$sent' },
        recvBps: { $sum: '$recv' },
        pktSentPs: { $sum: '$pktSent' },
        pktRecvPs: { $sum: '$pktRecv' },
        ifaces: { $addToSet: '$_id.iface' },
      },
    },
    { $project: { _id: 0, t: '$_id', sentBps: 1, recvBps: 1, pktSentPs: 1, pktRecvPs: 1, ifaces: 1 } },
  ]);
  const round = (r) => ({ ...r, sentBps: Math.round(r.sentBps), recvBps: Math.round(r.recvBps),
    pktSentPs: Math.round(r.pktSentPs * 10) / 10, pktRecvPs: Math.round(r.pktRecvPs * 10) / 10 });
  // Missing samples stay null (agent not running) – the chart shows a gap, not a fake zero.
  const filled = fillBuckets(rows.map(round), since, ms, { sentBps: null, recvBps: null, pktSentPs: null, pktRecvPs: null });
  res.json({
    minutes,
    bucketSeconds: ms / 1000,
    interfaces: [...new Set(rows.flatMap((r) => r.ifaces))],
    points: filled.map(({ ifaces, ...p }) => p),
  });
}

export const mapQuery = rangeQuery.extend({ limit: z.coerce.number().int().min(10).max(200).default(48) });

// GET /api/monitoring/map?minutes=15&limit=48
// Nodes = known devices (this machine, gateway, devices with traffic first);
// links = traffic between them; everything not in the inventory is "Internet".
export async function map(req, res) {
  const { minutes, source, limit } = req.valid.query;
  const since = new Date(Date.now() - minutes * 60_000);
  const [pairs, devices] = await Promise.all([
    NetworkEvent.aggregate([
      { $match: { ingestedAt: { $gte: since }, ...(source ? { source } : {}) } },
      {
        $group: {
          _id: { s: '$srcIp', d: '$dstIp' },
          bytes: { $sum: { $add: ['$fwdBytes', '$bwdBytes'] } },
          flows: { $sum: 1 },
          failed: { $sum: { $cond: [{ $in: ['$tcpState', FAILED_STATES] }, 1, 0] } },
          ports: { $addToSet: '$dstPort' },
        },
      },
      { $sort: { bytes: -1 } },
      { $limit: 20_000 },
    ]),
    Device.find(source ? { source } : {}, { history: 0, methods: 0 }).sort({ lastSeen: -1 }).limit(5000).lean(),
  ]);

  const byIp = new Map(devices.map((d) => [d.ip, d]));
  const stats = new Map(); // ip -> traffic stats
  const stat = (ip) => {
    if (!stats.has(ip)) stats.set(ip, { bytes: 0, flows: 0, failedOut: 0, extBytes: 0, extPeers: new Set(), dstPorts: new Set() });
    return stats.get(ip);
  };
  const links = new Map();
  const internet = { bytes: 0, flows: 0, peers: new Set() };

  for (const p of pairs) {
    const { s, d } = p._id;
    const sLocal = byIp.has(s);
    const dLocal = byIp.has(d);
    if (sLocal) {
      const st = stat(s);
      st.bytes += p.bytes; st.flows += p.flows; st.failedOut += p.failed;
      p.ports.forEach((x) => st.dstPorts.size < 1000 && st.dstPorts.add(x));
    }
    if (dLocal) {
      const st = stat(d);
      st.bytes += p.bytes; st.flows += p.flows;
    }
    if (sLocal && dLocal) {
      const key = [s, d].sort().join('|');
      const l = links.get(key) ?? { a: key.split('|')[0], b: key.split('|')[1], bytes: 0, flows: 0, failed: 0 };
      l.bytes += p.bytes; l.flows += p.flows; l.failed += p.failed;
      links.set(key, l);
    } else if (sLocal || dLocal) {
      const local = sLocal ? s : d;
      const remote = sLocal ? d : s;
      const st = stat(local);
      st.extBytes += p.bytes;
      st.extPeers.add(remote);
      internet.bytes += p.bytes; internet.flows += p.flows; internet.peers.add(remote);
    }
  }

  // Choose which devices to draw: self & gateway, then by traffic, then most recently seen.
  const ranked = [...devices].sort((x, y) =>
    (y.isSelf - x.isSelf) || (y.isGateway - x.isGateway)
    || ((stats.get(y.ip)?.bytes ?? 0) - (stats.get(x.ip)?.bytes ?? 0))
    || (new Date(y.lastSeen) - new Date(x.lastSeen)));
  const shown = ranked.slice(0, limit);
  const shownIps = new Set(shown.map((d) => d.ip));

  res.json({
    minutes,
    nodes: shown.map((d) => {
      const st = stats.get(d.ip);
      return {
        id: d._id, ip: d.ip, mac: d.mac, name: d.label || d.hostname || null, status: d.status, source: d.source,
        isSelf: d.isSelf, isGateway: d.isGateway, macRandomized: d.macRandomized, lastSeen: d.lastSeen,
        bytes: st?.bytes ?? 0, flows: st?.flows ?? 0, failedOut: st?.failedOut ?? 0,
        uniqueDstPorts: st?.dstPorts.size ?? 0, internetBytes: st?.extBytes ?? 0, internetPeers: st?.extPeers.size ?? 0,
      };
    }),
    links: [...links.values()].filter((l) => shownIps.has(l.a) && shownIps.has(l.b)),
    internet: { bytes: internet.bytes, flows: internet.flows, peers: internet.peers.size },
    hiddenDevices: Math.max(0, devices.length - shown.length),
    totalDevices: devices.length,
  });
}
