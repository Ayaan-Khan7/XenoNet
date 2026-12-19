// Stores agent batches and pushes live updates to dashboards.
import { z } from 'zod';
import { NetworkEvent } from '../models/NetworkEvent.js';
import { NetworkMetric } from '../models/NetworkMetric.js';
import { HostWindow } from '../models/HostWindow.js';
import { ProbeSample } from '../models/ProbeSample.js';
import { upsertAgentDevices, upsertTrafficHosts } from './devices.js';
import { queueAnalysis } from './detection.js';
import { emit } from '../sockets/index.js';
import { logger } from '../utils/logger.js';

// ── Validation: never trust input, even from our own agent ──
const ip = z.string().max(45).regex(/^[0-9a-fA-F.:]+$/, 'invalid IP');
const port = z.number().int().min(0).max(65535);
const iso = z.string().datetime({ offset: true });
const source = z.enum(['live', 'replay', 'simulation']);
const featureMap = z.record(z.string().max(40), z.number().finite()).refine((o) => Object.keys(o).length <= 100);

const flowSchema = z.object({
  flowId: z.string().uuid(),
  source,
  startTs: iso,
  endTs: iso,
  srcIp: ip,
  srcPort: port,
  dstIp: ip,
  dstPort: port,
  protocol: z.enum(['TCP', 'UDP', 'ICMP', 'OTHER']),
  protoNum: z.number().int().min(0).max(255),
  endReason: z.enum(['fin', 'rst', 'idle_timeout', 'active_timeout', 'shutdown', 'end_of_capture']),
  tcpState: z.enum(['established', 'closed', 'rejected', 'no_response', 'reset', 'partial']).nullable(),
  fwdPackets: z.number().int().min(0),
  bwdPackets: z.number().int().min(0),
  fwdBytes: z.number().int().min(0),
  bwdBytes: z.number().int().min(0),
  features: featureMap,
});

const hostWindowSchema = z.object({
  hostIp: ip,
  source,
  windowStart: iso,
  windowEnd: iso,
  partial: z.boolean().default(false), // agent didn't observe the whole window (start-up/shutdown)
  features: featureMap,
});

const metricSchema = z.object({
  ts: iso,
  iface: z.string().max(100),
  source: z.literal('system'),
  bytesSentPerSec: z.number().min(0),
  bytesRecvPerSec: z.number().min(0),
  packetsSentPerSec: z.number().min(0),
  packetsRecvPerSec: z.number().min(0),
  errorsIn: z.number().int().min(0),
  errorsOut: z.number().int().min(0),
  dropsIn: z.number().int().min(0),
  dropsOut: z.number().int().min(0),
  linkSpeedMbps: z.number().min(0),
});

const mac = z.string().regex(/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/, 'invalid MAC');
const deviceSchema = z.object({
  ip,
  mac: mac.nullable(),
  macRandomized: z.boolean(),
  hostname: z.string().max(255).nullable().optional(),
  method: z.enum(['self', 'arp_table']),
  arpType: z.string().max(20).optional(),
  isSelf: z.boolean(),
  isGateway: z.boolean(),
  seenAt: iso,
});

const probeSchema = z.object({
  ts: iso,
  target: ip,
  targetKind: z.enum(['gateway', 'internet']),
  reachable: z.boolean(),
  lossPercent: z.number().min(0).max(100),
  rttAvgMs: z.number().min(0).nullable(),
  rttMinMs: z.number().min(0).nullable(),
  rttMaxMs: z.number().min(0).nullable(),
  jitterMs: z.number().min(0).nullable(),
});

export const batchSchema = z.object({
  agentId: z.string().min(1).max(80),
  mode: z.enum(['live', 'replay', 'simulation']),
  sentAt: iso,
  flows: z.array(flowSchema).max(5000),
  hostWindows: z.array(hostWindowSchema).max(5000),
  interfaceMetrics: z.array(metricSchema).max(5000),
  devices: z.array(deviceSchema).max(5000).default([]),
  probes: z.array(probeSchema).max(1000).default([]),
  agentStats: z.record(z.string(), z.any()).optional(),
});

// ── Agents seen recently (in memory; they report every few seconds) ──
const agents = new Map();
export const listAgents = () =>
  [...agents.values()].map((a) => ({ ...a, online: Date.now() - new Date(a.lastSeenAt).getTime() < 30_000 }));

// insertMany with ordered:false keeps going past duplicates (a retried batch).
async function insertIgnoringDuplicates(Model, docs) {
  if (!docs.length) return { inserted: 0, duplicates: 0 };
  try {
    const res = await Model.insertMany(docs, { ordered: false, rawResult: true });
    return { inserted: res.insertedCount, duplicates: 0 };
  } catch (err) {
    const writeErrors = err.writeErrors ?? [];
    if (writeErrors.length && writeErrors.every((e) => (e.code ?? e.err?.code) === 11000)) {
      const inserted = err.result?.insertedCount ?? err.insertedDocs?.length ?? docs.length - writeErrors.length;
      return { inserted, duplicates: writeErrors.length };
    }
    throw err;
  }
}

const slimFlow = (f) => ({
  flowId: f.flowId, source: f.source, endTs: f.endTs, srcIp: f.srcIp, srcPort: f.srcPort, dstIp: f.dstIp,
  dstPort: f.dstPort, protocol: f.protocol, tcpState: f.tcpState, packets: f.fwdPackets + f.bwdPackets,
  bytes: f.fwdBytes + f.bwdBytes,
});

// Time-series collections can't have unique indexes, so skip samples we
// already stored (same agent + interface + timestamp) by checking first.
async function insertNewMetrics(agentId, metrics) {
  if (!metrics.length) return { inserted: 0, duplicates: 0 };
  const existing = await NetworkMetric.find(
    { 'meta.agentId': agentId, ts: { $in: [...new Set(metrics.map((m) => new Date(m.ts)))] } },
    { ts: 1, 'meta.iface': 1 },
  ).lean();
  const seen = new Set(existing.map((e) => `${e.meta.iface}|${e.ts.toISOString()}`));
  const fresh = metrics.filter((m) => !seen.has(`${m.iface}|${new Date(m.ts).toISOString()}`));
  if (fresh.length) {
    await NetworkMetric.insertMany(
      fresh.map(({ ts, iface, source: src, ...m }) => ({ ts, meta: { agentId, iface, source: src }, ...m })),
    );
  }
  return { inserted: fresh.length, duplicates: metrics.length - fresh.length };
}

async function insertNewProbes(agentId, probes) {
  if (!probes.length) return { inserted: 0, duplicates: 0 };
  const existing = await ProbeSample.find(
    { 'meta.agentId': agentId, ts: { $in: [...new Set(probes.map((p) => new Date(p.ts)))] } },
    { ts: 1, 'meta.target': 1 },
  ).lean();
  const seen = new Set(existing.map((e) => `${e.meta.target}|${e.ts.toISOString()}`));
  const fresh = probes.filter((p) => !seen.has(`${p.target}|${new Date(p.ts).toISOString()}`));
  if (fresh.length) {
    await ProbeSample.insertMany(
      fresh.map(({ ts, target, targetKind, ...m }) => ({ ts, meta: { agentId, target, targetKind }, ...m })),
    );
  }
  return { inserted: fresh.length, duplicates: probes.length - fresh.length };
}

export async function ingestBatch(batch) {
  const { agentId, mode } = batch;

  const [flows, windows, metrics, probes] = await Promise.all([
    insertIgnoringDuplicates(NetworkEvent, batch.flows.map((f) => ({ ...f, agentId }))),
    insertIgnoringDuplicates(HostWindow, batch.hostWindows.map((w) => ({ ...w, agentId }))),
    insertNewMetrics(agentId, batch.interfaceMetrics),
    insertNewProbes(agentId, batch.probes),
  ]);
  // Devices: sequential, because both update the same Device documents.
  const devices = await upsertAgentDevices(agentId, batch.devices);
  await upsertTrafficHosts(agentId, batch.hostWindows);

  // ML analysis runs in the background; ingestion never waits for the AI engine.
  queueAnalysis(agentId, batch.flows, batch.hostWindows.filter((w) => !w.partial));

  agents.set(agentId, { agentId, mode, lastSeenAt: new Date().toISOString(), stats: batch.agentStats ?? {} });

  // Live push to dashboards: small summaries, not the whole batch.
  if (batch.flows.length) {
    emit('monitoring:flows', {
      agentId,
      mode,
      count: batch.flows.length,
      bytes: batch.flows.reduce((s, f) => s + f.fwdBytes + f.bwdBytes, 0),
      latest: batch.flows.slice(-25).map(slimFlow),
    });
  }
  if (batch.interfaceMetrics.length) emit('monitoring:metrics', { agentId, metrics: batch.interfaceMetrics });
  if (batch.hostWindows.length) emit('monitoring:host-windows', { agentId, count: batch.hostWindows.length });
  if (batch.probes.length) emit('monitoring:probes', { agentId, probes: batch.probes });

  const result = { flows, hostWindows: windows, metrics, probes, devices };
  logger.debug({ agentId, ...result }, 'batch ingested');
  return result;
}
