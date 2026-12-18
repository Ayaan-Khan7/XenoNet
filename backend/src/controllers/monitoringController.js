// Read APIs for monitoring data (used by the dashboard).
import { z } from 'zod';
import { NetworkEvent } from '../models/NetworkEvent.js';
import { NetworkMetric } from '../models/NetworkMetric.js';
import { HostWindow } from '../models/HostWindow.js';
import { ingestBatch, listAgents } from '../services/ingestion.js';

const ipFilter = z.string().max(45).regex(/^[0-9a-fA-F.:]+$/).optional();
const sourceFilter = z.enum(['live', 'replay', 'simulation']).optional();

// POST /api/ingest/batch  (agent → backend)
export async function ingest(req, res) {
  const result = await ingestBatch(req.valid.body);
  res.json({ ok: true, ...result });
}

// GET /api/monitoring/agents
export function agents(_req, res) {
  res.json({ agents: listAgents() });
}

export const flowsQuery = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  ip: ipFilter, // matches source OR destination
  port: z.coerce.number().int().min(0).max(65535).optional(),
  protocol: z.enum(['TCP', 'UDP', 'ICMP', 'OTHER']).optional(),
  tcpState: z.enum(['established', 'closed', 'rejected', 'no_response', 'reset', 'partial']).optional(),
  source: sourceFilter,
});

// GET /api/monitoring/flows
export async function flows(req, res) {
  const { page, limit, ip, port, protocol, tcpState, source } = req.valid.query;
  const filter = {};
  if (ip) filter.$or = [{ srcIp: ip }, { dstIp: ip }];
  if (port !== undefined) filter.dstPort = port;
  if (protocol) filter.protocol = protocol;
  if (tcpState) filter.tcpState = tcpState;
  if (source) filter.source = source;

  const [items, total] = await Promise.all([
    NetworkEvent.find(filter, { features: 0 }).sort({ endTs: -1 }).skip((page - 1) * limit).limit(limit).lean(),
    NetworkEvent.countDocuments(filter),
  ]);
  res.json({ items, total, page, pages: Math.max(1, Math.ceil(total / limit)) });
}

// GET /api/monitoring/flows/:flowId  (includes the full feature vector)
export async function flowDetail(req, res) {
  const flow = await NetworkEvent.findOne({ flowId: req.params.flowId }).lean();
  if (!flow) return res.status(404).json({ error: { message: 'Flow not found' } });
  res.json({ flow });
}

export const windowQuery = z.object({
  minutes: z.coerce.number().int().min(1).max(24 * 60).default(15),
  source: sourceFilter,
});

// GET /api/monitoring/summary?minutes=15
// Everything the overview needs in one aggregation round-trip.
export async function summary(req, res) {
  const { minutes, source } = req.valid.query;
  const since = new Date(Date.now() - minutes * 60_000);
  const match = { ingestedAt: { $gte: since }, ...(source ? { source } : {}) };

  const [agg] = await NetworkEvent.aggregate([
    { $match: match },
    {
      $facet: {
        totals: [
          {
            $group: {
              _id: null,
              flows: { $sum: 1 },
              packets: { $sum: { $add: ['$fwdPackets', '$bwdPackets'] } },
              bytes: { $sum: { $add: ['$fwdBytes', '$bwdBytes'] } },
              hosts: { $addToSet: '$srcIp' },
            },
          },
          { $project: { _id: 0, flows: 1, packets: 1, bytes: 1, uniqueSources: { $size: '$hosts' } } },
        ],
        protocols: [{ $group: { _id: '$protocol', flows: { $sum: 1 }, bytes: { $sum: { $add: ['$fwdBytes', '$bwdBytes'] } } } }, { $sort: { flows: -1 } }],
        tcpStates: [{ $match: { protocol: 'TCP' } }, { $group: { _id: '$tcpState', flows: { $sum: 1 } } }, { $sort: { flows: -1 } }],
        topTalkers: [
          { $group: { _id: '$srcIp', bytes: { $sum: { $add: ['$fwdBytes', '$bwdBytes'] } }, flows: { $sum: 1 } } },
          { $sort: { bytes: -1 } },
          { $limit: 8 },
        ],
        topPorts: [{ $group: { _id: '$dstPort', flows: { $sum: 1 } } }, { $sort: { flows: -1 } }, { $limit: 8 }],
        sources: [{ $group: { _id: '$source', flows: { $sum: 1 } } }],
      },
    },
  ]);

  const rename = (rows, key) => rows.map(({ _id, ...r }) => ({ [key]: _id, ...r }));
  res.json({
    minutes,
    since,
    totals: agg.totals[0] ?? { flows: 0, packets: 0, bytes: 0, uniqueSources: 0 },
    protocols: rename(agg.protocols, 'protocol'),
    tcpStates: rename(agg.tcpStates, 'state'),
    topTalkers: rename(agg.topTalkers, 'ip'),
    topPorts: rename(agg.topPorts, 'port'),
    sources: rename(agg.sources, 'source'),
    agents: listAgents(),
  });
}

// GET /api/monitoring/metrics?minutes=15
export async function metrics(req, res) {
  const { minutes } = req.valid.query;
  const since = new Date(Date.now() - minutes * 60_000);
  const items = await NetworkMetric.find({ ts: { $gte: since } }).sort({ ts: 1 }).limit(10_000).lean();
  res.json({ items: items.map(({ _id, meta, ...m }) => ({ ...m, ...meta })) });
}

export const hostWindowQuery = windowQuery.extend({ hostIp: ipFilter });

// GET /api/monitoring/host-windows?hostIp=&minutes=
export async function hostWindows(req, res) {
  const { minutes, hostIp, source } = req.valid.query;
  // ingestedAt (not windowEnd) so replayed captures with old timestamps still show up.
  const filter = { ingestedAt: { $gte: new Date(Date.now() - minutes * 60_000) } };
  if (hostIp) filter.hostIp = hostIp;
  if (source) filter.source = source;
  const items = await HostWindow.find(filter).sort({ windowStart: -1 }).limit(1000).lean();
  res.json({ items });
}
