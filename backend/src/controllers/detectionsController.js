import { z } from 'zod';
import mongoose from 'mongoose';
import { env } from '../config/env.js';
import { Detection, SEVERITIES } from '../models/Detection.js';
import { NetworkEvent } from '../models/NetworkEvent.js';
import { HostWindow } from '../models/HostWindow.js';
import { internalRequest } from '../services/clients/internalHttp.js';
import { status as detectionStatus } from '../services/detection.js';
import { audit } from '../services/audit.js';
import { HttpError } from '../utils/httpError.js';

const ip = z.string().max(45).regex(/^[0-9a-fA-F.:]+$/);

export const listQuery = z.object({
  minutes: z.coerce.number().int().min(5).max(30 * 24 * 60).default(24 * 60),
  kind: z.enum(['flow', 'host']).optional(),
  label: z.string().max(40).regex(/^[A-Za-z]+$/).optional(),
  severity: z.enum(SEVERITIES).optional(),
  source: z.enum(['live', 'replay', 'simulation']).optional(),
  ip: ip.optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(200).default(50),
});

function filterFrom(q) {
  const f = { detectedAt: { $gte: new Date(Date.now() - q.minutes * 60_000) } };
  if (q.kind) f.kind = q.kind;
  if (q.label) f.label = q.label;
  if (q.severity) f.severity = q.severity;
  if (q.source) f.source = q.source;
  if (q.ip) f.$or = [{ srcIp: q.ip }, { dstIp: q.ip }, { hostIp: q.ip }];
  return f;
}

// GET /api/detections
export async function list(req, res) {
  const q = req.valid.query;
  const filter = filterFrom(q);
  const [items, total] = await Promise.all([
    Detection.find(filter, { probabilities: 0 }).sort({ detectedAt: -1 }).skip((q.page - 1) * q.limit).limit(q.limit).lean(),
    Detection.countDocuments(filter),
  ]);
  res.json({ items, total, page: q.page, pages: Math.max(1, Math.ceil(total / q.limit)) });
}

// GET /api/detections/summary  – counts for the stat tiles and charts
export async function summary(req, res) {
  const q = req.valid.query;
  const [agg] = await Detection.aggregate([
    { $match: filterFrom(q) },
    {
      $facet: {
        bySeverity: [{ $group: { _id: '$severity', n: { $sum: 1 } } }],
        byLabel: [{ $group: { _id: '$label', n: { $sum: 1 } } }, { $sort: { n: -1 } }],
        bySource: [{ $group: { _id: '$source', n: { $sum: 1 } } }],
        topHosts: [
          { $group: { _id: { $ifNull: ['$srcIp', '$hostIp'] }, n: { $sum: 1 }, labels: { $addToSet: '$label' } } },
          { $sort: { n: -1 } }, { $limit: 8 },
        ],
      },
    },
  ]);
  const obj = (rows) => Object.fromEntries(rows.map((r) => [r._id, r.n]));
  res.json({
    minutes: q.minutes,
    total: agg.bySeverity.reduce((s, r) => s + r.n, 0),
    bySeverity: obj(agg.bySeverity),
    byLabel: agg.byLabel.map((r) => ({ label: r._id, count: r.n })),
    bySource: obj(agg.bySource),
    topHosts: agg.topHosts.map((r) => ({ ip: r._id, count: r.n, labels: r.labels })),
  });
}

export const idParam = z.object({ id: z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id') });

// GET /api/detections/:id  – with the evidence it was based on
export async function detail(req, res) {
  const d = await Detection.findById(req.valid.params.id).lean();
  if (!d) throw new HttpError(404, 'Detection not found');
  let evidence = null;
  if (d.kind === 'flow') {
    evidence = await NetworkEvent.findOne({ flowId: d.refId }).lean();
  } else {
    const [agentId, hostIp] = d.refId.split('|');
    evidence = await HostWindow.findOne({ agentId, hostIp, windowStart: d.windowStart }).lean();
  }
  res.json({ detection: d, evidence });
}

// GET /api/ml/status – what the AI engine has loaded + background analysis status
export async function mlStatus(_req, res) {
  let models = null;
  let engineError = null;
  try {
    ({ data: models } = await internalRequest(env.XENONET_AI_ENGINE_URL, '/models', { timeoutMs: 5000 }));
  } catch (err) {
    engineError = err.cause?.code === 'ECONNREFUSED' ? 'AI engine is not running' : err.message;
  }
  res.json({ models, engineError, analysis: detectionStatus });
}

export const baselineBody = z.object({
  source: z.enum(['live', 'replay', 'simulation']),
  hours: z.number().int().min(1).max(30 * 24).default(24),
  percentile: z.number().min(90).max(99.99).default(99.5),
});

// POST /api/ml/baseline  (admin) – train the Isolation Forest on stored host windows
export async function trainBaseline(req, res) {
  const { source, hours, percentile } = req.valid.body;
  const since = new Date(Date.now() - hours * 3600_000);
  const windows = await HostWindow.find({ source, partial: { $ne: true }, windowStart: { $gte: since } }, { _id: 0, agentId: 1, hostIp: 1, windowStart: 1, windowEnd: 1, features: 1 })
    .sort({ windowStart: 1 }).limit(200_000).lean();
  if (windows.length < 100) {
    throw new HttpError(400, `Only ${windows.length} ${source} complete host windows in the last ${hours} h; at least 100 are needed. Let the agent run longer.`);
  }
  const period = { start: windows[0].windowStart, end: windows.at(-1).windowEnd };
  let data;
  try {
    ({ data } = await internalRequest(env.XENONET_AI_ENGINE_URL, '/models/host-baseline/train', {
      method: 'POST',
      timeoutMs: 180_000,
      body: {
        windows: windows.map((w, i) => ({ id: String(i), hostIp: w.hostIp, features: w.features })),
        source, percentile,
        periodStart: period.start.toISOString(), periodEnd: period.end.toISOString(),
        requestedBy: req.user.email,
      },
    }));
  } catch (err) {
    await audit(req, 'ml.baseline.train', { outcome: 'failure', details: { source, hours, reason: err.message } });
    throw new HttpError(err.status === 400 ? 400 : 502, `Baseline training failed: ${err.message}`);
  }
  await audit(req, 'ml.baseline.train', { details: { source, hours, windows: windows.length, percentile } });
  res.json({ model: data.model });
}
