import { z } from 'zod';
import mongoose from 'mongoose';
import { DiagnosticResult, DIAGNOSTIC_TESTS } from '../models/DiagnosticResult.js';
import { ProbeSample } from '../models/ProbeSample.js';
import { startDiagnostic } from '../services/diagnostics.js';
import { HttpError } from '../utils/httpError.js';

// Same rules as the agent (defence in depth): IP address or RFC-1123 hostname, or an http(s) URL.
const HOST = /^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$/;
const IP = /^[0-9a-fA-F.:]{2,45}$/;
const URL_RX = /^https?:\/\/[^\s/:?#]+(:\d{1,5})?([/?#]\S*)?$/;

export const runBody = z
  .object({
    test: z.enum(DIAGNOSTIC_TESTS),
    target: z.string().trim().max(300).default(''),
    options: z
      .object({
        count: z.number().int().min(1).max(20).optional(),
        timeoutMs: z.number().int().min(200).max(5000).optional(),
        maxHops: z.number().int().min(1).max(30).optional(),
        record: z.enum(['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME']).optional(),
        compare: z.boolean().optional(),
        port: z.number().int().min(1).max(65535).optional(),
      })
      .strict()
      .default({}),
  })
  .superRefine((v, ctx) => {
    const t = v.target;
    const bad = (message) => ctx.addIssue({ code: 'custom', path: ['target'], message });
    if (v.test === 'interfaces') return;
    if (v.test === 'connectivity') {
      if (t && !HOST.test(t)) bad('must be a hostname, e.g. example.com');
      return;
    }
    if (!t) return bad('target is required');
    if (t.startsWith('-')) return bad('invalid target');
    if (v.test === 'http') {
      if (!URL_RX.test(t)) bad('must be an http(s) URL, e.g. https://example.com');
    } else if (!(IP.test(t) || HOST.test(t))) {
      bad('must be an IP address or hostname');
    }
    if (v.test === 'tcp' && !v.options.port) ctx.addIssue({ code: 'custom', path: ['options', 'port'], message: 'port is required' });
  });

// POST /api/diagnostics  → 202 with the "running" record
export async function run(req, res) {
  const doc = await startDiagnostic(req.valid.body, req);
  res.status(202).json({ result: doc });
}

export const listQuery = z.object({
  test: z.enum(DIAGNOSTIC_TESTS).optional(),
  target: z.string().trim().max(300).optional(),
  status: z.enum(['running', 'pass', 'warn', 'fail', 'error']).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

// GET /api/diagnostics
export async function list(req, res) {
  const { test, target, status, page, limit } = req.valid.query;
  const filter = {};
  if (test) filter.test = test;
  if (target) filter.target = target;
  if (status) filter.status = status;
  const [items, total] = await Promise.all([
    DiagnosticResult.find(filter, { raw: 0 }).sort({ startedAt: -1 }).skip((page - 1) * limit).limit(limit).lean(),
    DiagnosticResult.countDocuments(filter),
  ]);
  res.json({ items, total, page, pages: Math.max(1, Math.ceil(total / limit)) });
}

export const idParam = z.object({ id: z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id') });

// GET /api/diagnostics/:id
export async function detail(req, res) {
  const result = await DiagnosticResult.findById(req.valid.params.id).lean();
  if (!result) throw new HttpError(404, 'Diagnostic result not found');
  res.json({ result });
}

export const probesQuery = z.object({ minutes: z.coerce.number().int().min(5).max(7 * 24 * 60).default(60) });

// GET /api/diagnostics/probes?minutes=60
// Availability = share of probe rounds in which the target answered at least once.
export async function probes(req, res) {
  const { minutes } = req.valid.query;
  const since = new Date(Date.now() - minutes * 60_000);
  const bucketMs = Math.max(60_000, Math.round((minutes * 60_000) / 60)); // ~60 points per chart
  const [summary, series] = await Promise.all([
    ProbeSample.aggregate([
      { $match: { ts: { $gte: since } } },
      { $sort: { ts: 1 } },
      {
        $group: {
          _id: { target: '$meta.target', kind: '$meta.targetKind' },
          samples: { $sum: 1 },
          reachable: { $sum: { $cond: ['$reachable', 1, 0] } },
          avgRttMs: { $avg: '$rttAvgMs' },
          maxRttMs: { $max: '$rttMaxMs' },
          avgLossPercent: { $avg: '$lossPercent' },
          avgJitterMs: { $avg: '$jitterMs' },
          last: { $last: { ts: '$ts', reachable: '$reachable', rttAvgMs: '$rttAvgMs', lossPercent: '$lossPercent' } },
        },
      },
    ]),
    ProbeSample.aggregate([
      { $match: { ts: { $gte: since } } },
      {
        $group: {
          _id: { target: '$meta.target', t: { $toDate: { $subtract: [{ $toLong: '$ts' }, { $mod: [{ $toLong: '$ts' }, bucketMs] }] } } },
          rttAvgMs: { $avg: '$rttAvgMs' },
          lossPercent: { $avg: '$lossPercent' },
        },
      },
      { $sort: { '_id.t': 1 } },
    ]),
  ]);
  const round = (v) => (v == null ? null : Math.round(v * 10) / 10);
  res.json({
    minutes,
    targets: summary
      .map((s) => ({
        target: s._id.target,
        kind: s._id.kind,
        samples: s.samples,
        availabilityPercent: round((100 * s.reachable) / s.samples),
        avgRttMs: round(s.avgRttMs),
        maxRttMs: round(s.maxRttMs),
        avgLossPercent: round(s.avgLossPercent),
        avgJitterMs: round(s.avgJitterMs),
        last: s.last,
      }))
      .sort((a, b) => (a.kind === 'gateway' ? -1 : b.kind === 'gateway' ? 1 : 0)),
    series: series.map((p) => ({ target: p._id.target, t: p._id.t, rttAvgMs: round(p.rttAvgMs), lossPercent: round(p.lossPercent) })),
  });
}
