import { z } from 'zod';
import mongoose from 'mongoose';
import { Device } from '../models/Device.js';
import { DiagnosticResult } from '../models/DiagnosticResult.js';
import { NetworkEvent } from '../models/NetworkEvent.js';
import { runSweep } from '../services/diagnostics.js';
import { audit } from '../services/audit.js';
import { HttpError } from '../utils/httpError.js';

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export const listQuery = z.object({
  status: z.enum(['online', 'offline']).optional(),
  source: z.enum(['live', 'replay', 'simulation']).optional(),
  q: z.string().trim().max(60).optional(), // matches IP, MAC, hostname or label
  limit: z.coerce.number().int().min(1).max(1000).default(500),
});

// GET /api/devices
export async function list(req, res) {
  const { status, source, q, limit } = req.valid.query;
  const filter = {};
  if (status) filter.status = status;
  if (source) filter.source = source;
  if (q) {
    const rx = { $regex: escapeRegex(q), $options: 'i' };
    filter.$or = [{ ip: rx }, { mac: rx }, { hostname: rx }, { label: rx }];
  }
  const [items, counts] = await Promise.all([
    Device.find(filter, { history: 0 }).sort({ isSelf: -1, isGateway: -1, status: -1, lastSeen: -1 }).limit(limit).lean(),
    Device.aggregate([{ $group: { _id: { status: '$status', source: '$source' }, n: { $sum: 1 } } }]),
  ]);
  const summary = { total: 0, online: 0, offline: 0, bySource: {} };
  for (const c of counts) {
    summary.total += c.n;
    summary[c._id.status] += c.n;
    summary.bySource[c._id.source] = (summary.bySource[c._id.source] ?? 0) + c.n;
  }
  res.json({ items, summary });
}

export const idParam = z.object({ id: z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id') });

// GET /api/devices/:id  – device, availability history, traffic & diagnostics evidence
export async function detail(req, res) {
  const device = await Device.findById(req.valid.params.id).lean();
  if (!device) throw new HttpError(404, 'Device not found');
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const [traffic, diagnostics] = await Promise.all([
    NetworkEvent.aggregate([
      { $match: { $or: [{ srcIp: device.ip }, { dstIp: device.ip }], ingestedAt: { $gte: since } } },
      {
        $group: {
          _id: null,
          flows: { $sum: 1 },
          bytes: { $sum: { $add: ['$fwdBytes', '$bwdBytes'] } },
          peers: { $addToSet: { $cond: [{ $eq: ['$srcIp', device.ip] }, '$dstIp', '$srcIp'] } },
          ports: { $addToSet: '$dstPort' },
        },
      },
      { $project: { _id: 0, flows: 1, bytes: 1, uniquePeers: { $size: '$peers' }, uniquePorts: { $size: '$ports' } } },
    ]),
    DiagnosticResult.find({ target: { $regex: `^${escapeRegex(device.ip)}(:|$)` } })
      .sort({ startedAt: -1 }).limit(10).lean(),
  ]);
  res.json({ device, traffic24h: traffic[0] ?? { flows: 0, bytes: 0, uniquePeers: 0, uniquePorts: 0 }, diagnostics });
}

export const labelBody = z.object({ label: z.string().trim().max(80).nullable() });

// PATCH /api/devices/:id  { label }
export async function setLabel(req, res) {
  const device = await Device.findByIdAndUpdate(
    req.valid.params.id,
    { $set: { label: req.valid.body.label || null } },
    { returnDocument: 'after', projection: { history: 0 } },
  ).lean();
  if (!device) throw new HttpError(404, 'Device not found');
  await audit(req, 'device.labelled', { target: device.ip, details: { label: device.label } });
  res.json({ device });
}

export const sweepBody = z.object({
  cidr: z.string().trim().regex(/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/, 'must look like 192.168.56.0/24'),
});

// POST /api/devices/sweep  { cidr }
export async function sweep(req, res) {
  res.json(await runSweep(req.valid.body.cidr, req));
}
