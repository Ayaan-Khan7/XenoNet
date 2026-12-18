import { z } from 'zod';
import { AuditLog } from '../models/AuditLog.js';

export const listAuditSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(25),
  action: z.string().trim().max(60).optional(),
  outcome: z.enum(['success', 'failure']).optional(),
});

// Escape user text before using it inside a regular expression.
const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// GET /api/audit?page=&limit=&action=&outcome=
export async function listAudit(req, res) {
  const { page, limit, action, outcome } = req.valid.query;
  const filter = {};
  if (action) filter.action = { $regex: `^${escapeRegex(action)}` };
  if (outcome) filter.outcome = outcome;

  const [items, total] = await Promise.all([
    AuditLog.find(filter).sort({ ts: -1 }).skip((page - 1) * limit).limit(limit).lean(),
    AuditLog.countDocuments(filter),
  ]);
  res.json({ items, total, page, pages: Math.max(1, Math.ceil(total / limit)) });
}
