// Reports (Milestone 10). Reading needs a login; Markdown downloads are audited.
import mongoose from 'mongoose';
import { z } from 'zod';
import * as reports from '../services/reports.js';
import { audit } from '../services/audit.js';

export const summaryQuery = z.object({
  days: z.coerce.number().int().min(1).max(30).default(7),
  source: z.enum(['live', 'replay', 'simulation']).optional(),
  tz: z.coerce.number().int().min(-840).max(840).default(0), // browser getTimezoneOffset()
  format: z.enum(['json', 'md']).default('json'),
});
export const incidentParams = z.object({ id: z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id') });
export const formatQuery = z.object({ format: z.enum(['json', 'md']).default('json') });

function sendMarkdown(res, name, text) {
  res.setHeader('content-type', 'text/markdown; charset=utf-8');
  res.setHeader('content-disposition', `attachment; filename="${name}"`);
  res.send(text);
}

export async function summary(req, res) {
  const q = req.valid.query;
  const s = await reports.summary({ days: q.days, source: q.source, tzOffset: q.tz, by: req.user.email });
  if (q.format === 'md') {
    await audit(req, 'report.exported', { details: { report: 'summary', days: q.days, source: q.source ?? 'all' } });
    return sendMarkdown(res, `xenonet-summary-${s.generatedAt.slice(0, 10)}-${q.days}d.md`, reports.summaryMarkdown(s));
  }
  res.json(s);
}

export async function incident(req, res) {
  const r = await reports.incidentReport(req.valid.params.id);
  if (req.valid.query.format === 'md') {
    await audit(req, 'report.exported', { target: req.valid.params.id, details: { report: 'incident', ref: r.incident.ref } });
    return sendMarkdown(res, `xenonet-${r.incident.ref}.md`, reports.incidentMarkdown(r));
  }
  res.json(r);
}
