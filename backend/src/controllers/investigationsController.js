// AI investigation API (Milestone 8). Reading needs a login; running investigations,
// asking questions and running proposed diagnostics need analyst or admin.
import mongoose from 'mongoose';
import { z } from 'zod';
import { env } from '../config/env.js';
import { DiagnosticResult } from '../models/DiagnosticResult.js';
import { Incident, incidentRef } from '../models/Incident.js';
import { Investigation } from '../models/Investigation.js';
import { internalRequest } from '../services/clients/internalHttp.js';
import * as svc from '../services/investigations.js';
import { HttpError } from '../utils/httpError.js';

const objectId = z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id');
export const idParam = z.object({ id: objectId });
export const stepParams = z.object({ id: objectId, step: z.coerce.number().int().min(0).max(50) });
export const questionBody = z.object({ question: z.string().trim().min(1).max(1000) });

export async function llmStatus(req, res) {
  try {
    const { data } = await internalRequest(env.XENONET_AI_ENGINE_URL, '/llm/status', { timeoutMs: 5000 });
    res.json({ reachable: true, ...data });
  } catch (err) {
    res.json({ reachable: false, error: err.cause?.code === 'ECONNREFUSED' ? 'The AI engine is not running' : err.message });
  }
}

const summary = (i) => ({
  id: i._id, createdAt: i.createdAt, createdBy: i.createdBy, provider: i.provider, isMock: i.isMock,
  findings: i.report?.findings?.length ?? 0, hypotheses: i.report?.hypotheses?.length ?? 0,
  removed: i.validation?.removed ?? 0, questions: i.questions?.length ?? 0, diagnostics: i.diagnosticsRun?.length ?? 0,
});

export const recentQuery = z.object({ limit: z.coerce.number().int().min(1).max(50).default(20) });

export async function listRecent(req, res) {
  const items = await Investigation.find({}, { evidence: 0 }).sort({ createdAt: -1 }).limit(req.valid.query.limit).lean();
  const incs = await Incident.find({ _id: { $in: items.map((i) => i.incidentId) } }, { number: 1, title: 1, severity: 1, status: 1, source: 1 }).lean();
  const byId = new Map(incs.map((i) => [i._id.toString(), { ...i, ref: incidentRef(i.number) }]));
  res.json({ items: items.map((i) => ({ ...summary(i), incident: byId.get(i.incidentId.toString()) ?? null })) });
}

export async function listForIncident(req, res) {
  const items = await Investigation.find({ incidentId: req.valid.params.id }).sort({ createdAt: -1 }).limit(50).lean();
  res.json({ items: items.map(summary) });
}

export async function create(req, res) {
  const inc = await Incident.findById(req.valid.params.id);
  if (!inc) throw new HttpError(404, 'Incident not found');
  if (inc.status === 'merged') throw new HttpError(400, 'This incident was merged; investigate the incident it was merged into');
  const inv = await svc.investigate(inc, req);
  res.status(201).json({ investigation: await view(inv.toObject()) });
}

async function view(inv) {
  const inc = await Incident.findById(inv.incidentId, { number: 1, title: 1, status: 1, severity: 1, source: 1 }).lean();
  const ids = inv.diagnosticsRun.map((d) => d.diagnosticId);
  const diags = ids.length ? await DiagnosticResult.find({ _id: { $in: ids } }).lean() : [];
  const byId = new Map(diags.map((d) => [d._id.toString(), d]));
  return {
    ...inv,
    incident: inc && { ...inc, ref: incidentRef(inc.number) },
    diagnosticsRun: inv.diagnosticsRun.map((d) => ({ ...d, result: byId.get(d.diagnosticId.toString()) ?? null })),
  };
}

export async function detail(req, res) {
  const inv = await Investigation.findById(req.valid.params.id).lean();
  if (!inv) throw new HttpError(404, 'Investigation not found');
  res.json({ investigation: await view(inv) });
}

export async function ask(req, res) {
  const inv = await Investigation.findById(req.valid.params.id);
  if (!inv) throw new HttpError(404, 'Investigation not found');
  res.status(201).json({ entry: await svc.ask(inv, req.valid.body.question, req) });
}

export async function runStep(req, res) {
  const inv = await Investigation.findById(req.valid.params.id);
  if (!inv) throw new HttpError(404, 'Investigation not found');
  const doc = await svc.runStep(inv, req.valid.params.step, req);
  res.status(202).json({ diagnostic: doc });
}
