// Automation (Milestone 9): rules, their runs, and containment actions.
//   viewers:  read everything
//   analysts: request a block for an incident, withdraw/lift one early
//   admins:   approve/reject blocks, create/edit/delete rules
import mongoose from 'mongoose';
import { z } from 'zod';
import { env } from '../config/env.js';
import { AutomationRule, AutomationRun, TRIGGERS } from '../models/AutomationRule.js';
import { Incident, incidentRef } from '../models/Incident.js';
import { ACTION_STATUSES, OPEN_ACTION_STATUSES, ResponseAction } from '../models/ResponseAction.js';
import { User } from '../models/User.js';
import { internalRequest } from '../services/clients/internalHttp.js';
import * as actions from '../services/responseActions.js';
import { audit } from '../services/audit.js';
import { HttpError } from '../utils/httpError.js';

const objectId = z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id');
export const idParam = z.object({ id: objectId });
const who = (req) => ({ id: req.user.id, name: req.user.name, email: req.user.email });

// ── status ──
export async function status(req, res) {
  let agent = { reachable: false, available: false, reason: 'the agent is not running' };
  try {
    const { data } = await internalRequest(env.XENONET_AGENT_URL, '/health', { timeoutMs: 3000 });
    agent = { reachable: true, ...(data.containment ?? { available: false, reason: 'this agent version has no containment' }), mode: data.mode };
  } catch { /* agent down: reported as such */ }
  const counts = await ResponseAction.aggregate([{ $match: { status: { $in: OPEN_ACTION_STATUSES } } }, { $group: { _id: '$status', n: { $sum: 1 } } }]);
  res.json({
    agent,
    labCidrs: actions.labNetworks().map((n) => n.cidr),
    maxBlockMinutes: env.XENONET_MAX_BLOCK_MINUTES,
    approvalTimeoutMinutes: env.XENONET_APPROVAL_TIMEOUT_MINUTES,
    pending: counts.find((c) => c._id === 'pending_approval')?.n ?? 0,
    active: counts.find((c) => c._id === 'active')?.n ?? 0,
  });
}

// ── rules ──
const actionSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('add_note'), params: z.object({ text: z.string().trim().min(1).max(500) }).strict() }),
  z.object({ type: z.literal('assign'), params: z.object({ userId: objectId }).strict() }),
  z.object({ type: z.literal('set_investigating'), params: z.object({}).strict().default({}) }),
  z.object({
    type: z.literal('run_diagnostic'),
    params: z.object({ test: z.enum(['ping', 'tcp']), target: z.enum(['source', 'top_target']), port: z.number().int().min(1).max(65535).optional() })
      .strict().refine((p) => p.test !== 'tcp' || p.port, 'a tcp check needs a port'),
  }),
  z.object({ type: z.literal('request_block'), params: z.object({ durationMinutes: z.number().int().min(1).max(24 * 60) }).strict() }),
]);

export const ruleBody = z.object({
  name: z.string().trim().min(1).max(100),
  description: z.string().trim().max(500).default(''),
  enabled: z.boolean().default(true),
  trigger: z.object({
    event: z.enum(TRIGGERS),
    minSeverity: z.enum(['low', 'medium', 'high', 'critical']).default('low'),
    labels: z.array(z.string().trim().min(1).max(40)).max(10).default([]),
    sources: z.array(z.enum(['live', 'replay', 'simulation'])).min(1).max(3).default(['live']),
  }).strict(),
  actions: z.array(actionSchema).min(1).max(5),
}).strict();

async function checkRule(body) {
  for (const a of body.actions) {
    if (a.type === 'request_block' && a.params.durationMinutes > env.XENONET_MAX_BLOCK_MINUTES) {
      throw new HttpError(400, `Block duration is above XENONET_MAX_BLOCK_MINUTES (${env.XENONET_MAX_BLOCK_MINUTES})`);
    }
    if (a.type === 'assign' && !(await User.exists({ _id: a.params.userId, active: true, role: { $in: ['analyst', 'admin'] } }))) {
      throw new HttpError(400, 'The assignee must be an active analyst or admin');
    }
  }
}

export async function listRules(req, res) {
  res.json({ rules: await AutomationRule.find().sort({ createdAt: 1 }).lean() });
}

export async function createRule(req, res) {
  await checkRule(req.valid.body);
  const rule = await AutomationRule.create({ ...req.valid.body, createdBy: who(req), updatedBy: who(req) });
  await audit(req, 'rule.created', { target: rule._id.toString(), details: req.valid.body });
  res.status(201).json({ rule });
}

export async function updateRule(req, res) {
  await checkRule(req.valid.body);
  const rule = await AutomationRule.findById(req.valid.params.id);
  if (!rule) throw new HttpError(404, 'Rule not found');
  const before = rule.toObject();
  Object.assign(rule, req.valid.body, { updatedBy: who(req) });
  await rule.save();
  await audit(req, 'rule.updated', { target: rule._id.toString(), details: { before: { name: before.name, enabled: before.enabled, trigger: before.trigger, actions: before.actions }, after: req.valid.body } });
  res.json({ rule });
}

export async function deleteRule(req, res) {
  const rule = await AutomationRule.findByIdAndDelete(req.valid.params.id);
  if (!rule) throw new HttpError(404, 'Rule not found');
  await audit(req, 'rule.deleted', { target: rule._id.toString(), details: { name: rule.name } });
  res.json({ ok: true });
}

export const runsQuery = z.object({ limit: z.coerce.number().int().min(1).max(100).default(30), incident: objectId.optional() });
export async function listRuns(req, res) {
  const { limit, incident } = req.valid.query;
  const runs = await AutomationRun.find(incident ? { incidentId: incident } : {}).sort({ createdAt: -1 }).limit(limit).lean();
  const incs = await Incident.find({ _id: { $in: runs.map((r) => r.incidentId) } }, { number: 1, title: 1 }).lean();
  const byId = new Map(incs.map((i) => [i._id.toString(), { ...i, ref: incidentRef(i.number) }]));
  res.json({ runs: runs.map((r) => ({ ...r, incident: byId.get(r.incidentId.toString()) ?? null })) });
}

// ── response actions ──
export const actionsQuery = z.object({
  status: z.enum(['open', 'all', ...ACTION_STATUSES]).default('open'),
  incident: objectId.optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
});

async function withIncidents(list) {
  const incs = await Incident.find({ _id: { $in: list.map((a) => a.incidentId).filter(Boolean) } }, { number: 1, title: 1, severity: 1 }).lean();
  const byId = new Map(incs.map((i) => [i._id.toString(), { ...i, ref: incidentRef(i.number) }]));
  return list.map((a) => ({ ...a, incident: a.incidentId ? byId.get(a.incidentId.toString()) ?? null : null }));
}

export async function listActions(req, res) {
  const { status: st, incident, limit } = req.valid.query;
  const filter = {};
  if (st === 'open') filter.status = { $in: OPEN_ACTION_STATUSES };
  else if (st !== 'all') filter.status = st;
  if (incident) filter.incidentId = incident;
  const list = await ResponseAction.find(filter).sort({ createdAt: -1 }).limit(limit).lean();
  res.json({ actions: await withIncidents(list) });
}

export async function actionDetail(req, res) {
  const a = await ResponseAction.findById(req.valid.params.id).lean();
  if (!a) throw new HttpError(404, 'Action not found');
  res.json({ action: (await withIncidents([a]))[0] });
}

export const requestBody = z.object({
  ip: z.string().trim().max(15),
  durationMinutes: z.number().int().min(1).max(24 * 60),
  reason: z.string().trim().min(3).max(1000),
}).strict();

export async function requestAction(req, res) {
  const inc = await Incident.findById(req.valid.params.id);
  if (!inc) throw new HttpError(404, 'Incident not found');
  if (inc.status === 'merged') throw new HttpError(400, 'This incident was merged into another one');
  const ip = req.valid.body.ip;
  const involved = ip === inc.primaryIp || (inc.targets ?? []).some((t) => t.ip === ip);
  if (!involved) throw new HttpError(400, `${ip} is not involved in ${incidentRef(inc.number)}; only its hosts can be contained from here`);
  const action = await actions.requestBlock({
    incident: inc, ip, minutes: req.valid.body.durationMinutes, reason: req.valid.body.reason, by: actions.person(req), req,
  });
  res.status(201).json({ action });
}

export const noteBody = z.object({ note: z.string().trim().max(1000).default('') }).strict();
export const requiredNoteBody = z.object({ note: z.string().trim().min(3).max(1000) }).strict();

async function load(req) {
  const a = await ResponseAction.findById(req.valid.params.id);
  if (!a) throw new HttpError(404, 'Action not found');
  return a;
}
export async function approveAction(req, res) {
  res.json({ action: await actions.approve(await load(req), req, req.valid.body.note) });
}
export async function rejectAction(req, res) {
  res.json({ action: await actions.reject(await load(req), req, req.valid.body.note) });
}
export async function rollbackAction(req, res) {
  res.json({ action: await actions.rollback(await load(req), req, req.valid.body.note) });
}
