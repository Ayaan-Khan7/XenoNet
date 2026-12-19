import { z } from 'zod';
import mongoose from 'mongoose';
import { ACTIVE_STATUSES, Incident, STATUSES, incidentRef } from '../models/Incident.js';
import { Detection, SEVERITIES } from '../models/Detection.js';
import { Device } from '../models/Device.js';
import { User } from '../models/User.js';
import { pushEvent, refresh } from '../services/incidents.js';
import { audit } from '../services/audit.js';
import { emit } from '../sockets/index.js';
import { HttpError } from '../utils/httpError.js';

const objectId = z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id');
export const idParam = z.object({ id: objectId });

// Which status changes are allowed. "merged" is only set by the merge action.
export const TRANSITIONS = {
  open: ['investigating', 'contained', 'resolved', 'false_positive'],
  investigating: ['open', 'contained', 'resolved', 'false_positive'],
  contained: ['investigating', 'resolved'],
  resolved: ['open'],
  false_positive: ['open'],
  merged: [],
};

const who = (req) => ({ kind: 'user', name: req.user.name, email: req.user.email });
const view = (inc) => {
  const o = inc.toObject ? inc.toObject({ flattenMaps: true }) : inc;
  return { ...o, ref: incidentRef(o.number), events: undefined, eventCount: o.events?.length };
};

// ── read ──
export const listQuery = z.object({
  status: z.enum(['active', 'all', ...STATUSES]).default('active'),
  severity: z.enum(SEVERITIES).optional(),
  source: z.enum(['live', 'replay', 'simulation']).optional(),
  ip: z.string().max(45).regex(/^[0-9a-fA-F.:]+$/).optional(),
  assigned: z.enum(['me', 'none']).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(25),
});

export async function list(req, res) {
  const q = req.valid.query;
  const f = {};
  if (q.status === 'active') f.status = { $in: ACTIVE_STATUSES };
  else if (q.status !== 'all') f.status = q.status;
  if (q.severity) f.severity = q.severity;
  if (q.source) f.source = q.source;
  if (q.ip) f.$or = [{ primaryIp: q.ip }, { 'targets.ip': q.ip }];
  if (q.assigned === 'me') f['assignedTo.id'] = req.user.id;
  if (q.assigned === 'none') f['assignedTo.id'] = { $in: [null, undefined] };
  const sort = q.status === 'active' ? { severityRank: -1, lastSeen: -1 } : { lastSeen: -1 };
  const [items, total] = await Promise.all([
    Incident.find(f, { events: 0, ports: 0, labelFirstSeen: 0 }).sort(sort).skip((q.page - 1) * q.limit).limit(q.limit),
    Incident.countDocuments(f),
  ]);
  res.json({ items: items.map(view), total, page: q.page, pages: Math.max(1, Math.ceil(total / q.limit)) });
}

export async function summary(_req, res) {
  const [byStatus, activeBySeverity, unassigned, oldest] = await Promise.all([
    Incident.aggregate([{ $group: { _id: '$status', n: { $sum: 1 } } }]),
    Incident.aggregate([{ $match: { status: { $in: ACTIVE_STATUSES } } }, { $group: { _id: '$severity', n: { $sum: 1 } } }]),
    Incident.countDocuments({ status: { $in: ACTIVE_STATUSES }, 'assignedTo.id': { $in: [null, undefined] } }),
    Incident.findOne({ status: 'open' }, { number: 1, firstSeen: 1, createdAt: 1 }).sort({ createdAt: 1 }),
  ]);
  const obj = (rows) => Object.fromEntries(rows.map((r) => [r._id, r.n]));
  const st = obj(byStatus);
  res.json({
    active: ACTIVE_STATUSES.reduce((n, s) => n + (st[s] ?? 0), 0),
    byStatus: st,
    activeBySeverity: obj(activeBySeverity),
    unassignedActive: unassigned,
    oldestOpen: oldest ? { ref: incidentRef(oldest.number), id: oldest._id, since: oldest.createdAt } : null,
  });
}

export async function detail(req, res) {
  const inc = await Incident.findById(req.valid.params.id);
  if (!inc) throw new HttpError(404, 'Incident not found');
  const ips = [inc.primaryIp, ...inc.targets.map((t) => t.ip)];
  const [devices, related, recent] = await Promise.all([
    Device.find({ ip: { $in: ips } }, { ip: 1, hostname: 1, label: 1, mac: 1, source: 1, status: 1, lastSeen: 1, isSelf: 1, isGateway: 1 }).lean(),
    Incident.find({ _id: { $in: [inc.relatedIncident, inc.mergedInto].filter(Boolean) } }, { number: 1, status: 1, title: 1 }).lean(),
    Detection.find({ incidentId: inc._id }, { probabilities: 0 }).sort({ observedAt: -1 }).limit(100).lean(),
  ]);
  const mergedFrom = await Incident.find({ mergedInto: inc._id }, { number: 1, title: 1 }).lean();
  const o = inc.toObject({ flattenMaps: true });
  res.json({
    incident: { ...o, ref: incidentRef(o.number), events: [...o.events].reverse() },
    devices,
    related: related.map((r) => ({ ...r, ref: incidentRef(r.number) })),
    mergedFrom: mergedFrom.map((r) => ({ ...r, ref: incidentRef(r.number) })),
    detections: recent,
    detectionsStored: await Detection.countDocuments({ incidentId: inc._id }),
    transitions: TRANSITIONS[inc.status],
  });
}

// ── change ──
export const updateBody = z.object({
  status: z.enum(STATUSES.filter((s) => s !== 'merged')).optional(),
  note: z.string().trim().min(5).max(2000).optional(), // required to resolve / mark false positive
  suppressHours: z.number().int().min(0).max(168).optional(),
  assignedTo: objectId.nullable().optional(),
  severity: z.enum(SEVERITIES).nullable().optional(), // null = back to the rules
  severityReason: z.string().trim().min(5).max(500).optional(),
}).refine((b) => b.status || b.assignedTo !== undefined || b.severity !== undefined, 'nothing to change');

export async function update(req, res) {
  const b = req.valid.body;
  const inc = await Incident.findById(req.valid.params.id);
  if (!inc) throw new HttpError(404, 'Incident not found');
  if (inc.status === 'merged') throw new HttpError(409, `This incident was merged into another one`);
  const changes = {};

  if (b.status && b.status !== inc.status) {
    if (!TRANSITIONS[inc.status].includes(b.status)) {
      throw new HttpError(400, `Cannot change status from ${inc.status} to ${b.status}`);
    }
    if (['resolved', 'false_positive'].includes(b.status) && !b.note) {
      throw new HttpError(400, 'A note explaining the decision is required to resolve or mark as false positive');
    }
    if (b.suppressHours && b.status !== 'false_positive') throw new HttpError(400, 'suppressHours only applies to false_positive');
    changes.status = { from: inc.status, to: b.status };
    inc.status = b.status;
    if (['resolved', 'false_positive'].includes(b.status)) inc.resolution = { note: b.note, by: req.user.email, at: new Date() };
    inc.suppressUntil = b.status === 'false_positive' && b.suppressHours ? new Date(Date.now() + b.suppressHours * 3600_000) : undefined;
    const label = { false_positive: 'false positive' }[b.status] ?? b.status;
    pushEvent(inc, {
      type: 'status_changed', actor: who(req),
      message: `Status ${changes.status.from.replace('_', ' ')} → ${label}${b.note ? `: ${b.note}` : ''}`
        + (inc.suppressUntil ? ` (similar activity from ${inc.primaryIp} suppressed for ${b.suppressHours} h)` : ''),
      details: changes.status,
    });
  } else if (b.note) {
    throw new HttpError(400, 'Use the notes endpoint to add a note without a status change');
  }

  if (b.assignedTo !== undefined) {
    let assignee = null;
    if (b.assignedTo) {
      const u = await User.findById(b.assignedTo);
      if (!u || !u.active || !['analyst', 'admin'].includes(u.role)) throw new HttpError(400, 'Assignee must be an active analyst or admin');
      assignee = { id: u._id.toString(), name: u.name, email: u.email };
    }
    changes.assignedTo = { from: inc.assignedTo?.email ?? null, to: assignee?.email ?? null };
    inc.assignedTo = assignee ?? undefined;
    pushEvent(inc, { type: 'assigned', actor: who(req), message: assignee ? `Assigned to ${assignee.name}` : 'Unassigned', details: changes.assignedTo });
  }

  if (b.severity !== undefined) {
    if (b.severity && !b.severityReason) throw new HttpError(400, 'A reason is required to override the severity');
    changes.severityOverride = { to: b.severity };
    inc.severityOverride = b.severity ? { level: b.severity, reason: b.severityReason, by: req.user.email, at: new Date() } : undefined;
    if (!b.severity) pushEvent(inc, { type: 'severity_changed', actor: who(req), message: 'Severity override removed: rules apply again' });
  }
  refresh(inc); // severity events (incl. override) are recorded here
  await inc.save();
  await audit(req, 'incident.updated', { target: incidentRef(inc.number), details: changes });
  emit('incidents:changed', { incidents: [{ id: inc._id, ref: incidentRef(inc.number), severity: inc.severity }] });
  res.json({ incident: view(inc) });
}

export const noteBody = z.object({ text: z.string().trim().min(1).max(4000) });

export async function addNote(req, res) {
  const inc = await Incident.findById(req.valid.params.id);
  if (!inc) throw new HttpError(404, 'Incident not found');
  pushEvent(inc, { type: 'note', actor: who(req), message: req.valid.body.text });
  await inc.save();
  await audit(req, 'incident.note', { target: incidentRef(inc.number) });
  emit('incidents:changed', { incidents: [{ id: inc._id, ref: incidentRef(inc.number) }] });
  res.status(201).json({ ok: true });
}

export const mergeBody = z.object({ from: objectId });

// Merge another incident INTO this one (e.g. a victim's anomaly that arrived first).
export async function merge(req, res) {
  const [into, from] = await Promise.all([Incident.findById(req.valid.params.id), Incident.findById(req.valid.body.from)]);
  if (!into || !from) throw new HttpError(404, 'Incident not found');
  if (into._id.equals(from._id)) throw new HttpError(400, 'Cannot merge an incident into itself');
  if (into.status === 'merged' || from.status === 'merged') throw new HttpError(409, 'One of these incidents is already merged');
  if (into.source !== from.source) throw new HttpError(400, `Cannot merge ${from.source} data into a ${into.source} incident`);

  const samePrimary = into.primaryIp === from.primaryIp;
  into.detectionCount += from.detectionCount;
  for (const s of SEVERITIES) into.countsBySeverity[s] += from.countsBySeverity[s] ?? 0;
  for (const [l, n] of from.countsByLabel) into.countsByLabel.set(l, (into.countsByLabel.get(l) ?? 0) + n);
  for (const [l, at] of from.labelFirstSeen) {
    if (!into.labelFirstSeen.get(l) || at < into.labelFirstSeen.get(l)) into.labelFirstSeen.set(l, at);
  }
  into.kinds.flow += from.kinds.flow;
  if (samePrimary) {
    into.kinds.hostActor += from.kinds.hostActor;
    into.kinds.hostTarget += from.kinds.hostTarget;
  } else {
    into.kinds.hostTarget += from.kinds.hostActor + from.kinds.hostTarget; // the other host was on the receiving end
  }
  const addTarget = (ip, n, flows, at) => {
    if (ip === into.primaryIp) return;
    const t = into.targets.find((x) => x.ip === ip);
    if (t) {
      t.detections += n;
      t.flows = (t.flows ?? 0) + flows;
    } else if (into.targets.length < 100) into.targets.push({ ip, detections: n, flows, firstSeen: at });
    else into.otherTargetDetections += n;
  };
  for (const t of from.targets) addTarget(t.ip, t.detections, t.flows ?? 0, t.firstSeen);
  if (!samePrimary) addTarget(from.primaryIp, from.kinds.hostActor, 0, from.firstSeen);
  into.otherTargetDetections += from.otherTargetDetections;
  for (const p of from.ports) if (!into.ports.includes(p) && into.ports.length < 1024) into.ports.push(p);
  if (from.firstSeen < into.firstSeen) into.firstSeen = from.firstSeen;
  if (from.lastSeen > into.lastSeen) into.lastSeen = from.lastSeen;

  await Detection.updateMany({ incidentId: from._id }, { $set: { incidentId: into._id, ...(samePrimary ? {} : { incidentRole: 'target' }) } });
  pushEvent(into, { type: 'merged', actor: who(req), message: `Merged ${incidentRef(from.number)} (${from.title}) into this incident`, details: { from: from._id } });
  refresh(into);
  from.status = 'merged';
  from.mergedInto = into._id;
  pushEvent(from, { type: 'merged', actor: who(req), message: `Merged into ${incidentRef(into.number)}`, details: { into: into._id } });
  await into.save();
  await from.save();
  await audit(req, 'incident.merged', { target: incidentRef(into.number), details: { from: incidentRef(from.number) } });
  emit('incidents:changed', { incidents: [{ id: into._id, ref: incidentRef(into.number) }, { id: from._id, ref: incidentRef(from.number) }] });
  res.json({ incident: view(into) });
}

// Analysts need to see who incidents can be assigned to (the full user list stays admin-only).
export async function assignable(_req, res) {
  const users = await User.find({ active: true, role: { $in: ['analyst', 'admin'] } }, { name: 1, role: 1 }).sort({ name: 1 });
  res.json({ users: users.map((u) => ({ id: u._id.toString(), name: u.name, role: u.role })) });
}
