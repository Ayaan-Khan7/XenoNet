// Containment (Milestone 9): time-limited blocks of ONE lab address, applied by the
// agent in Windows Firewall, ONLY after an admin approves.
//
// Guarantees (the agent enforces the address rules again on its side):
//   * live incidents only for real blocks; simulated incidents give "simulated"
//     actions (the workflow runs, nothing is sent to the agent); replayed ones are refused
//   * the address must be inside XENONET_LAB_CIDRS (each ≤ /24), not its network or
//     broadcast address, not this PC and not the gateway
//   * duration ≤ XENONET_MAX_BLOCK_MINUTES; unapproved requests are cancelled after
//     XENONET_APPROVAL_TIMEOUT_MINUTES
//   * expiry is enforced twice: by this scheduler and by the agent itself
//   * at most one open (pending or active) block per address
//   * every step is audited, recorded on the action and on the incident timeline
import { env } from '../config/env.js';
import { Device } from '../models/Device.js';
import { Incident, incidentRef } from '../models/Incident.js';
import { ResponseAction } from '../models/ResponseAction.js';
import { internalRequest } from './clients/internalHttp.js';
import { pushEvent } from './incidents.js';
import { audit } from './audit.js';
import { emit } from '../sockets/index.js';
import { HttpError } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const toInt = (ip) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);

export function labNetworks(spec = env.XENONET_LAB_CIDRS) {
  return spec.split(',').map((s) => s.trim()).filter(Boolean).map((cidr) => {
    const [base, bitsText] = cidr.split('/');
    const bits = Number(bitsText);
    if (!IPV4.test(base) || !Number.isInteger(bits) || bits < 24 || bits > 32) return null; // larger than /24: ignored (fail closed)
    const size = 2 ** (32 - bits);
    const network = toInt(base) - (toInt(base) % size);
    return { cidr, network, broadcast: network + size - 1 };
  }).filter(Boolean);
}

export const person = (req) => ({ kind: 'user', id: req.user.id, name: req.user.name, email: req.user.email });
export const systemPerson = (name) => ({ kind: 'system', name });
const auditActor = (by) => (by.kind === 'system' ? { kind: 'system', email: by.name } : undefined);

/** Why this address may not be blocked for a live incident, or null if it may. */
export async function targetProblem(ip) {
  if (!IPV4.test(ip ?? '')) return `${ip} is not an IPv4 address`;
  const n = toInt(ip);
  const net = labNetworks().find((l) => n >= l.network && n <= l.broadcast);
  if (!net) return `${ip} is not inside XENONET_LAB_CIDRS (${env.XENONET_LAB_CIDRS}); only lab addresses can be blocked`;
  if (n === net.network || n === net.broadcast) return `${ip} is the network or broadcast address of ${net.cidr}`;
  const dev = await Device.findOne({ ip, source: 'live', $or: [{ isSelf: true }, { isGateway: true }] }).lean();
  if (dev?.isSelf) return `${ip} is this PC`;
  if (dev?.isGateway) return `${ip} is the gateway; it is never blocked`;
  return null;
}

function record(action, status, by, message) {
  action.status = status;
  action.history.push({ at: new Date(), status, by, message });
}

// `doc`: an incident document the caller already holds and will save itself.
async function onIncident(action, by, message, doc = null) {
  if (!action.incidentId) return;
  const inc = doc ?? (await Incident.findById(action.incidentId));
  if (!inc) return;
  pushEvent(inc, {
    type: 'containment',
    actor: by.kind === 'system' ? { kind: 'system', name: by.name } : { kind: 'user', name: by.name, email: by.email },
    message,
    details: { actionId: action._id, status: action.status, simulated: action.simulated },
  });
  if (doc) return;
  await inc.save();
  emit('incidents:changed', { incidents: [{ id: inc._id, ref: incidentRef(inc.number) }] });
}

const label = (a) => `${a.simulated ? 'Simulated block' : 'Block'} of ${a.target} for ${a.durationMinutes} min`;
const changed = (a) => emit('actions:changed', { id: a._id, status: a.status });

async function agentCall(path, body) {
  try {
    return (await internalRequest(env.XENONET_AGENT_URL, path, { method: 'POST', body, timeoutMs: 30_000 })).data;
  } catch (err) {
    const msg = err.cause?.code === 'ECONNREFUSED' ? 'the agent is not running' : err.name === 'TimeoutError' ? 'the agent did not answer in time' : err.message;
    throw new Error(msg);
  }
}

// incident: a Mongoose document. holdIncident: the caller saves it (its timeline entry is added in memory).
export async function requestBlock({ incident, ip, minutes, reason, by, ruleId = null, req = null, holdIncident = false }) {
  if (incident.source === 'replay') throw new HttpError(400, 'Incidents from a replayed recording cannot be contained: their hosts may not exist on this network');
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > env.XENONET_MAX_BLOCK_MINUTES) {
    throw new HttpError(400, `Duration must be 1–${env.XENONET_MAX_BLOCK_MINUTES} minutes (XENONET_MAX_BLOCK_MINUTES)`);
  }
  const simulated = incident.source === 'simulation';
  if (!simulated) {
    const problem = await targetProblem(ip);
    if (problem) throw new HttpError(400, problem);
  }
  if (await ResponseAction.exists({ target: ip, simulated, status: { $in: ['pending_approval', 'active'] } })) {
    throw new HttpError(409, `There is already a pending or active block for ${ip}`);
  }
  const action = new ResponseAction({
    type: 'block_ip', target: ip, durationMinutes: minutes, reason, simulated, source: incident.source,
    incidentId: incident._id, ruleId, requestedBy: by,
    approvalDeadline: new Date(Date.now() + env.XENONET_APPROVAL_TIMEOUT_MINUTES * 60_000),
  });
  record(action, 'pending_approval', by, `Requested: ${reason}`);
  await action.save();
  await audit(req, 'action.requested', {
    target: action._id.toString(), actor: auditActor(by),
    details: { ip, minutes, simulated, incident: incident._id.toString(), rule: ruleId?.toString() },
  });
  await onIncident(action, by, `${label(action)} requested: waiting for an admin's approval`, holdIncident ? incident : null);
  changed(action);
  return action;
}

export async function approve(action, req, note = '') {
  if (action.status !== 'pending_approval') throw new HttpError(409, `This action is ${action.status.replace('_', ' ')}, not waiting for approval`);
  const by = person(req);
  if (action.approvalDeadline < new Date()) {
    record(action, 'cancelled', systemPerson('XenoNet'), 'Not approved in time');
    await action.save();
    changed(action);
    throw new HttpError(409, 'The approval window has passed; the request was cancelled. Request it again if still needed.');
  }
  action.decidedBy = by;
  action.decidedAt = new Date();
  action.decisionNote = note;
  if (action.simulated) {
    action.appliedAt = new Date();
    action.expiresAt = new Date(Date.now() + action.durationMinutes * 60_000);
    record(action, 'active', by, 'Approved (simulated: nothing was sent to the agent)');
  } else {
    const problem = await targetProblem(action.target); // re-check: the inventory may have changed
    try {
      if (problem) throw new Error(problem);
      const r = await agentCall('/containment/block', { actionId: action._id.toString(), ip: action.target, minutes: action.durationMinutes });
      action.appliedAt = new Date(r.appliedAt);
      action.expiresAt = new Date(r.expiresAt);
      record(action, 'active', by, `Approved and applied by the agent (firewall rule ${r.rule})`);
    } catch (err) {
      action.error = err.message;
      record(action, 'failed', by, `Approved, but could not be applied: ${err.message}`);
    }
  }
  await action.save();
  await audit(req, action.status === 'failed' ? 'action.failed' : 'action.approved', {
    target: action._id.toString(), outcome: action.status === 'failed' ? 'failure' : 'success',
    details: { ip: action.target, minutes: action.durationMinutes, simulated: action.simulated, error: action.error },
  });
  await onIncident(action, by, action.status === 'failed'
    ? `${label(action)} approved by ${by.name} but FAILED: ${action.error}`
    : `${label(action)} approved by ${by.name}; lifts automatically at ${action.expiresAt.toISOString().slice(11, 16)} UTC`);
  changed(action);
  return action;
}

export async function reject(action, req, note) {
  if (action.status !== 'pending_approval') throw new HttpError(409, 'Only pending requests can be rejected');
  const by = person(req);
  Object.assign(action, { decidedBy: by, decidedAt: new Date(), decisionNote: note });
  record(action, 'rejected', by, `Rejected: ${note}`);
  await action.save();
  await audit(req, 'action.rejected', { target: action._id.toString(), details: { ip: action.target, note } });
  await onIncident(action, by, `${label(action)} rejected by ${by.name}: ${note}`);
  changed(action);
  return action;
}

async function lift(action, reason) {
  if (action.simulated) return;
  await agentCall('/containment/unblock', { actionId: action._id.toString(), reason });
}

/** Withdraw a pending request, or lift an active block early. */
export async function rollback(action, req, note) {
  const by = person(req);
  if (action.status === 'pending_approval') {
    record(action, 'cancelled', by, `Withdrawn: ${note}`);
  } else if (action.status === 'active') {
    try {
      await lift(action, 'rolled_back');
    } catch (err) {
      action.removalError = err.message;
      await action.save();
      await audit(req, 'action.rolled_back', { target: action._id.toString(), outcome: 'failure', details: { error: err.message } });
      throw new HttpError(502, `The block could not be lifted: ${err.message}. It still expires at ${action.expiresAt.toISOString()} (the agent enforces that itself).`);
    }
    Object.assign(action, { endedAt: new Date(), endedBy: by, removalError: undefined });
    record(action, 'rolled_back', by, `Lifted early: ${note}`);
  } else {
    throw new HttpError(409, `This action is already ${action.status.replace('_', ' ')}`);
  }
  await action.save();
  await audit(req, action.status === 'cancelled' ? 'action.cancelled' : 'action.rolled_back', { target: action._id.toString(), details: { ip: action.target, note } });
  await onIncident(action, by, `${label(action)} ${action.status === 'cancelled' ? 'withdrawn' : 'lifted early'} by ${by.name}: ${note}`);
  changed(action);
  return action;
}

/** Expire due blocks and cancel overdue requests. Runs every 15 s. */
export async function tick(now = new Date()) {
  const system = systemPerson('XenoNet');
  for (const a of await ResponseAction.find({ status: 'pending_approval', approvalDeadline: { $lte: now } })) {
    record(a, 'cancelled', system, `Not approved within ${env.XENONET_APPROVAL_TIMEOUT_MINUTES} minutes`);
    await a.save();
    await audit(null, 'action.cancelled', { target: a._id.toString(), actor: { kind: 'system' }, details: { reason: 'approval timeout' } });
    await onIncident(a, system, `${label(a)} cancelled: not approved in time`);
    changed(a);
  }
  for (const a of await ResponseAction.find({ status: 'active', expiresAt: { $lte: now } })) {
    try {
      await lift(a, 'expired');
    } catch (err) {
      if (a.removalError !== err.message) {
        a.removalError = err.message;
        await a.save();
        logger.error({ action: a._id.toString(), err: err.message }, 'could not lift expired block; will retry (the agent also expires it itself)');
      }
      continue;
    }
    Object.assign(a, { endedAt: new Date(), endedBy: system, removalError: undefined });
    record(a, 'expired', system, 'Time limit reached: block lifted');
    await a.save();
    await audit(null, 'action.expired', { target: a._id.toString(), actor: { kind: 'system' }, details: { ip: a.target, simulated: a.simulated } });
    await onIncident(a, system, `${label(a)} expired: lifted automatically`);
    changed(a);
  }
}

/** Agent and database must agree on which real blocks exist. */
export async function reconcile() {
  let agent;
  try {
    agent = (await internalRequest(env.XENONET_AGENT_URL, '/containment/blocks', { timeoutMs: 10_000 })).data;
  } catch {
    return { skipped: 'agent not reachable' };
  }
  const onAgent = new Set(agent.blocks.map((b) => b.actionId));
  const active = await ResponseAction.find({ status: 'active', simulated: false });
  const system = systemPerson('XenoNet');
  const ended = [];
  for (const a of active) {
    if (!onAgent.has(a._id.toString())) {
      Object.assign(a, { endedAt: new Date(), endedBy: system });
      record(a, 'expired', system, 'The agent no longer holds this block (expired or removed on the agent side)');
      await a.save();
      await onIncident(a, system, `${label(a)} ended: no longer present on the agent`);
      changed(a);
      ended.push(a._id.toString());
    }
  }
  // pending ones count as known: an approval may be between "agent applied" and "saved as active"
  const pending = await ResponseAction.find({ status: 'pending_approval', simulated: false }, { _id: 1 }).lean();
  const known = new Set([...active, ...pending].map((a) => a._id.toString()));
  const lifted = [];
  for (const b of agent.blocks) {
    if (!known.has(b.actionId)) {
      try {
        await agentCall('/containment/unblock', { actionId: b.actionId, reason: 'reconcile' });
        lifted.push(b.actionId);
      } catch (err) {
        logger.error({ err: err.message }, 'could not lift unknown block on agent');
      }
    }
  }
  if (ended.length || lifted.length) {
    await audit(null, 'action.reconciled', { actor: { kind: 'system' }, details: { ended, liftedOnAgent: lifted } });
  }
  return { ended, liftedOnAgent: lifted };
}

let timer;
export function startContainmentJob(intervalMs = 15_000) {
  let n = 0;
  reconcile().catch(() => {});
  timer = setInterval(() => {
    n += 1;
    tick().catch((err) => logger.error({ err: err.message }, 'containment tick failed'));
    if (n % 4 === 0) reconcile().catch(() => {});
  }, intervalMs);
  timer.unref();
}
export const stopContainmentJob = () => clearInterval(timer);
