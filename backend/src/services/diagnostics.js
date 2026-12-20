// Runs diagnostics through the agent and stores every result as evidence.
// Long tests (traceroute takes up to a minute) run in the background: the API
// answers immediately with a "running" record and Socket.IO announces the result.
import { env } from '../config/env.js';
import { DiagnosticResult } from '../models/DiagnosticResult.js';
import { internalRequest } from './clients/internalHttp.js';
import { upsertAgentDevices } from './devices.js';
import { audit } from './audit.js';
import { emit } from '../sockets/index.js';
import { HttpError } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';

const TIMEOUTS_MS = { traceroute: 150_000, connectivity: 120_000, ping: 60_000, default: 30_000 };

// `system` (optional): { name } when an automation rule, not a person, requests it.
export async function startDiagnostic({ test, target, options }, req, system = null) {
  const doc = await DiagnosticResult.create({
    test,
    target,
    options,
    requestedBy: system ? { email: system.name, kind: 'system' } : { userId: req.user.id, email: req.user.email, kind: 'user' },
  });
  await audit(req, 'diagnostic.run', {
    target: doc._id.toString(), details: { test, target }, ...(system ? { actor: { kind: 'system', email: system.name } } : {}),
  });
  emit('diagnostic:started', { id: doc._id, test, target });

  // Not awaited: runs in the background.
  runOnAgent(doc).catch((err) => logger.error({ err: err.message }, 'diagnostic crashed'));
  return doc;
}

async function runOnAgent(doc) {
  const started = Date.now();
  let update;
  try {
    const { data } = await internalRequest(env.XENONET_AGENT_URL, '/diagnostics/run', {
      method: 'POST',
      body: { test: doc.test, target: doc.target ?? '', options: doc.options ?? {} },
      timeoutMs: TIMEOUTS_MS[doc.test] ?? TIMEOUTS_MS.default,
    });
    update = {
      status: data.status,
      observed: data.observed,
      measurements: data.measurements,
      raw: data.raw?.slice(-4000),
      target: data.target ?? doc.target,
    };
  } catch (err) {
    const reason = err.name === 'TimeoutError' ? 'agent did not answer in time'
      : err.cause?.code === 'ECONNREFUSED' ? 'agent is not running' : err.message;
    update = { status: 'error', observed: `Diagnostic could not run: ${reason}` };
  }
  Object.assign(update, { finishedAt: new Date(), durationMs: Date.now() - started });
  const saved = await DiagnosticResult.findByIdAndUpdate(doc._id, update, { returnDocument: 'after' }).lean();
  emit('diagnostic:finished', saved);
}

/** ARP sweep (synchronous: a /24 takes ~2 s). The agent enforces the authorization rules. */
export async function runSweep(cidr, req) {
  let data;
  try {
    ({ data } = await internalRequest(env.XENONET_AGENT_URL, '/discovery/sweep', {
      method: 'POST',
      body: { cidr },
      timeoutMs: 30_000,
    }));
  } catch (err) {
    await audit(req, 'discovery.sweep', { outcome: 'failure', target: cidr, details: { reason: err.message } });
    if (err.status === 403) throw new HttpError(403, err.message);
    throw new HttpError(502, `Sweep failed: ${err.message}`);
  }
  const seenAt = new Date().toISOString();
  await upsertAgentDevices(data.agentId ?? 'agent', data.devices.map((d) => ({ ...d, seenAt })), 'arp_sweep');
  await audit(req, 'discovery.sweep', { target: cidr, details: { found: data.found, probed: data.probed } });
  return data;
}
