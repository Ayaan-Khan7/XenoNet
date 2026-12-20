// Runs the ML models on newly ingested data, in the background.
//
// Ingestion never waits for (or fails because of) the AI engine: batches are
// queued here and analysed one at a time. If the engine is down or has no model
// yet, analysis is skipped and the reason is visible in the status.
import mongoose from 'mongoose';
import { env } from '../config/env.js';
import { Detection } from '../models/Detection.js';
import { correlate } from './incidents.js';
import { runAutomation } from './automation.js';
import { internalRequest } from './clients/internalHttp.js';
import { emit } from '../sockets/index.js';
import { logger } from '../utils/logger.js';

const CHUNK = 2000;
const MAX_QUEUE = 50; // batches; beyond this we drop the oldest work (and count it)

// Rule-based severity, so it is predictable and explainable.
const FAMILY_SEVERITY = {
  DDoS: 'high', DoS: 'high', Heartbleed: 'critical', Infiltration: 'high', Bot: 'high',
  BruteForce: 'medium', WebAttack: 'medium', PortScan: 'medium',
};
export function flowSeverity(label, confidence) {
  const base = FAMILY_SEVERITY[label] ?? 'medium';
  if (confidence < 0.85) return base === 'critical' ? 'high' : base === 'high' ? 'medium' : 'low';
  return base;
}
// Host anomalies: both checks agreeing, or values far outside the baseline on several
// features, is stronger evidence than one borderline signal.
export function hostSeverity({ percentile, score, threshold, reasons = [], beyondRange = [] }) {
  const forest = reasons.includes('isolation_forest');
  if ((forest && beyondRange.length) || beyondRange.length >= 3) return 'high';
  if (beyondRange.length || (forest && percentile >= 99.9 && score > threshold * 1.05)) return 'medium';
  return 'low';
}

export const status = {
  enabled: env.XENONET_DETECTION_ENABLED,
  minConfidence: env.XENONET_DETECTION_MIN_CONFIDENCE,
  queued: 0,
  droppedBatches: 0,
  analysedFlows: 0,
  analysedWindows: 0,
  detections: 0,
  correlationErrors: 0,
  flowModel: { state: 'unknown', reason: null, at: null },
  hostModel: { state: 'unknown', reason: null, at: null },
};

const queue = [];
let running = false;

export function queueAnalysis(agentId, flows, hostWindows) {
  if (!status.enabled || (!flows.length && !hostWindows.length)) return;
  if (queue.length >= MAX_QUEUE) {
    queue.shift();
    status.droppedBatches += 1;
  }
  queue.push({ agentId, flows, hostWindows });
  status.queued = queue.length;
  if (!running) drain();
}

async function drain() {
  running = true;
  while (queue.length) {
    const job = queue.shift();
    status.queued = queue.length;
    try {
      await analyse(job);
    } catch (err) {
      logger.error({ err: err.message }, 'detection analysis failed');
    }
  }
  running = false;
}

// Wait until everything queued has been analysed (used by tests and shutdown).
export async function idle() {
  while (running || queue.length) await new Promise((r) => setTimeout(r, 20));
}

function modelState(target, err) {
  const at = new Date().toISOString();
  if (!err) Object.assign(target, { state: 'ok', reason: null, at });
  else if (err.status === 409) Object.assign(target, { state: 'not_trained', reason: err.message, at });
  else {
    const reason = err.name === 'TimeoutError' ? 'AI engine timed out'
      : err.cause?.code === 'ECONNREFUSED' ? 'AI engine is not running' : err.message;
    Object.assign(target, { state: 'error', reason, at });
  }
}

async function post(path, body) {
  return (await internalRequest(env.XENONET_AI_ENGINE_URL, path, { method: 'POST', body, timeoutMs: 30_000 })).data;
}

async function analyse({ agentId, flows, hostWindows }) {
  const found = [];

  for (let i = 0; i < flows.length; i += CHUNK) {
    const chunk = flows.slice(i, i + CHUNK);
    let res;
    try {
      res = await post('/predict/flows', { flows: chunk.map((f) => ({ id: f.flowId, features: f.features })) });
      modelState(status.flowModel, null);
    } catch (err) {
      modelState(status.flowModel, err);
      break;
    }
    status.analysedFlows += chunk.length;
    const byId = new Map(chunk.map((f) => [f.flowId, f]));
    for (const r of res.results) {
      if (r.label === 'BENIGN' || r.confidence < status.minConfidence) continue;
      const f = byId.get(r.id);
      found.push({
        kind: 'flow', model: 'flow_rf', modelTrainedAt: res.modelTrainedAt, refId: r.id, label: r.label, confidence: r.confidence,
        probabilities: r.probabilities, severity: flowSeverity(r.label, r.confidence), explanation: r.explanation,
        source: f.source, agentId, srcIp: f.srcIp, dstIp: f.dstIp, dstPort: f.dstPort, protocol: f.protocol,
        observedAt: new Date(f.endTs),
      });
    }
  }

  if (hostWindows.length) {
    const ref = (w) => `${agentId}|${w.hostIp}|${w.windowStart}`;
    try {
      const res = await post('/predict/host-windows', {
        windows: hostWindows.map((w) => ({ id: ref(w), hostIp: w.hostIp, features: w.features })),
      });
      modelState(status.hostModel, null);
      status.analysedWindows += hostWindows.length;
      const byRef = new Map(hostWindows.map((w) => [ref(w), w]));
      for (const r of res.results) {
        if (!r.isAnomaly) continue;
        const w = byRef.get(r.id);
        found.push({
          kind: 'host', model: 'host_iforest', modelTrainedAt: res.modelTrainedAt, refId: r.id, label: 'Anomaly', score: r.score, threshold: r.threshold,
          percentile: r.percentile, reasons: r.reasons ?? ['isolation_forest'], beyondRange: r.beyondRange ?? [],
          severity: hostSeverity(r), explanation: r.explanation,
          source: w.source, agentId, hostIp: w.hostIp, windowStart: new Date(w.windowStart), windowEnd: new Date(w.windowEnd),
          observedAt: new Date(w.windowEnd),
        });
      }
    } catch (err) {
      modelState(status.hostModel, err);
    }
  }

  if (!found.length) return;
  for (const d of found) d._id = new mongoose.Types.ObjectId(); // known ids, for incident linking
  let inserted = found;
  try {
    await Detection.insertMany(found, { ordered: false });
  } catch (err) {
    // Re-analysed data (agent retry): duplicates are expected and skipped.
    const dupes = new Set((err.writeErrors ?? []).filter((e) => (e.code ?? e.err?.code) === 11000).map((e) => e.index));
    if (dupes.size !== (err.writeErrors ?? []).length) throw err;
    inserted = found.filter((_, i) => !dupes.has(i));
  }
  status.detections += inserted.length;
  if (inserted.length) {
    emit('detections:new', {
      count: inserted.length,
      latest: inserted.slice(-10).map(({ kind, label, severity, source, srcIp, dstIp, hostIp, observedAt, confidence, percentile }) =>
        ({ kind, label, severity, source, srcIp, dstIp, hostIp, observedAt, confidence, percentile })),
    });
    // Group into incidents. A failure here must not lose the detections (already stored).
    let results = [];
    try {
      results = await correlate(inserted);
    } catch (err) {
      status.correlationErrors += 1;
      logger.error({ err: err.message }, 'incident correlation failed');
    }
    await runAutomation(results); // never throws
  }
}
