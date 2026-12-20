// Incident correlation and severity rules (Milestone 7).
//
// Correlation rules, applied to each new detection in order:
//   1. ACTOR: the acting host is the flow's source IP, or the host of a host anomaly.
//      If an active incident (same data source) about that host was last active
//      within XENONET_INCIDENT_WINDOW_MINUTES, the detection joins it.
//   2. TARGET: a host anomaly on a host that is a TARGET of such an incident joins
//      that incident (e.g. the scanned machine suddenly receiving 200 connections).
//   3. Otherwise a new incident is opened.
//   Host anomalies carry only counts, not who talked to whom. For a flagged host that
//   SENT more flows than it received in that window, the hosts it contacted are looked
//   up in the stored flows and recorded as the incident's targets (so rule 2 can find
//   the victim even when only the host baseline is running).
// A false-positive incident with an active suppression keeps absorbing the same
// host's detections quietly (rule 1), so analysts are not re-alerted.
// Simulation, replay and live data never mix in one incident.
//
// This runs inside the serial detection queue, so there are no concurrent updates.
import { env } from '../config/env.js';
import { Detection } from '../models/Detection.js';
import {
  ACTIVE_STATUSES, Incident, MAX_EVENTS, MAX_PORTS, MAX_TARGETS, incidentRef,
} from '../models/Incident.js';
import { nextSeq } from '../models/Counter.js';
import { NetworkEvent } from '../models/NetworkEvent.js';
import { emit } from '../sockets/index.js';

// Explicit order (not derived from SEVERITIES, whose order is a display concern).
const ORDER = ['low', 'medium', 'high', 'critical'];
const RANK = Object.fromEntries(ORDER.map((s, i) => [s, i])); // low 0 … critical 3
const byRank = (r) => ORDER[Math.max(0, Math.min(ORDER.length - 1, r))];
export const ESCALATION = { volume: 100, breadth: 10 };

const FAMILY_TEXT = {
  PortScan: 'Port scan', BruteForce: 'Login brute force', DoS: 'Denial-of-service traffic', DDoS: 'DDoS traffic',
  WebAttack: 'Web attack', Bot: 'Botnet-like traffic', Infiltration: 'Possible infiltration', Heartbleed: 'Heartbleed exploit attempt',
};

const plain = (m) => (m instanceof Map ? Object.fromEntries(m) : { ...(m ?? {}) });

// ── severity: the highest detection severity, escalated by fixed, listed rules ──
export function computeSeverity(inc) {
  const counts = inc.countsBySeverity;
  const base = [...ORDER].reverse().find((s) => (counts[s] ?? 0) > 0) ?? 'low';
  const reasons = [`Highest detection severity: ${base}`];
  let rank = RANK[base];

  const breadthRules = [];
  if (inc.detectionCount >= ESCALATION.volume) breadthRules.push(`${inc.detectionCount} detections (≥ ${ESCALATION.volume})`);
  const targetCount = inc.targets.length;
  if (targetCount >= ESCALATION.breadth) breadthRules.push(`${targetCount}${inc.otherTargetDetections ? '+' : ''} targets (≥ ${ESCALATION.breadth})`);
  if (inc.kinds.flow > 0 && inc.kinds.hostActor > 0) breadthRules.push('both models agree: flow classifier and host baseline flagged this host');
  if (breadthRules.length) {
    rank += 1;
    reasons.push(`+1 level: ${breadthRules.join('; ')}`);
  }

  // Progression: reconnaissance followed by a different attack = an attack moving forward.
  const first = plain(inc.labelFirstSeen);
  const scanAt = first.PortScan ? new Date(first.PortScan) : null;
  const later = Object.entries(first).filter(([l, at]) => !['PortScan', 'Anomaly'].includes(l) && scanAt && new Date(at) > scanAt);
  if (later.length) {
    rank += 1;
    reasons.push(`+1 level: port scan followed by ${later.map(([l]) => FAMILY_TEXT[l] ?? l).join(', ')} (attack progression)`);
  }
  const computed = byRank(rank);
  if (inc.severityOverride?.level) {
    return {
      base, severity: inc.severityOverride.level,
      reasons: [...reasons, `Rules give ${computed}; set to ${inc.severityOverride.level} by ${inc.severityOverride.by}: ${inc.severityOverride.reason}`],
    };
  }
  return { base, severity: computed, reasons };
}

// ── title: what happened, from whom, to whom ──
export function makeTitle(inc) {
  const labels = Object.entries(plain(inc.countsByLabel)).filter(([l]) => l !== 'Anomaly').sort((a, b) => b[1] - a[1]);
  const what = labels.length
    ? labels.slice(0, 2).map(([l], i) => (i === 0 ? FAMILY_TEXT[l] ?? l : (FAMILY_TEXT[l] ?? l).toLowerCase())).join(' and ')
    : null;
  if (!what) return `Unusual behaviour of ${inc.primaryIp}`;
  const n = inc.targets.length + (inc.otherTargetDetections ? 1 : 0);
  const to = n === 1 ? ` against ${inc.targets[0].ip}` : n > 1 ? ` against ${inc.targets.length}${inc.otherTargetDetections ? '+' : ''} hosts` : '';
  return `${what} from ${inc.primaryIp}${to}`;
}

// Flows are counted in a host window when the agent exports them, which can be up to
// the idle timeout (30 s) after they ended; hence the slack before windowStart.
const PEER_SLACK_MS = 35_000;
const MAX_PEERS = 10;

export async function hostPeers(d) {
  const endTs = { $gte: new Date(d.windowStart.getTime() - PEER_SLACK_MS), $lte: d.windowEnd };
  const scope = { source: d.source, agentId: d.agentId, endTs };
  const [out, inCount] = await Promise.all([
    NetworkEvent.aggregate([
      { $match: { ...scope, srcIp: d.hostIp } },
      { $group: { _id: '$dstIp', flows: { $sum: 1 } } },
      { $sort: { flows: -1, _id: 1 } },
    ]),
    NetworkEvent.countDocuments({ ...scope, dstIp: d.hostIp }),
  ]);
  const outCount = out.reduce((n, r) => n + r.flows, 0);
  return {
    outCount, inCount,
    // only an outbound-dominant host is "acting"; a busy server's clients are not its targets
    peers: outCount > inCount ? out.filter((r) => r._id !== d.hostIp).slice(0, MAX_PEERS).map((r) => ({ ip: r._id, flows: r.flows })) : [],
  };
}

function addTarget(inc, ip, at, { detections = 0, flows = 0 }) {
  if (ip === inc.primaryIp) return;
  const t = inc.targets.find((x) => x.ip === ip);
  if (t) {
    t.detections += detections;
    t.flows = (t.flows ?? 0) + flows;
  } else if (inc.targets.length < MAX_TARGETS) inc.targets.push({ ip, detections, flows, firstSeen: at });
  else inc.otherTargetDetections += detections;
}

function addDetection(inc, d, role, peers = []) {
  inc.detectionCount += 1;
  inc.countsBySeverity[d.severity] = (inc.countsBySeverity[d.severity] ?? 0) + 1;
  inc.countsByLabel.set(d.label, (inc.countsByLabel.get(d.label) ?? 0) + 1);
  if (!inc.labelFirstSeen.get(d.label) || d.observedAt < inc.labelFirstSeen.get(d.label)) inc.labelFirstSeen.set(d.label, d.observedAt);
  if (d.kind === 'flow') inc.kinds.flow += 1;
  else if (role === 'actor') inc.kinds.hostActor += 1;
  else inc.kinds.hostTarget += 1;

  const target = d.kind === 'flow' ? d.dstIp : role === 'target' ? d.hostIp : null;
  if (target) addTarget(inc, target, d.observedAt, { detections: 1 });
  if (d.kind === 'host' && role === 'actor') for (const p of peers) addTarget(inc, p.ip, d.observedAt, { flows: p.flows });
  if (d.kind === 'flow' && d.dstPort != null && !inc.ports.includes(d.dstPort)) {
    if (inc.ports.length < MAX_PORTS) inc.ports.push(d.dstPort);
    else inc.portsTruncated = true;
  }
  if (d.observedAt < inc.firstSeen) inc.firstSeen = d.observedAt;
  if (d.observedAt > inc.lastSeen) inc.lastSeen = d.observedAt;
}

export function pushEvent(inc, event) {
  inc.events.push({ at: new Date(), actor: { kind: 'system' }, ...event });
  if (inc.events.length > MAX_EVENTS) inc.events.splice(1, inc.events.length - MAX_EVENTS); // keep "created"
}

const summarize = (dets) => Object.entries(dets.reduce((m, d) => ({ ...m, [d.label]: (m[d.label] ?? 0) + 1 }), {}))
  .map(([l, n]) => `${l} ${n}`).join(', ');

// Recompute title + severity; record changes as events.
export function refresh(inc) {
  const { base, severity, reasons } = computeSeverity(inc);
  const previous = inc.severity;
  inc.severityBase = base;
  inc.severityReasons = reasons;
  if (previous && previous !== severity) {
    pushEvent(inc, { type: 'severity_changed', message: `Severity ${previous} → ${severity}`, details: { from: previous, to: severity, reasons } });
  }
  inc.severity = severity;
  inc.severityRank = RANK[severity];
  const title = makeTitle(inc);
  if (inc.title && inc.title !== title) pushEvent(inc, { type: 'title_changed', message: `Title: ${title}`, details: { from: inc.title } });
  inc.title = title;
}

export async function correlate(detections) {
  if (!detections.length) return [];
  const windowMs = env.XENONET_INCIDENT_WINDOW_MINUTES * 60_000;
  // Who did each flagged host talk to? (host anomalies only)
  const peers = new Map();
  for (const d of detections) if (d.kind === 'host') peers.set(d, await hostPeers(d));
  // Flows first, then the most outbound-heavy hosts, so a victim's anomaly in the same
  // batch finds the attacker's incident instead of opening its own.
  const actorScore = (d) => (d.kind === 'flow' ? Infinity : peers.get(d).outCount - peers.get(d).inCount);
  const sorted = [...detections].sort((a, b) => actorScore(b) - actorScore(a) || a.observedAt - b.observedAt);
  const touched = new Map(); // key -> { inc, isNew, added: [{d, role}] }
  const keyOf = (inc) => String(inc._id);

  const inMemory = (pred) => [...touched.values()].map((t) => t.inc).find(pred);

  async function actorIncident(source, ip, at) {
    const since = new Date(at - windowMs);
    const mem = inMemory((i) => i.source === source && i.primaryIp === ip && i.lastSeen >= since
      && (ACTIVE_STATUSES.includes(i.status) || (i.status === 'false_positive' && i.suppressUntil > new Date())));
    if (mem) return mem;
    return Incident.findOne({
      source, primaryIp: ip, lastSeen: { $gte: since },
      $or: [{ status: { $in: ACTIVE_STATUSES } }, { status: 'false_positive', suppressUntil: { $gt: new Date() } }],
    }).sort({ lastSeen: -1 });
  }

  async function targetIncident(source, ip, at) {
    const since = new Date(at - windowMs);
    const mem = inMemory((i) => i.source === source && ACTIVE_STATUSES.includes(i.status) && i.lastSeen >= since
      && i.targets.some((t) => t.ip === ip));
    if (mem) return mem;
    return Incident.findOne({ source, status: { $in: ACTIVE_STATUSES }, 'targets.ip': ip, lastSeen: { $gte: since } }).sort({ lastSeen: -1 });
  }

  for (const d of sorted) {
    const actorIp = d.kind === 'flow' ? d.srcIp : d.hostIp;
    let role = 'actor';
    let inc = await actorIncident(d.source, actorIp, d.observedAt);
    if (!inc && d.kind === 'host') {
      inc = await targetIncident(d.source, actorIp, d.observedAt);
      if (inc) role = 'target';
    }
    let isNew = false;
    if (!inc) {
      const earlier = await Incident.findOne({ source: d.source, primaryIp: actorIp }).sort({ lastSeen: -1 }).select('_id');
      // title and severity are filled in by refresh() below
      inc = new Incident({
        number: await nextSeq('incident'), source: d.source, primaryIp: actorIp,
        firstSeen: d.observedAt, lastSeen: d.observedAt, relatedIncident: earlier?._id,
      });
      isNew = true;
    }
    addDetection(inc, d, role, peers.get(d)?.peers);
    const t = touched.get(keyOf(inc)) ?? { inc, isNew, added: [] };
    t.added.push({ d, role });
    touched.set(keyOf(inc), t);
  }

  const results = [];
  for (const t of touched.values()) {
    const { inc } = t;
    const quiet = inc.status === 'false_positive';
    const rankBefore = t.isNew ? null : inc.severityRank;
    if (t.isNew) {
      refresh(inc);
      pushEvent(inc, {
        type: 'created',
        message: `Opened from ${t.added.length} detection${t.added.length === 1 ? '' : 's'}: ${summarize(t.added.map((a) => a.d))}`,
      });
    } else {
      pushEvent(inc, {
        type: 'detections_added',
        message: `+${t.added.length} detection${t.added.length === 1 ? '' : 's'}: ${summarize(t.added.map((a) => a.d))}`
          + (quiet ? ' (absorbed: marked false positive, suppression active)' : ''),
        details: { roles: { target: t.added.filter((a) => a.role === 'target').length } },
      });
      refresh(inc);
    }
    await inc.save();
    const ops = ['actor', 'target'].map((role) => ({
      updateMany: { filter: { _id: { $in: t.added.filter((a) => a.role === role).map((a) => a.d._id) } }, update: { $set: { incidentId: inc._id, incidentRole: role } } },
    }));
    await Detection.bulkWrite(ops);
    results.push({
      id: inc._id, ref: incidentRef(inc.number), isNew: t.isNew, added: t.added.length, severity: inc.severity, quiet,
      escalated: !t.isNew && inc.severityRank > rankBefore,
    });
  }
  const visible = results.filter((r) => !r.quiet);
  if (visible.length) emit('incidents:changed', { incidents: visible });
  return results;
}
