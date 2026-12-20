// Reports (Milestone 10): computed from stored data only, at request time.
// Every report states which data sources it covers; anything built from
// simulated or replayed traffic is labelled as such.
import { env } from '../config/env.js';
import { AuditLog } from '../models/AuditLog.js';
import { AutomationRun } from '../models/AutomationRule.js';
import { Detection } from '../models/Detection.js';
import { Device } from '../models/Device.js';
import { DiagnosticResult } from '../models/DiagnosticResult.js';
import { Incident, incidentRef } from '../models/Incident.js';
import { Investigation } from '../models/Investigation.js';
import { ResponseAction } from '../models/ResponseAction.js';
import { internalRequest } from './clients/internalHttp.js';
import { HttpError } from '../utils/httpError.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const DAY = 24 * 60 * 60 * 1000;
const median = (xs) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};
// "+05:30" from a browser's getTimezoneOffset() (minutes WEST of UTC, so IST = -330)
export function tzString(offsetMinutes = 0) {
  const east = -offsetMinutes;
  const sign = east >= 0 ? '+' : '-';
  const a = Math.abs(east);
  return `${sign}${String(Math.floor(a / 60)).padStart(2, '0')}:${String(a % 60).padStart(2, '0')}`;
}

async function modelStatus() {
  try {
    const { data } = await internalRequest(env.XENONET_AI_ENGINE_URL, '/models', { timeoutMs: 4000 });
    const lab = data.flowClassifier?.labEvaluation;
    return {
      reachable: true,
      flowClassifier: data.flowClassifier?.available ? { trained: true, trainedAt: data.flowClassifier.trainedAt, labTested: Boolean(lab?.matchesCurrentModel) } : { trained: false },
      hostBaseline: data.hostBaseline?.available ? { trained: true, trainedAt: data.hostBaseline.trainedAt, source: data.hostBaseline.source ?? null } : { trained: false },
    };
  } catch {
    return { reachable: false };
  }
}

export async function summary({ days, source, tzOffset = 0, by }) {
  const until = new Date();
  const since = new Date(until.getTime() - days * DAY);
  const src = source ? { source } : {};
  const tz = tzString(tzOffset);
  const opened = { ...src, createdAt: { $gte: since, $lte: until } };

  const [bySev, byStatus, bySource, perDay, topHosts, resolved, activeNow] = await Promise.all([
    Incident.aggregate([{ $match: opened }, { $group: { _id: '$severity', n: { $sum: 1 } } }]),
    Incident.aggregate([{ $match: opened }, { $group: { _id: '$status', n: { $sum: 1 } } }]),
    Incident.aggregate([{ $match: { createdAt: opened.createdAt } }, { $group: { _id: '$source', n: { $sum: 1 } } }]),
    Incident.aggregate([
      { $match: opened },
      { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt', timezone: tz } }, n: { $sum: 1 } } },
    ]),
    Incident.aggregate([
      { $match: opened },
      { $group: { _id: '$primaryIp', incidents: { $sum: 1 }, detections: { $sum: '$detectionCount' }, maxRank: { $max: '$severityRank' }, sources: { $addToSet: '$source' }, last: { $max: '$lastSeen' } } },
      { $sort: { incidents: -1, detections: -1 } },
      { $limit: 10 },
    ]),
    Incident.find({ ...src, status: { $in: ['resolved', 'false_positive'] }, 'resolution.at': { $gte: since, $lte: until } }, { firstSeen: 1, createdAt: 1, resolution: 1, status: 1 }).lean(),
    Incident.countDocuments({ ...src, status: { $in: ['open', 'investigating', 'contained'] } }),
  ]);

  const [detByLabel, actions, runs, investigations, diags, models] = await Promise.all([
    Detection.aggregate([
      { $match: { ...src, observedAt: { $gte: since, $lte: until } } },
      { $group: { _id: { label: '$label', kind: '$kind' }, n: { $sum: 1 } } },
    ]),
    ResponseAction.aggregate([
      { $match: { ...src, createdAt: { $gte: since, $lte: until } } },
      { $group: { _id: { status: '$status', simulated: '$simulated' }, n: { $sum: 1 } } },
    ]),
    AutomationRun.countDocuments({ createdAt: { $gte: since, $lte: until } }),
    Investigation.countDocuments({ ...src, createdAt: { $gte: since, $lte: until } }),
    DiagnosticResult.aggregate([{ $match: { startedAt: { $gte: since, $lte: until } } }, { $group: { _id: '$status', n: { $sum: 1 } } }]),
    modelStatus(),
  ]);

  // every day in the range, including days without incidents
  const counts = Object.fromEntries(perDay.map((d) => [d._id, d.n]));
  const daily = [];
  const fmt = new Intl.DateTimeFormat('en-CA', { timeZone: 'UTC', year: 'numeric', month: '2-digit', day: '2-digit' });
  for (let t = since.getTime(); t <= until.getTime() + DAY; t += DAY) {
    const day = fmt.format(new Date(t - tzOffset * 60_000));
    if (!daily.some((d) => d.day === day)) daily.push({ day, incidents: counts[day] ?? 0 });
  }
  const lastDay = fmt.format(new Date(until.getTime() - tzOffset * 60_000));
  while (daily.length && daily.at(-1).day > lastDay) daily.pop();

  const labels = {};
  for (const d of detByLabel) {
    labels[d._id.label] ??= { label: d._id.label, total: 0, flow: 0, host: 0 };
    labels[d._id.label].total += d.n;
    labels[d._id.label][d._id.kind] += d.n;
  }
  const hours = resolved.map((i) => (new Date(i.resolution.at) - new Date(i.createdAt)) / 3_600_000);
  const sourceCounts = Object.fromEntries(bySource.map((s) => [s._id, s.n]));
  const coveredSources = source ? [source] : Object.keys(sourceCounts);

  return {
    generatedAt: until.toISOString(),
    generatedBy: by,
    range: { since: since.toISOString(), until: until.toISOString(), days, timezone: tz },
    filter: { source: source ?? 'all' },
    dataSources: { counts: sourceCounts, covered: coveredSources, containsSimulation: coveredSources.includes('simulation') && (sourceCounts.simulation ?? 0) > 0 },
    incidents: {
      opened: bySev.reduce((s, x) => s + x.n, 0),
      activeNow,
      bySeverity: Object.fromEntries(SEVERITIES.map((s) => [s, bySev.find((x) => x._id === s)?.n ?? 0])),
      byStatus: Object.fromEntries(byStatus.map((x) => [x._id, x.n])),
      daily,
      resolved: resolved.filter((i) => i.status === 'resolved').length,
      falsePositives: resolved.filter((i) => i.status === 'false_positive').length,
      medianHoursToClose: hours.length ? Math.round(median(hours) * 10) / 10 : null,
      medianMinutesToClose: hours.length ? Math.round(median(hours) * 60) : null,
    },
    topSources: topHosts.map((h) => ({ ip: h._id, incidents: h.incidents, detections: h.detections, maxSeverity: ['low', 'medium', 'high', 'critical'][h.maxRank] ?? 'low', sources: h.sources, lastSeen: h.last })),
    detections: { total: detByLabel.reduce((s, d) => s + d.n, 0), byLabel: Object.values(labels).sort((a, b) => b.total - a.total), retentionDays: 30 },
    containment: {
      requested: actions.reduce((s, a) => s + a.n, 0),
      simulated: actions.filter((a) => a._id.simulated).reduce((s, a) => s + a.n, 0),
      byStatus: actions.reduce((m, a) => ({ ...m, [a._id.status]: (m[a._id.status] ?? 0) + a.n }), {}),
    },
    automation: { ruleRuns: runs },
    investigations,
    diagnostics: Object.fromEntries(diags.map((d) => [d._id, d.n])),
    models,
  };
}

export async function incidentReport(id) {
  const inc = await Incident.findById(id).lean({ flattenMaps: true });
  if (!inc) throw new HttpError(404, 'Incident not found');
  const ips = [inc.primaryIp, ...(inc.targets ?? []).slice(0, 20).map((t) => t.ip)];
  const [byLabel, stored, devices, investigation, actions, runs, investigationIds] = await Promise.all([
    Detection.aggregate([{ $match: { incidentId: inc._id } }, { $group: { _id: { label: '$label', kind: '$kind', severity: '$severity' }, n: { $sum: 1 }, first: { $min: '$observedAt' }, last: { $max: '$observedAt' } } }]),
    Detection.countDocuments({ incidentId: inc._id }),
    Device.find({ ip: { $in: ips }, source: inc.source }, { ip: 1, hostname: 1, label: 1, mac: 1, isSelf: 1, isGateway: 1, status: 1, lastSeen: 1 }).lean(),
    Investigation.findOne({ incidentId: inc._id }).sort({ createdAt: -1 }).lean(),
    ResponseAction.find({ incidentId: inc._id }).sort({ createdAt: 1 }).lean(),
    AutomationRun.find({ incidentId: inc._id }).sort({ createdAt: 1 }).lean(),
    Investigation.find({ incidentId: inc._id }, { _id: 1 }).lean(),
  ]);
  // incident entries use its reference, investigation/containment entries their own ids
  const targets = [inc._id, incidentRef(inc.number), ...actions.map((a) => a._id), ...investigationIds.map((x) => x._id)].map(String);
  const audit = await AuditLog.find({ target: { $in: targets } }).sort({ ts: 1 }).limit(300).lean();
  return {
    generatedAt: new Date().toISOString(),
    incident: { ...inc, ref: incidentRef(inc.number), events: [...(inc.events ?? [])].sort((a, b) => new Date(a.at) - new Date(b.at)) },
    detections: { stored, byLabel: byLabel.map((d) => ({ ...d._id, n: d.n, first: d.first, last: d.last })) },
    hosts: ips.map((ip) => ({ ip, role: ip === inc.primaryIp ? 'source' : 'target', device: devices.find((d) => d.ip === ip) ?? null })),
    investigation: investigation && {
      id: investigation._id, createdAt: investigation.createdAt, createdBy: investigation.createdBy, provider: investigation.provider,
      isMock: investigation.isMock, report: investigation.report, validation: investigation.validation, evidence: investigation.evidence,
    },
    containment: actions,
    automation: runs,
    audit: audit.map((a) => ({ at: a.ts, action: a.action, outcome: a.outcome, actor: a.actor?.email ?? a.actor?.kind })),
  };
}

// ── Markdown ──
export const durationText = (min) => (min == null ? '—' : min < 60 ? `${min} min` : min < 2880 ? `${Math.round(min / 6) / 10} h` : `${Math.round(min / 144) / 10} days`);
const cell = (v) => String(v ?? '—').replaceAll('|', '\\|').replaceAll('\n', ' ');
const table = (head, rows) => (rows.length
  ? [`| ${head.join(' | ')} |`, `|${head.map(() => '---').join('|')}|`, ...rows.map((r) => `| ${r.map(cell).join(' | ')} |`)].join('\n')
  : '_None._');
const dt = (d) => (d ? new Date(d).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : '—');

function sourceBanner(sources) {
  const notes = [];
  if (sources.includes('simulation')) notes.push('> **Contains SIMULATED data** generated by the XenoNet simulator: those hosts and events are not real.');
  if (sources.includes('replay')) notes.push('> **Contains REPLAYED data** from a recorded capture: timestamps come from the recording.');
  return notes.join('\n');
}

export function summaryMarkdown(s) {
  const lines = [
    `# XenoNet security summary: last ${s.range.days} day${s.range.days === 1 ? '' : 's'}`,
    '',
    `Period: ${dt(s.range.since)} to ${dt(s.range.until)} · data: ${s.filter.source} · generated ${dt(s.generatedAt)} by ${s.generatedBy}`,
    '',
    sourceBanner(s.dataSources.covered),
    '',
    '## Incidents',
    '',
    table(['Opened', 'Active now', 'Resolved', 'False positives', 'Median time to close'],
      [[s.incidents.opened, s.incidents.activeNow, s.incidents.resolved, s.incidents.falsePositives, durationText(s.incidents.medianMinutesToClose)]]),
    '',
    table(['Severity', 'Opened'], SEVERITIES.map((k) => [k, s.incidents.bySeverity[k]])),
    '',
    '### Per day',
    '',
    table(['Day', 'Incidents opened'], s.incidents.daily.map((d) => [d.day, d.incidents])),
    '',
    '## Most active source hosts',
    '',
    table(['Host', 'Incidents', 'Detections', 'Highest severity', 'Data', 'Last seen'], s.topSources.map((h) => [h.ip, h.incidents, h.detections, h.maxSeverity, h.sources.join(', '), dt(h.lastSeen)])),
    '',
    '## Detections',
    '',
    `${s.detections.total} detections in the period (detections are kept ${s.detections.retentionDays} days).`,
    '',
    table(['Type', 'Total', 'Flow classifier', 'Host baseline'], s.detections.byLabel.map((d) => [d.label, d.total, d.flow, d.host])),
    '',
    '## Response',
    '',
    table(['Containment requests', 'of which simulated', 'Rule runs', 'AI investigations'], [[s.containment.requested, s.containment.simulated, s.automation.ruleRuns, s.investigations]]),
    '',
    table(['Containment outcome', 'Count'], Object.entries(s.containment.byStatus).map(([k, v]) => [k.replace('_', ' '), v])),
    '',
    table(['Diagnostic result', 'Count'], Object.entries(s.diagnostics).map(([k, v]) => [k, v])),
    '',
    '## Detection models',
    '',
    s.models.reachable
      ? `- Flow classifier: ${s.models.flowClassifier.trained ? `trained ${dt(s.models.flowClassifier.trainedAt)}${s.models.flowClassifier.labTested ? ', lab-tested on this network' : ', NOT yet tested on traffic from this network'}` : 'not trained'}\n`
        + `- Host baseline: ${s.models.hostBaseline.trained ? `trained ${dt(s.models.hostBaseline.trainedAt)} on ${s.models.hostBaseline.source ?? 'unknown'} data` : 'not trained'}`
      : '- The AI engine was not reachable when this report was generated.',
    '',
    '---',
    'Detections are model outputs for review, not confirmed attacks. Generated by XenoNet from stored data.',
  ];
  return lines.join('\n');
}

export function incidentMarkdown(r) {
  const i = r.incident;
  const inv = r.investigation;
  const lines = [
    `# ${i.ref}: ${i.title}`,
    '',
    `Severity **${i.severity}** · status **${i.status.replace('_', ' ')}** · data **${i.source}** · generated ${dt(r.generatedAt)}`,
    '',
    sourceBanner([i.source]),
    '',
    table(['First seen', 'Last seen', 'Detections', 'Source host', 'Assigned to'], [[dt(i.firstSeen), dt(i.lastSeen), i.detectionCount, i.primaryIp, i.assignedTo?.name ?? '—']]),
    '',
    '## Why this severity',
    '',
    ...(i.severityReasons ?? []).map((x) => `- ${x}`),
    '',
    ...(i.resolution?.note ? ['## Decision', '', `${i.status === 'false_positive' ? 'False positive' : 'Resolved'} by ${i.resolution.by}, ${dt(i.resolution.at)}: ${i.resolution.note}`, ''] : []),
    '## Hosts',
    '',
    table(['Host', 'Role', 'Inventory'], r.hosts.map((h) => [h.ip, h.role, h.device ? [h.device.label, h.device.hostname, h.device.mac && `MAC ${h.device.mac}`, h.device.isSelf && 'this PC', h.device.isGateway && 'gateway'].filter(Boolean).join(', ') || 'in inventory' : 'not in inventory'])),
    '',
    '## Detections',
    '',
    `${i.detectionCount} in total; ${r.detections.stored} still stored (detections are kept 30 days).`,
    '',
    table(['Type', 'Model', 'Severity', 'Count', 'First', 'Last'], r.detections.byLabel.map((d) => [d.label, d.kind === 'flow' ? 'flow classifier' : 'host baseline', d.severity, d.n, dt(d.first), dt(d.last)])),
    '',
    '## AI investigation',
    '',
  ];
  if (inv) {
    const rep = inv.report;
    lines.push(
      `Latest run ${dt(inv.createdAt)} by ${inv.createdBy?.name ?? '—'}; writer: ${inv.isMock ? 'mock provider (fixed rules, not an AI model)' : inv.provider}; `
        + `grounding check: ${inv.validation?.passed ? 'every statement supported' : `${inv.validation?.removed ?? 0} unsupported statement(s) removed`}.`,
      '',
      ...(rep.summary ? [`**Summary:** ${rep.summary.text} [${rep.summary.evidence.join(', ')}]`, ''] : []),
      '**Findings**', '', ...rep.findings.map((f) => `- ${f.text} [${f.evidence.join(', ')}]`), '',
      '**Hypotheses** (possible explanations, not conclusions)', '',
      ...rep.hypotheses.map((h) => `- (${h.likelihood}) ${h.text} [${h.evidence.join(', ')}]${h.against?.length ? ` Against: ${h.against.join(' ')}` : ''}`), '',
      '**Limitations**', '', ...rep.limitations.map((l) => `- ${l}`), '',
      '**Evidence**', '', table(['Id', 'Kind', 'Title'], (inv.evidence ?? []).map((e) => [e.id, e.kind, e.title])), '',
    );
  } else {
    lines.push('_No investigation was run._', '');
  }
  lines.push(
    '## Containment',
    '',
    table(['Requested', 'Address', 'Minutes', 'Simulated', 'Outcome', 'Requested by', 'Decided by', 'Ended'],
      r.containment.map((a) => [dt(a.createdAt), a.target, a.durationMinutes, a.simulated ? 'yes' : 'no', a.status.replace('_', ' '), a.requestedBy?.name, a.decidedBy?.name ?? '—', a.endedAt ? dt(a.endedAt) : a.error ?? '—'])),
    '',
    '## Automation',
    '',
    table(['When', 'Rule', 'Trigger', 'Results'], r.automation.map((x) => [dt(x.createdAt), x.ruleName, x.event.replace('incident_', ''), x.results.map((y) => `${y.type}: ${y.outcome}`).join('; ')])),
    '',
    '## Timeline',
    '',
    table(['When', 'Who', 'What'], i.events.map((e) => [dt(e.at), e.actor?.kind === 'user' ? e.actor.name : e.actor?.name ?? 'XenoNet', e.message])),
    '',
    '## Audit log entries',
    '',
    table(['When', 'Action', 'Outcome', 'Actor'], r.audit.map((a) => [dt(a.at), a.action, a.outcome, a.actor])),
    '',
    '---',
    'Detections are model outputs for review, not confirmed attacks. Generated by XenoNet from stored data.',
  );
  return lines.join('\n');
}
