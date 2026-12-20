// Automation rules (Milestone 9): when an incident opens or escalates, matching
// enabled rules run their actions, each from a FIXED list:
//   add_note, assign, set_investigating      – incident bookkeeping
//   run_diagnostic (ping/tcp)                – live incidents only, normal diagnostics path
//   request_block                            – creates a block REQUEST; an admin must approve
// A rule fires at most once per incident and trigger (unique AutomationRun).
import { AutomationRule, AutomationRun } from '../models/AutomationRule.js';
import { Incident, incidentRef } from '../models/Incident.js';
import { User } from '../models/User.js';
import { runBody } from '../controllers/diagnosticsController.js';
import { startDiagnostic } from './diagnostics.js';
import { pushEvent, refresh } from './incidents.js';
import { requestBlock, systemPerson } from './responseActions.js';
import { audit } from './audit.js';
import { emit } from '../sockets/index.js';
import { logger } from '../utils/logger.js';

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };

export function ruleMatches(rule, inc) {
  const t = rule.trigger;
  if (RANK[inc.severity] < RANK[t.minSeverity ?? 'low']) return false;
  if (t.sources?.length && !t.sources.includes(inc.source)) return false;
  if (t.labels?.length) {
    const labels = inc.countsByLabel instanceof Map ? [...inc.countsByLabel.keys()] : Object.keys(inc.countsByLabel ?? {});
    if (!t.labels.some((l) => labels.includes(l))) return false;
  }
  return true;
}

function targetIp(inc, which) {
  if (which === 'top_target') return [...(inc.targets ?? [])].sort((a, b) => (b.detections ?? 0) - (a.detections ?? 0))[0]?.ip ?? null;
  return inc.primaryIp;
}

async function runAction(action, inc, rule) {
  const who = `Rule: ${rule.name}`;
  const p = action.params ?? {};
  switch (action.type) {
    case 'add_note':
      pushEvent(inc, { type: 'note', actor: { kind: 'system', name: who }, message: String(p.text ?? '').slice(0, 2000) });
      return { outcome: 'done', message: 'Note added' };
    case 'assign': {
      const u = await User.findOne({ _id: p.userId, active: true, role: { $in: ['analyst', 'admin'] } });
      if (!u) return { outcome: 'failed', message: 'The assignee is not an active analyst or admin' };
      if (inc.assignedTo?.id?.toString() === u._id.toString()) return { outcome: 'skipped', message: `Already assigned to ${u.name}` };
      inc.assignedTo = { id: u._id, name: u.name, email: u.email };
      pushEvent(inc, { type: 'assigned', actor: { kind: 'system', name: who }, message: `Assigned to ${u.name}` });
      return { outcome: 'done', message: `Assigned to ${u.name}` };
    }
    case 'set_investigating':
      if (inc.status !== 'open') return { outcome: 'skipped', message: `Status is ${inc.status}, not open` };
      inc.status = 'investigating';
      pushEvent(inc, { type: 'status_changed', actor: { kind: 'system', name: who }, message: 'Status: open → investigating' });
      return { outcome: 'done', message: 'Status set to investigating' };
    case 'run_diagnostic': {
      if (inc.source !== 'live') return { outcome: 'skipped', message: `Diagnostics only run for live incidents (this one is ${inc.source})` };
      const target = targetIp(inc, p.target);
      const parsed = runBody.safeParse({ test: p.test, target: target ?? '', options: p.test === 'tcp' ? { port: Number(p.port) } : {} });
      if (!target || !parsed.success) return { outcome: 'failed', message: 'The diagnostic is not valid for this incident' };
      const doc = await startDiagnostic(parsed.data, null, { name: who });
      return { outcome: 'done', message: `${p.test} ${target} started`, refId: doc._id.toString() };
    }
    case 'request_block': {
      const ip = targetIp(inc, 'source');
      const a = await requestBlock({
        incident: inc, ip, minutes: Number(p.durationMinutes), ruleId: rule._id, by: systemPerson(who), holdIncident: true,
        reason: `Automation rule "${rule.name}" (${incidentRef(inc.number)}, ${inc.severity})`,
      });
      return { outcome: 'done', message: `${a.simulated ? 'Simulated block' : 'Block'} of ${ip} requested: waiting for approval`, refId: a._id.toString() };
    }
    default:
      return { outcome: 'failed', message: `Unknown action ${action.type}` };
  }
}

/** Called after correlation with its results. Never throws. */
export async function runAutomation(results) {
  const events = results.filter((r) => !r.quiet && (r.isNew || r.escalated))
    .map((r) => ({ id: r.id, event: r.isNew ? 'incident_opened' : 'incident_escalated' }));
  if (!events.length) return [];
  const runs = [];
  for (const { id, event } of events) {
    let rules;
    try {
      rules = await AutomationRule.find({ enabled: true, 'trigger.event': event }).sort({ createdAt: 1 });
    } catch (err) {
      logger.error({ err: err.message }, 'automation: loading rules failed');
      return runs;
    }
    for (const rule of rules) {
      try {
        const inc = await Incident.findById(id);
        if (!inc || !ruleMatches(rule, inc)) continue;
        let run;
        try {
          run = await AutomationRun.create({ ruleId: rule._id, ruleName: rule.name, incidentId: inc._id, event, results: [] });
        } catch (err) {
          if (err.code === 11000) continue; // already fired for this incident and trigger
          throw err;
        }
        for (const action of rule.actions) {
          let r;
          try {
            r = await runAction(action, inc, rule);
          } catch (err) {
            r = { outcome: 'failed', message: err.message };
          }
          run.results.push({ type: action.type, ...r });
        }
        pushEvent(inc, {
          type: 'automation', actor: { kind: 'system', name: `Rule: ${rule.name}` },
          message: `Rule "${rule.name}" ran (${event.replace('incident_', '')}): ${run.results.map((x) => `${x.type} ${x.outcome}`).join(', ')}`,
          details: { ruleId: rule._id, runId: run._id },
        });
        refresh(inc);
        await inc.save();
        await run.save();
        await AutomationRule.updateOne({ _id: rule._id }, { $inc: { fireCount: 1 }, $set: { lastFiredAt: new Date() } });
        await audit(null, 'automation.fired', {
          target: rule._id.toString(), actor: { kind: 'system', email: `rule:${rule.name}` },
          details: { incident: inc._id.toString(), event, results: run.results },
        });
        emit('incidents:changed', { incidents: [{ id: inc._id, ref: incidentRef(inc.number) }] });
        runs.push(run);
      } catch (err) {
        logger.error({ err: err.message, rule: rule.name }, 'automation rule failed');
      }
    }
  }
  return runs;
}
