// Automation (Milestone 9): containment actions waiting for approval, active
// time-limited blocks, history, automation rules and what they did.
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { IconBolt, IconLock, IconPencil, IconPlus, IconTrash } from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Badge, SeverityBadge } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert } from '../components/ui/Feedback.jsx';
import { Select, TextArea, TextInput } from '../components/ui/Form.jsx';
import { Modal } from '../components/ui/Modal.jsx';
import { Table } from '../components/ui/Table.jsx';
import { formatDateTime, timeAgo } from '../utils/format.js';

export const ACTION_STATUS = {
  pending_approval: ['waiting for approval', 'yellow'], active: ['active', 'red'], expired: ['expired', 'gray'],
  rolled_back: ['lifted early', 'gray'], rejected: ['rejected', 'gray'], cancelled: ['cancelled', 'gray'], failed: ['failed', 'orange'],
};
export function ActionStatus({ s }) {
  const [label, color] = ACTION_STATUS[s] ?? [s, 'gray'];
  return <Badge color={color}>{label}</Badge>;
}

export function useNow(ms = 1000) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), ms); return () => clearInterval(t); }, [ms]);
  return now;
}
export function remaining(until, now) {
  const s = Math.max(0, Math.round((new Date(until) - now) / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h ? `${h} h ${m} min` : m ? `${m} min ${s % 60} s` : `${s} s`;
}

/** Approve / reject / withdraw / lift early, with the required notes. */
export function ActionDecision({ action, kind, onClose, onDone }) {
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => { setNote(''); setError(''); }, [action, kind]);
  if (!action) return null;
  const cfg = {
    approve: { title: `Approve: block ${action.target} for ${action.durationMinutes} min`, path: 'approve', button: 'Approve and apply', needsNote: false },
    reject: { title: `Reject the block of ${action.target}`, path: 'reject', button: 'Reject', needsNote: true },
    rollback: {
      title: action.status === 'active' ? `Lift the block of ${action.target} now` : `Withdraw the request for ${action.target}`,
      path: 'rollback', button: action.status === 'active' ? 'Lift now' : 'Withdraw', needsNote: true,
    },
  }[kind];
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api(`/actions/${action._id}/${cfg.path}`, { method: 'POST', body: { note } });
      onDone();
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened onClose={onClose} title={cfg.title} size="max-w-lg">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {kind === 'approve' && (action.simulated
          ? <Alert type="warning" title="Simulated">This incident comes from simulated traffic: the workflow runs, but nothing is sent to the agent and no firewall rule is created.</Alert>
          : <Alert type="warning" title="This changes Windows Firewall on this PC">
              The agent adds two rules blocking all traffic to and from {action.target}. They are removed automatically after {action.durationMinutes} minutes,
              or earlier with “Lift now”. Reason given: {action.reason}
            </Alert>)}
        <TextArea label={cfg.needsNote ? 'Reason' : 'Note (optional)'} required={cfg.needsNote} minLength={cfg.needsNote ? 3 : undefined}
          value={note} onChange={(e) => setNote(e.target.value)} description="Kept on the action, the incident timeline and the audit log." />
        {error && <Alert type="error">{error}</Alert>}
        <div className="flex justify-end gap-2">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={busy}>{cfg.button}</Button>
        </div>
      </form>
    </Modal>
  );
}

export function ActionRow({ a, now, canAct, isAdmin, onDecide }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-dark-4 p-3 text-sm">
      <IconLock size={16} className={a.status === 'active' ? 'text-brand-5' : 'text-dark-3'} />
      <span className="font-mono">{a.target}</span>
      <span className="text-dark-2">{a.durationMinutes} min</span>
      <ActionStatus s={a.status} />
      {a.simulated && <Badge color="yellow">simulated</Badge>}
      {a.incident && <Link className="font-mono text-xs text-brand-4 hover:underline" to={`/incidents/${a.incidentId}`}>{a.incident.ref}</Link>}
      <span className="text-dark-2">by {a.requestedBy?.name}</span>
      {a.status === 'pending_approval' && <span className="text-xs text-dark-2">approve within {remaining(a.approvalDeadline, now)}</span>}
      {a.status === 'active' && <span className="text-xs font-semibold text-dark-0">lifts in {remaining(a.expiresAt, now)}</span>}
      {a.error && <span className="text-xs text-warn">{a.error}</span>}
      {a.removalError && <span className="text-xs text-warn">could not lift yet: {a.removalError} (retrying; the agent also enforces the expiry)</span>}
      <span className="ml-auto flex gap-2">
        {a.status === 'pending_approval' && isAdmin && <Button size="xs" onClick={() => onDecide(a, 'approve')}>Approve…</Button>}
        {a.status === 'pending_approval' && isAdmin && <Button size="xs" variant="default" onClick={() => onDecide(a, 'reject')}>Reject…</Button>}
        {a.status === 'pending_approval' && canAct && <Button size="xs" variant="subtle" onClick={() => onDecide(a, 'rollback')}>Withdraw…</Button>}
        {a.status === 'active' && canAct && <Button size="xs" variant="default" onClick={() => onDecide(a, 'rollback')}>Lift now…</Button>}
      </span>
      <p className="basis-full text-xs text-dark-2">{a.reason}</p>
    </div>
  );
}

const EMPTY_ACTION = { add_note: { text: '' }, assign: { userId: '' }, set_investigating: {}, run_diagnostic: { test: 'ping', target: 'source' }, request_block: { durationMinutes: 30 } };
const ACTION_NAME = { add_note: 'Add a note', assign: 'Assign to', set_investigating: 'Set status to investigating', run_diagnostic: 'Run a diagnostic (live only)', request_block: 'Request a block (needs approval)' };
const blankRule = () => ({ name: '', description: '', enabled: true, trigger: { event: 'incident_opened', minSeverity: 'high', labels: [], sources: ['live'] }, actions: [{ type: 'add_note', params: { text: '' } }] });

function describeAction(a, users) {
  const p = a.params ?? {};
  switch (a.type) {
    case 'add_note': return `note “${p.text}”`;
    case 'assign': return `assign to ${users.find((u) => u.id === p.userId)?.name ?? 'a user'}`;
    case 'set_investigating': return 'set investigating';
    case 'run_diagnostic': return `${p.test} the ${p.target === 'source' ? 'source' : 'main target'}${p.port ? ` port ${p.port}` : ''}`;
    case 'request_block': return `request a ${p.durationMinutes}-min block of the source`;
    default: return a.type;
  }
}

function RuleEditor({ rule, users, maxBlock, onClose, onDone }) {
  const [r, setR] = useState(() => structuredClone(rule ?? blankRule()));
  const [labels, setLabels] = useState((rule?.trigger.labels ?? []).join(', '));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const set = (fn) => setR((x) => { const y = structuredClone(x); fn(y); return y; });
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const body = {
      name: r.name, description: r.description, enabled: r.enabled,
      trigger: { ...r.trigger, labels: labels.split(',').map((s) => s.trim()).filter(Boolean) },
      actions: r.actions.map((a) => ({
        type: a.type,
        params: a.type === 'run_diagnostic' ? { test: a.params.test, target: a.params.target, ...(a.params.test === 'tcp' ? { port: Number(a.params.port) } : {}) }
          : a.type === 'request_block' ? { durationMinutes: Number(a.params.durationMinutes) } : a.params,
      })),
    };
    try {
      await api(rule ? `/automation/rules/${rule._id}` : '/automation/rules', { method: rule ? 'PUT' : 'POST', body });
      onDone();
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened onClose={onClose} title={rule ? `Edit rule: ${rule.name}` : 'New automation rule'} size="max-w-2xl">
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextInput label="Name" required maxLength={100} value={r.name} onChange={(e) => set((y) => { y.name = e.target.value; })} />
        <TextInput label="Description" maxLength={500} value={r.description} onChange={(e) => set((y) => { y.description = e.target.value; })} />
        <div className="grid gap-3 sm:grid-cols-2">
          <Select label="When" value={r.trigger.event} onChange={(e) => set((y) => { y.trigger.event = e.target.value; })}
            options={[{ value: 'incident_opened', label: 'an incident opens' }, { value: 'incident_escalated', label: 'an incident’s severity goes up' }]} />
          <Select label="Minimum severity" value={r.trigger.minSeverity} onChange={(e) => set((y) => { y.trigger.minSeverity = e.target.value; })}
            options={['low', 'medium', 'high', 'critical'].map((v) => ({ value: v, label: v }))} />
        </div>
        <TextInput label="Detection types (optional)" placeholder="PortScan, BruteForce, Anomaly" value={labels} onChange={(e) => setLabels(e.target.value)}
          description="The incident must contain at least one of these. Empty = any." />
        <fieldset className="text-sm">
          <legend className="mb-1 font-medium">Data sources</legend>
          <div className="flex gap-4">
            {['live', 'simulation', 'replay'].map((s) => (
              <label key={s} className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={r.trigger.sources.includes(s)}
                  onChange={(e) => set((y) => { y.trigger.sources = e.target.checked ? [...y.trigger.sources, s] : y.trigger.sources.filter((x) => x !== s); })} /> {s}
              </label>
            ))}
          </div>
        </fieldset>
        <div>
          <p className="mb-2 text-sm font-medium">Then (in order)</p>
          <div className="space-y-2">
            {r.actions.map((a, i) => (
              <div key={i} className="flex flex-wrap items-end gap-2 rounded-md border border-dark-4 p-2">
                <Select label={`Action ${i + 1}`} value={a.type} className="min-w-56"
                  onChange={(e) => set((y) => { y.actions[i] = { type: e.target.value, params: structuredClone(EMPTY_ACTION[e.target.value]) }; })}
                  options={Object.entries(ACTION_NAME).map(([value, label]) => ({ value, label }))} />
                {a.type === 'add_note' && <TextInput label="Text" required maxLength={500} value={a.params.text} onChange={(e) => set((y) => { y.actions[i].params.text = e.target.value; })} />}
                {a.type === 'assign' && <Select label="User" required value={a.params.userId} onChange={(e) => set((y) => { y.actions[i].params.userId = e.target.value; })}
                  options={[{ value: '', label: 'Choose…' }, ...users.map((u) => ({ value: u.id, label: `${u.name} (${u.role})` }))]} />}
                {a.type === 'run_diagnostic' && (<>
                  <Select label="Test" value={a.params.test} onChange={(e) => set((y) => { y.actions[i].params.test = e.target.value; })} options={[{ value: 'ping', label: 'ping' }, { value: 'tcp', label: 'tcp port' }]} />
                  <Select label="Of" value={a.params.target} onChange={(e) => set((y) => { y.actions[i].params.target = e.target.value; })} options={[{ value: 'source', label: 'the source' }, { value: 'top_target', label: 'the main target' }]} />
                  {a.params.test === 'tcp' && <TextInput label="Port" type="number" min={1} max={65535} required value={a.params.port ?? ''} onChange={(e) => set((y) => { y.actions[i].params.port = e.target.value; })} />}
                </>)}
                {a.type === 'request_block' && <TextInput label={`Minutes (max ${maxBlock})`} type="number" min={1} max={maxBlock} required value={a.params.durationMinutes}
                  onChange={(e) => set((y) => { y.actions[i].params.durationMinutes = e.target.value; })} />}
                {r.actions.length > 1 && <Button size="xs" variant="subtle" onClick={() => set((y) => { y.actions.splice(i, 1); })}>Remove</Button>}
              </div>
            ))}
          </div>
          {r.actions.length < 5 && <Button size="xs" variant="subtle" leftIcon={IconPlus} className="mt-2" onClick={() => set((y) => { y.actions.push({ type: 'add_note', params: { text: '' } }); })}>Add action</Button>}
          <p className="mt-2 text-xs text-dark-2">A block requested by a rule is never applied directly: an admin must approve it, and it expires automatically.</p>
        </div>
        <label className="flex items-center gap-2 text-sm cursor-pointer"><input type="checkbox" checked={r.enabled} onChange={(e) => set((y) => { y.enabled = e.target.checked; })} /> Enabled</label>
        {error && <Alert type="error">{error}</Alert>}
        <div className="flex justify-end gap-2">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={busy}>{rule ? 'Save' : 'Create rule'}</Button>
        </div>
      </form>
    </Modal>
  );
}

export default function Automation() {
  const { hasRole } = useAuth();
  const canAct = hasRole('analyst');
  const isAdmin = hasRole('admin');
  const now = useNow();
  const [status, setStatus] = useState(null);
  const [open, setOpen] = useState(null);
  const [history, setHistory] = useState(null);
  const [rules, setRules] = useState(null);
  const [runs, setRuns] = useState(null);
  const [users, setUsers] = useState([]);
  const [decide, setDecide] = useState(null);
  const [editing, setEditing] = useState(null); // null | 'new' | rule
  const [deleting, setDeleting] = useState(null);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const [s, o, h, r, u] = await Promise.all([
        api('/automation/status'), api('/actions?status=open'), api('/actions?status=all&limit=30'), api('/automation/rules'), api('/automation/runs?limit=20'),
      ]);
      setStatus(s); setOpen(o.actions); setHistory(h.actions.filter((a) => !['pending_approval', 'active'].includes(a.status)));
      setRules(r.rules); setRuns(u.runs);
    } catch (e) {
      setError(e.message);
    }
  }, []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { if (canAct) api('/incidents/assignable-users').then((r) => setUsers(r.users)).catch(() => {}); }, [canAct]);
  useSocketEvent('actions:changed', load);
  useSocketEvent('incidents:changed', load);

  const toggle = async (rule) => {
    const { name, description, trigger, actions } = rule;
    try {
      await api(`/automation/rules/${rule._id}`, { method: 'PUT', body: { name, description, enabled: !rule.enabled, trigger, actions: actions.map(({ type, params }) => ({ type, params })) } });
      load();
    } catch (e) { setError(e.message); }
  };
  const remove = async () => {
    try {
      await api(`/automation/rules/${deleting._id}`, { method: 'DELETE' });
      setDeleting(null);
      load();
    } catch (e) { setError(e.message); }
  };

  const pending = (open ?? []).filter((a) => a.status === 'pending_approval');
  const active = (open ?? []).filter((a) => a.status === 'active');
  const agent = status?.agent;

  return (
    <div>
      <PageHeader title="Automation"
        description="Rules that react to incidents, and time-limited containment of lab hosts. Blocks always need an admin’s approval and lift themselves." />
      <div className="mb-4 space-y-3">
        {status && (agent?.available
          ? <Alert type="success" title="Containment ready">The agent can change Windows Firewall. Only addresses in {status.labCidrs.join(', ')} can be blocked, for at most {status.maxBlockMinutes} minutes; requests not approved within {status.approvalTimeoutMinutes} minutes are cancelled.</Alert>
          : <Alert type="warning" title="Real blocks are not possible right now">
              {agent?.reason ? agent.reason[0].toUpperCase() + agent.reason.slice(1) : 'The agent is not reachable'}. Simulated incidents still run the whole workflow (nothing is applied). Lab addresses: {status.labCidrs.join(', ') || 'none'}; maximum {status.maxBlockMinutes} min.
            </Alert>)}
        {error && <Alert type="error">{error}</Alert>}
      </div>

      <Card className="mb-4">
        <CardHeader title={`Waiting for approval (${pending.length})`} description={isAdmin ? 'Approve to apply the block now; it lifts itself when the time is up.' : 'An admin must approve these.'} />
        <div className="space-y-2">
          {pending.map((a) => <ActionRow key={a._id} a={a} now={now} canAct={canAct} isAdmin={isAdmin} onDecide={(x, k) => setDecide({ a: x, k })} />)}
          {open && !pending.length && <p className="text-sm text-dark-2">Nothing is waiting.</p>}
        </div>
      </Card>

      <Card className="mb-4">
        <CardHeader title={`Active blocks (${active.length})`} description="Each one is lifted automatically at its time limit, by XenoNet and by the agent itself." />
        <div className="space-y-2">
          {active.map((a) => <ActionRow key={a._id} a={a} now={now} canAct={canAct} isAdmin={isAdmin} onDecide={(x, k) => setDecide({ a: x, k })} />)}
          {open && !active.length && <p className="text-sm text-dark-2">No active blocks.</p>}
        </div>
      </Card>

      <Card className="mb-4">
        <CardHeader title="Rules" description={isAdmin ? 'Actions come from a fixed list; there is no way to run arbitrary commands.' : 'Admins manage rules.'}
          actions={isAdmin && <Button size="sm" leftIcon={IconPlus} onClick={() => setEditing('new')}>New rule</Button>} />
        <div className="space-y-2">
          {(rules ?? []).map((r) => (
            <div key={r._id} className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-dark-4 p-3 text-sm">
              <IconBolt size={16} className={r.enabled ? 'text-brand-5' : 'text-dark-3'} />
              <span className="font-semibold">{r.name}</span>
              <Badge color={r.enabled ? 'green' : 'gray'}>{r.enabled ? 'enabled' : 'disabled'}</Badge>
              <span className="text-dark-2">fired {r.fireCount}×{r.lastFiredAt ? `, last ${timeAgo(r.lastFiredAt)}` : ''}</span>
              {isAdmin && (
                <span className="ml-auto flex gap-2">
                  <Button size="xs" variant="default" onClick={() => toggle(r)}>{r.enabled ? 'Disable' : 'Enable'}</Button>
                  <Button size="xs" variant="subtle" leftIcon={IconPencil} onClick={() => setEditing(r)}>Edit</Button>
                  <Button size="xs" variant="subtle" leftIcon={IconTrash} onClick={() => setDeleting(r)}>Delete…</Button>
                </span>
              )}
              <p className="basis-full text-xs text-dark-2">
                When an incident {r.trigger.event === 'incident_opened' ? 'opens' : 'escalates'} with severity ≥ {r.trigger.minSeverity}
                {r.trigger.labels.length ? `, containing ${r.trigger.labels.join(' or ')}` : ''}, from {r.trigger.sources.join('/')} data: {r.actions.map((a) => describeAction(a, users)).join(' → ')}.
              </p>
            </div>
          ))}
          {rules && !rules.length && <p className="text-sm text-dark-2">No rules yet.</p>}
        </div>
      </Card>

      <Card className="mb-4">
        <CardHeader title="Recent rule runs" description="A rule runs at most once per incident and trigger." />
        <Table loading={runs === null} rowKey={(r) => r._id} empty="No rule has run yet." rows={runs ?? []} columns={[
          { key: 'when', header: 'When', render: (r) => timeAgo(r.createdAt) },
          { key: 'rule', header: 'Rule', render: (r) => r.ruleName },
          { key: 'inc', header: 'Incident', render: (r) => (r.incident ? <Link className="font-mono text-xs text-brand-4 hover:underline" to={`/incidents/${r.incidentId}`}>{r.incident.ref}</Link> : '—') },
          { key: 'ev', header: 'Trigger', render: (r) => r.event.replace('incident_', '') },
          { key: 'res', header: 'Results', render: (r) => r.results.map((x, i) => <div key={i} className="text-xs"><Badge color={x.outcome === 'done' ? 'green' : x.outcome === 'failed' ? 'orange' : 'gray'}>{x.outcome}</Badge> {x.message}</div>) },
        ]} />
      </Card>

      <Card>
        <CardHeader title="Containment history" />
        <Table loading={history === null} rowKey={(a) => a._id} empty="No finished actions yet." rows={history ?? []} columns={[
          { key: 'ip', header: 'Address', render: (a) => <span className="font-mono">{a.target}</span> },
          { key: 'st', header: 'Outcome', render: (a) => <span className="flex gap-1"><ActionStatus s={a.status} />{a.simulated && <Badge color="yellow">simulated</Badge>}</span> },
          { key: 'inc', header: 'Incident', render: (a) => (a.incident ? <span><span className="font-mono text-xs">{a.incident.ref}</span> <SeverityBadge s={a.incident.severity} /></span> : '—') },
          { key: 'req', header: 'Requested', render: (a) => `${a.requestedBy?.name}, ${formatDateTime(a.createdAt)}` },
          { key: 'dec', header: 'Decision', render: (a) => (a.decidedBy ? `${a.decidedBy.name}${a.decisionNote ? `: ${a.decisionNote}` : ''}` : a.history.at(-1)?.message) },
          { key: 'end', header: 'Ended', render: (a) => (a.endedAt ? `${formatDateTime(a.endedAt)} (${a.endedBy?.name})` : a.error ?? '—') },
        ]} />
      </Card>

      {decide && <ActionDecision action={decide.a} kind={decide.k} onClose={() => setDecide(null)} onDone={load} />}
      {editing && <RuleEditor rule={editing === 'new' ? null : editing} users={users} maxBlock={status?.maxBlockMinutes ?? 240} onClose={() => setEditing(null)} onDone={load} />}
      {deleting && (
        <Modal opened onClose={() => setDeleting(null)} title={`Delete rule “${deleting.name}”?`}>
          <p className="mb-4 text-sm text-dark-1">The rule stops running. Its past runs and the actions it requested stay in the history. This cannot be undone.</p>
          <div className="flex justify-end gap-2">
            <Button variant="default" onClick={() => setDeleting(null)}>Cancel</Button>
            <Button onClick={remove}>Delete rule</Button>
          </div>
        </Modal>
      )}
    </div>
  );
}
