// One incident: what happened, why it has this severity, who/what is involved,
// the full timeline, the evidence, and the analyst actions.
import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  IconArrowLeft, IconFileText, IconGitMerge, IconLock, IconMessage, IconScale, IconSparkles, IconUserCheck,
} from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { Card, CardHeader } from '../components/ui/Card.jsx';
import { Badge, SOURCE_COLOR, SeverityBadge } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert, Loader } from '../components/ui/Feedback.jsx';
import { Select, TextArea } from '../components/ui/Form.jsx';
import { Modal } from '../components/ui/Modal.jsx';
import { Table } from '../components/ui/Table.jsx';
import { formatDateTime, formatNumber, timeAgo } from '../utils/format.js';
import { STATUS_LABEL, StatusBadge } from './Incidents.jsx';
import { DetectionDetail, LABEL_HELP } from './ThreatDetection.jsx';
import { useInvestigate } from './Investigate.jsx';
import { ActionDecision, ActionRow, useNow } from './Automation.jsx';

// "1-200, 443, 8080" from a list of ports
export function portRanges(ports) {
  const p = [...ports].sort((a, b) => a - b);
  const out = [];
  for (let i = 0; i < p.length; i += 1) {
    let j = i;
    while (j + 1 < p.length && p[j + 1] === p[j] + 1) j += 1;
    out.push(j > i ? `${p[i]}–${p[j]}` : String(p[i]));
    i = j;
  }
  return out.join(', ');
}

const ACTION_LABEL = {
  investigating: 'Start investigating', contained: 'Mark contained', resolved: 'Resolve…', false_positive: 'False positive…', open: 'Reopen',
};
const EVENT_ICON_COLOR = { note: 'blue', status_changed: 'brand', severity_changed: 'orange', assigned: 'gray', merged: 'gray' };

function DecisionModal({ incident, status, onClose, onDone }) {
  const [note, setNote] = useState('');
  const [suppress, setSuppress] = useState('0');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  useEffect(() => { setNote(''); setSuppress('0'); setError(null); }, [status]);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api(`/incidents/${incident._id}`, {
        method: 'PATCH',
        body: { status, note, ...(status === 'false_positive' && Number(suppress) ? { suppressHours: Number(suppress) } : {}) },
      });
      onDone();
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={!!status} onClose={onClose} title={status === 'resolved' ? `Resolve ${incident.ref}` : `Mark ${incident.ref} as false positive`} size="max-w-lg">
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextArea label="Decision note" required minLength={5} value={note} onChange={(e) => setNote(e.target.value)}
          description={status === 'resolved' ? 'What was found and what was done. This is kept in the incident history.'
            : 'Why this is not a real threat (e.g. a scheduled scan by your own tool).'} />
        {status === 'false_positive' && (
          <Select label="Suppress similar activity" value={suppress} onChange={(e) => setSuppress(e.target.value)}
            description={`New detections from ${incident.primaryIp} join this incident quietly instead of opening a new one.`}
            options={[['0', 'No suppression'], ['1', 'For 1 hour'], ['24', 'For 24 hours'], ['168', 'For 7 days']].map(([value, label]) => ({ value, label }))} />
        )}
        {error && <Alert type="error">{error}</Alert>}
        <div className="flex justify-end gap-2">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={busy}>{status === 'resolved' ? 'Resolve' : 'Mark false positive'}</Button>
        </div>
      </form>
    </Modal>
  );
}

function SeverityModal({ incident, opened, onClose, onDone }) {
  const [level, setLevel] = useState(incident.severity);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const send = async (body) => {
    setBusy(true);
    try {
      await api(`/incidents/${incident._id}`, { method: 'PATCH', body });
      onDone();
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={opened} onClose={onClose} title="Override severity" size="max-w-lg">
      <form onSubmit={(e) => { e.preventDefault(); send({ severity: level, severityReason: reason }); }} className="flex flex-col gap-4">
        <p className="text-sm text-dark-1">
          The rules give <b>{incident.severityReasons?.length ? incident.severity : '—'}</b>. An override is recorded with your
          name and reason, and replaces the rules until you remove it.
        </p>
        <Select label="Severity" value={level} onChange={(e) => setLevel(e.target.value)}
          options={['critical', 'high', 'medium', 'low'].map((v) => ({ value: v, label: v[0].toUpperCase() + v.slice(1) }))} />
        <TextArea label="Reason" required minLength={5} value={reason} onChange={(e) => setReason(e.target.value)} rows={2} />
        {error && <Alert type="error">{error}</Alert>}
        <div className="flex justify-between gap-2">
          {incident.severityOverride?.level
            ? <Button variant="subtle" onClick={() => send({ severity: null })} disabled={busy}>Remove override</Button> : <span />}
          <div className="flex gap-2">
            <Button variant="default" onClick={onClose}>Cancel</Button>
            <Button type="submit" loading={busy}>Save</Button>
          </div>
        </div>
      </form>
    </Modal>
  );
}

function MergeModal({ incident, opened, onClose, onDone }) {
  const [options, setOptions] = useState([]);
  const [from, setFrom] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  useEffect(() => {
    if (!opened) return;
    setError(null);
    api(`/incidents?status=active&source=${incident.source}&limit=100`).then((r) => {
      const others = r.items.filter((i) => i._id !== incident._id);
      setOptions(others);
      setFrom(others[0]?._id ?? '');
    }).catch((e) => setError(e.message));
  }, [opened, incident._id, incident.source]);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api(`/incidents/${incident._id}/merge`, { method: 'POST', body: { from } });
      onDone();
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={opened} onClose={onClose} title={`Merge another incident into ${incident.ref}`} size="max-w-lg">
      <form onSubmit={submit} className="flex flex-col gap-4">
        <p className="text-sm text-dark-1">
          Use this when two incidents describe the same attack, e.g. the victim's unusual behaviour was noticed before the
          attacker's traffic. The other incident's detections move here and it is marked <b>merged</b>.
        </p>
        {options.length ? (
          <Select label={`Active ${incident.source} incident to merge in`} value={from} onChange={(e) => setFrom(e.target.value)}
            options={options.map((i) => ({ value: i._id, label: `${i.ref} · ${i.title}` }))} />
        ) : <Alert type="info">No other active {incident.source} incidents to merge.</Alert>}
        {error && <Alert type="error">{error}</Alert>}
        <div className="flex justify-end gap-2">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={busy} disabled={!from} leftIcon={IconGitMerge}>Merge</Button>
        </div>
      </form>
    </Modal>
  );
}

function HostLine({ ip, device, role, count, flows }) {
  const name = device?.label || device?.hostname;
  return (
    <li className="flex items-center justify-between gap-3 py-1.5">
      <span className="min-w-0">
        <span className="font-mono text-[13px]">{ip}</span>
        {name && <span className="ml-2 text-dark-1">{name}</span>}
        {device?.isSelf && <Badge color="blue" className="ml-2">this PC</Badge>}
        {device?.isGateway && <Badge color="blue" className="ml-2">gateway</Badge>}
        {!device && <span className="ml-2 text-xs text-dark-3">not in device inventory</span>}
      </span>
      <span className="shrink-0 text-right text-xs text-dark-2">
        {role}
        {count > 0 && ` · ${formatNumber(count)} detection${count === 1 ? '' : 's'}`}
        {flows > 0 && ` · ${formatNumber(flows)} flow${flows === 1 ? '' : 's'} received`}
      </span>
    </li>
  );
}

function ContainModal({ incident, opened, maxMinutes, onClose, onDone }) {
  const hosts = [incident.primaryIp, ...(incident.targets ?? []).map((t) => t.ip)].filter((v, i, a) => a.indexOf(v) === i);
  const [ip, setIp] = useState(hosts[0]);
  const [minutes, setMinutes] = useState('15');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const durations = [15, 30, 60, 120, 240, 480, 1440].filter((m) => m <= maxMinutes);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api(`/incidents/${incident._id}/actions`, { method: 'POST', body: { ip, durationMinutes: Number(minutes), reason } });
      onDone();
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={opened} onClose={onClose} title={`Request containment for ${incident.ref}`} size="max-w-lg">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {incident.source === 'simulation'
          ? <Alert type="warning" title="Simulated incident">The approval workflow runs, but nothing is applied: these hosts do not exist.</Alert>
          : <Alert type="info">Blocks all traffic between this PC and the address in Windows Firewall. Only lab addresses are accepted. An admin must approve, and the block lifts itself at the time limit.</Alert>}
        <Select label="Host" value={ip} onChange={(e) => setIp(e.target.value)} options={hosts.map((h) => ({ value: h, label: h === incident.primaryIp ? `${h} (source)` : `${h} (target)` }))} />
        <Select label="For" value={minutes} onChange={(e) => setMinutes(e.target.value)} options={durations.map((m) => ({ value: String(m), label: m < 60 ? `${m} minutes` : `${m / 60} hour${m > 60 ? 's' : ''}` }))} />
        <TextArea label="Reason" required minLength={3} value={reason} onChange={(e) => setReason(e.target.value)} description="Shown to the approver and kept in the audit log." />
        {error && <Alert type="error">{error}</Alert>}
        <div className="flex justify-end gap-2">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={busy}>Request approval</Button>
        </div>
      </form>
    </Modal>
  );
}

export default function IncidentDetail() {
  const { id } = useParams();
  const { hasRole } = useAuth();
  const canAct = hasRole('analyst');
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [users, setUsers] = useState([]);
  const [decision, setDecision] = useState(null);
  const [severityOpen, setSeverityOpen] = useState(false);
  const [mergeOpen, setMergeOpen] = useState(false);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [detection, setDetection] = useState(null);
  const [investigations, setInvestigations] = useState([]);
  const [actions, setActions] = useState([]);
  const [containOpen, setContainOpen] = useState(false);
  const [maxBlock, setMaxBlock] = useState(240);
  const [decideAction, setDecideAction] = useState(null);
  const now = useNow();
  const isAdmin = hasRole('admin');
  const { run: investigate, busy: investigating, error: investigateError } = useInvestigate();

  const load = useCallback(() => {
    api(`/incidents/${id}/investigations`).then((r) => setInvestigations(r.items)).catch(() => {});
    api(`/actions?status=all&incident=${id}`).then((r) => setActions(r.actions)).catch(() => {});
    return api(`/incidents/${id}`).then((d) => { setData(d); setError(null); }).catch((e) => setError(e.message));
  }, [id]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { if (canAct) api('/incidents/assignable-users').then((r) => setUsers(r.users)).catch(() => {}); }, [canAct]);
  useSocketEvent('incidents:changed', (p) => { if (p?.incidents?.some((i) => String(i.id) === id)) load(); });
  useSocketEvent('actions:changed', load);
  useEffect(() => { api('/automation/status').then((st) => setMaxBlock(st.maxBlockMinutes)).catch(() => {}); }, []);

  const patch = async (body) => {
    setBusy(true);
    setActionError(null);
    try {
      await api(`/incidents/${id}`, { method: 'PATCH', body });
      await load();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setBusy(false);
    }
  };
  const addNote = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api(`/incidents/${id}/notes`, { method: 'POST', body: { text: note } });
      setNote('');
      await load();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (error) return <Alert type="error" title="Could not load the incident">{error}</Alert>;
  if (!data) return <Loader />;
  const inc = data.incident;
  const device = (ip) => data.devices.find((d) => d.ip === ip);
  const labels = Object.entries(inc.countsByLabel ?? {}).sort((a, b) => b[1] - a[1]);
  const maxLabel = Math.max(1, ...labels.map(([, n]) => n));
  const merged = inc.status === 'merged';

  return (
    <>
      <div className="mb-3 flex items-center justify-between">
        <Link to="/incidents" className="inline-flex items-center gap-1 text-sm text-dark-1 hover:text-white"><IconArrowLeft size={15} /> Incidents</Link>
        <Link to={`/reports/incidents/${id}`} className="inline-flex items-center gap-1 text-sm text-dark-1 hover:text-white"><IconFileText size={15} /> Report</Link>
      </div>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="mb-1 flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-dark-1">{inc.ref}</span>
            <SeverityBadge s={inc.severity} />
            <StatusBadge status={inc.status} />
            <Badge color={SOURCE_COLOR[inc.source]}>{inc.source}</Badge>
          </div>
          <h1 className="text-xl font-semibold text-white">{inc.title}</h1>
          <p className="mt-1 text-sm text-dark-2">
            {formatNumber(inc.detectionCount)} detections · first {formatDateTime(inc.firstSeen)} · last activity {timeAgo(inc.lastSeen)}
            {inc.assignedTo?.name && ` · assigned to ${inc.assignedTo.name}`}
          </p>
        </div>
      </div>

      {inc.source === 'simulation' && (
        <div className="mb-4"><Alert type="warning">Built from <b>simulated</b> traffic generated by the XenoNet simulator, not real network activity.</Alert></div>
      )}
      {merged && data.related.length > 0 && (
        <div className="mb-4"><Alert type="info">Merged into <Link className="text-brand-4 underline" to={`/incidents/${inc.mergedInto}`}>{data.related.find((r) => r._id === inc.mergedInto)?.ref ?? 'another incident'}</Link>.</Alert></div>
      )}
      {inc.resolution?.note && (
        <div className="mb-4"><Alert type={inc.status === 'false_positive' ? 'info' : 'success'} title={`${STATUS_LABEL[inc.status] ?? 'Decision'} by ${inc.resolution.by}, ${formatDateTime(inc.resolution.at)}`}>
          {inc.resolution.note}{inc.suppressUntil && new Date(inc.suppressUntil) > new Date() && ` Similar activity suppressed until ${formatDateTime(inc.suppressUntil)}.`}
        </Alert></div>
      )}

      {canAct && !merged && (
        <Card className="mb-4 !p-3.5">
          <div className="flex flex-wrap items-center gap-2">
            {data.transitions.map((s) => (
              <Button key={s} size="sm" variant={s === 'resolved' ? 'filled' : 'default'} disabled={busy}
                onClick={() => (['resolved', 'false_positive'].includes(s) ? setDecision(s) : patch({ status: s }))}>
                {s === 'open' && !['resolved', 'false_positive'].includes(inc.status) ? 'Back to open' : ACTION_LABEL[s]}
              </Button>
            ))}
            <span className="mx-1 h-6 w-px bg-dark-4" />
            <label className="flex items-center gap-2 text-sm text-dark-1">
              <IconUserCheck size={16} />
              <select aria-label="Assignee" disabled={busy} value={inc.assignedTo?.id ?? ''}
                onChange={(e) => patch({ assignedTo: e.target.value || null })}
                className="h-8 rounded-md border border-dark-4 bg-dark-6 px-2 text-sm outline-none focus:border-brand-6 cursor-pointer">
                <option value="">Unassigned</option>
                {users.map((u) => <option key={u.id} value={u.id}>{u.name} ({u.role})</option>)}
              </select>
            </label>
            <Button size="sm" variant="subtle" leftIcon={IconScale} onClick={() => setSeverityOpen(true)}>Severity…</Button>
            <Button size="sm" variant="subtle" leftIcon={IconGitMerge} onClick={() => setMergeOpen(true)}>Merge…</Button>
            {inc.source !== 'replay' && <Button size="sm" variant="subtle" leftIcon={IconLock} onClick={() => setContainOpen(true)}>Contain…</Button>}
          </div>
          {actionError && <div className="mt-3"><Alert type="error">{actionError}</Alert></div>}
        </Card>
      )}

      {actions.length > 0 && (
        <Card className="mb-4">
          <CardHeader title="Containment" description={<span>Time-limited blocks for this incident. <Link className="text-brand-4 hover:underline" to="/automation">All actions</Link></span>} />
          <div className="space-y-2">
            {actions.map((a) => <ActionRow key={a._id} a={a} now={now} canAct={canAct} isAdmin={isAdmin} onDecide={(x, k) => setDecideAction({ a: x, k })} />)}
          </div>
        </Card>
      )}

      {(canAct || investigations.length > 0) && (
        <Card className="mb-4 !p-3.5">
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <IconSparkles size={18} className="text-brand-5" />
            <span className="font-semibold">AI investigation</span>
            {investigations[0] ? (
              <span className="text-dark-2">
                Latest: <Link className="text-brand-4 hover:underline" to={`/investigate/${investigations[0].id}`}>{timeAgo(investigations[0].createdAt)} by {investigations[0].createdBy?.name}</Link>
                {investigations.length > 1 && ` · ${investigations.length} runs`}
              </span>
            ) : <span className="text-dark-2">Explain this incident from its evidence: facts, hypotheses and checks to run.</span>}
            {canAct && !merged && (
              <Button size="sm" variant="light" leftIcon={IconSparkles} loading={investigating === id} onClick={() => investigate(id)} className="ml-auto">
                {investigations.length ? 'Investigate again' : 'Investigate'}
              </Button>
            )}
          </div>
          {investigateError && <div className="mt-3"><Alert type="error">{investigateError}</Alert></div>}
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <div className="flex min-w-0 flex-col gap-4">
          <Card>
            <CardHeader title="Why this severity" description="Fixed rules, so the result is predictable and can be checked." />
            <ul className="list-disc space-y-1 pl-5 text-sm text-dark-1">
              {inc.severityReasons.map((r) => <li key={r}>{r}</li>)}
            </ul>
          </Card>

          <Card>
            <CardHeader title="What was detected" />
            <ul className="space-y-2 text-sm">
              {labels.map(([l, n]) => (
                <li key={l} title={LABEL_HELP[l]}>
                  <div className="mb-1 flex justify-between"><span>{l}</span><span className="font-semibold" style={{ fontVariantNumeric: 'tabular-nums' }}>{formatNumber(n)}</span></div>
                  <div className="h-1.5 rounded-full bg-dark-5"><div className="h-1.5 rounded-full bg-brand-6" style={{ width: `${(n / maxLabel) * 100}%` }} /></div>
                </li>
              ))}
            </ul>
            <dl className="mt-4 grid grid-cols-3 gap-3 text-sm">
              <div><dt className="text-xs text-dark-2">Flow classifier</dt><dd className="font-semibold">{formatNumber(inc.kinds.flow)}</dd></div>
              <div><dt className="text-xs text-dark-2">Host baseline (actor)</dt><dd className="font-semibold">{formatNumber(inc.kinds.hostActor)}</dd></div>
              <div><dt className="text-xs text-dark-2">Host baseline (targets)</dt><dd className="font-semibold">{formatNumber(inc.kinds.hostTarget)}</dd></div>
            </dl>
            {inc.ports.length > 0 && (
              <p className="mt-3 text-sm text-dark-1">
                <span className="text-dark-2">Destination ports ({formatNumber(inc.ports.length)}{inc.portsTruncated ? '+' : ''}): </span>
                <span className="font-mono text-xs">{portRanges(inc.ports)}</span>
              </p>
            )}
          </Card>

          <Card>
            <CardHeader title="Evidence" description={`Newest ${data.detections.length} of ${formatNumber(data.detectionsStored)} stored detections (detections are kept 30 days; the counts above are permanent).`} />
            <Table
              rowKey={(d) => d._id}
              rows={data.detections}
              columns={[
                { key: 't', header: 'Observed', render: (d) => <span className="text-dark-1" title={formatDateTime(d.observedAt)}>{timeAgo(d.observedAt)}</span> },
                { key: 's', header: 'Severity', render: (d) => <SeverityBadge s={d.severity} /> },
                { key: 'l', header: 'Finding', render: (d) => d.label },
                { key: 'w', header: 'Where', render: (d) => <span className="font-mono text-xs">{d.kind === 'flow' ? `${d.srcIp} → ${d.dstIp}:${d.dstPort}` : `host ${d.hostIp} (${d.incidentRole})`}</span> },
                { key: 'x', header: '', className: 'text-right', render: (d) => <Button size="xs" variant="subtle" onClick={() => setDetection(d._id)}>Details</Button> },
              ]}
            />
          </Card>
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          <Card>
            <CardHeader title="Hosts involved" description="Targets come from flagged flows, and for host anomalies from the flows the source sent during the flagged minutes." />
            <ul className="divide-y divide-dark-5 text-sm">
              <HostLine ip={inc.primaryIp} device={device(inc.primaryIp)} role="source of the activity" />
              {inc.targets.map((t) => <HostLine key={t.ip} ip={t.ip} device={device(t.ip)} role="target" count={t.detections} flows={t.flows} />)}
            </ul>
            {inc.otherTargetDetections > 0 && <p className="mt-2 text-xs text-dark-2">+ {formatNumber(inc.otherTargetDetections)} detections against further hosts (list capped at 100).</p>}
            {(data.related.length > 0 || data.mergedFrom.length > 0) && (
              <div className="mt-3 border-t border-dark-5 pt-3 text-sm text-dark-1">
                {data.related.filter((r) => r._id !== inc.mergedInto).map((r) => (
                  <p key={r._id}>Earlier incident with the same host: <Link className="text-brand-4 hover:underline" to={`/incidents/${r._id}`}>{r.ref}</Link> ({STATUS_LABEL[r.status]})</p>
                ))}
                {data.mergedFrom.map((r) => (
                  <p key={r._id}>Merged in: <Link className="text-brand-4 hover:underline" to={`/incidents/${r._id}`}>{r.ref}</Link></p>
                ))}
              </div>
            )}
          </Card>

          <Card>
            <CardHeader title="Timeline" description="Every change, by the system or a person. Newest first." />
            {canAct && !merged && (
              <form onSubmit={addNote} className="mb-4 flex flex-col gap-2">
                <TextArea aria-label="Add a note" placeholder="Add a note: findings, decisions, next steps…" value={note} onChange={(e) => setNote(e.target.value)} rows={2} />
                <div className="flex justify-end"><Button size="sm" type="submit" disabled={!note.trim()} loading={busy} leftIcon={IconMessage}>Add note</Button></div>
              </form>
            )}
            <ol className="space-y-3">
              {inc.events.map((e, i) => (
                <li key={`${e.at}-${i}`} className="flex gap-3 text-sm">
                  <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${e.type === 'note' ? 'bg-info' : e.actor?.kind === 'user' ? 'bg-brand-6' : 'bg-dark-3'}`} />
                  <div className="min-w-0">
                    <p className={e.type === 'note' ? 'whitespace-pre-wrap text-dark-0' : 'text-dark-1'}>{e.message}</p>
                    <p className="text-xs text-dark-3">
                      {e.actor?.kind === 'user' ? e.actor.name : e.actor?.name ?? 'XenoNet'} · {formatDateTime(e.at)}
                      {EVENT_ICON_COLOR[e.type] && e.type !== 'note' && ` · ${e.type.replace('_', ' ')}`}
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          </Card>
        </div>
      </div>

      <DecisionModal incident={inc} status={decision} onClose={() => setDecision(null)} onDone={load} />
      {containOpen && <ContainModal incident={inc} opened={containOpen} maxMinutes={maxBlock} onClose={() => setContainOpen(false)} onDone={load} />}
      {decideAction && <ActionDecision action={decideAction.a} kind={decideAction.k} onClose={() => setDecideAction(null)} onDone={load} />}
      <SeverityModal key={`${inc.severity}-${severityOpen}`} incident={inc} opened={severityOpen} onClose={() => setSeverityOpen(false)} onDone={load} />
      <MergeModal incident={inc} opened={mergeOpen} onClose={() => setMergeOpen(false)} onDone={load} />
      <DetectionDetail id={detection} onClose={() => setDetection(null)} />
    </>
  );
}
