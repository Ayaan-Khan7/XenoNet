// One investigation report: grounded findings, hypotheses, next steps (with
// diagnostics an analyst can run), limitations, the evidence itself, the
// grounding check result, and follow-up questions.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  IconArrowLeft, IconBulb, IconChecklist, IconListSearch, IconMessageQuestion, IconPlayerPlay, IconRefresh, IconShieldCheck,
} from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { Card, CardHeader } from '../components/ui/Card.jsx';
import { Badge, RESULT_COLOR, SOURCE_COLOR, SeverityBadge } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert, Loader } from '../components/ui/Feedback.jsx';
import { TextArea } from '../components/ui/Form.jsx';
import { formatDateTime, timeAgo } from '../utils/format.js';
import { StatusBadge } from './Incidents.jsx';
import { useInvestigate } from './Investigate.jsx';

const LIKELIHOOD_COLOR = { high: 'red', medium: 'orange', low: 'gray' };
const STEP_COLOR = { diagnostic: 'blue', review: 'gray', containment: 'orange' };
const KIND_LABEL = {
  incident: 'Incident', detections: 'Detections', host: 'Host', traffic: 'Traffic', host_windows: 'Activity windows',
  diagnostic: 'Diagnostic result', model: 'Models', data_source: 'Data source',
};
const words = (k) => k.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/Pct$/, ' %').replace(/^./, (c) => c.toUpperCase()).replace(/ Pct\b/, ' %');
const show = (v) => (v === null || v === undefined || v === '' ? '—' : typeof v === 'boolean' ? (v ? 'yes' : 'no') : Array.isArray(v) ? (v.length ? v.join(', ') : '—') : String(v));

function Cites({ ids, onPick }) {
  if (!ids?.length) return null;
  return (
    <span className="ml-1 inline-flex flex-wrap gap-1 align-middle">
      {ids.map((id) => (
        <button key={id} type="button" onClick={() => onPick(id)} title="Show this evidence"
          className="rounded bg-dark-5 px-1.5 font-mono text-[11px] text-brand-4 hover:bg-dark-4 cursor-pointer">{id}</button>
      ))}
    </span>
  );
}

function EvidenceItem({ item, open, onToggle, refCb }) {
  return (
    <div ref={refCb} className={`rounded-md border ${open ? 'border-brand-7 bg-dark-6' : 'border-dark-4'} transition-colors`}>
      <button type="button" onClick={onToggle} className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm cursor-pointer">
        <span className="font-mono text-xs text-brand-4">{item.id}</span>
        <span className="text-xs text-dark-2">{KIND_LABEL[item.kind] ?? item.kind}</span>
        <span className="truncate">{item.title}</span>
      </button>
      {open && (
        <dl className="grid grid-cols-[minmax(110px,40%)_1fr] gap-x-3 gap-y-1 border-t border-dark-4 px-3 py-2 text-xs">
          {Object.entries(item.facts).map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-dark-2">{words(k)}</dt>
              <dd className="break-words font-mono">{show(v)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

export default function InvestigationDetail() {
  const { id } = useParams();
  const { hasRole } = useAuth();
  const canAct = hasRole('analyst');
  const [inv, setInv] = useState(null);
  const [versions, setVersions] = useState([]);
  const [error, setError] = useState('');
  const [openEv, setOpenEv] = useState(() => new Set());
  const [question, setQuestion] = useState('');
  const [asking, setAsking] = useState(false);
  const [running, setRunning] = useState(null);
  const [actionError, setActionError] = useState('');
  const evRefs = useRef({});
  const { run: rerun, busy: rerunning, error: rerunError } = useInvestigate();

  const load = useCallback(async () => {
    try {
      const r = await api(`/investigations/${id}`);
      setInv(r.investigation);
      const v = await api(`/incidents/${r.investigation.incidentId}/investigations`);
      setVersions(v.items);
    } catch (e) {
      setError(e.message);
    }
  }, [id]);
  useEffect(() => { setInv(null); load(); }, [load]);

  const diagIds = useMemo(() => new Set((inv?.diagnosticsRun ?? []).map((d) => String(d.diagnosticId))), [inv]);
  useSocketEvent('diagnostic:finished', (d) => { if (diagIds.has(String(d?._id))) load(); });

  const pick = (eid) => {
    setOpenEv((s) => new Set(s).add(eid));
    setTimeout(() => evRefs.current[eid]?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 50);
  };
  const toggle = (eid) => setOpenEv((s) => { const n = new Set(s); if (n.has(eid)) n.delete(eid); else n.add(eid); return n; });

  const ask = async (e) => {
    e.preventDefault();
    if (!question.trim()) return;
    setAsking(true);
    setActionError('');
    try {
      await api(`/investigations/${id}/questions`, { method: 'POST', body: { question } });
      setQuestion('');
      await load();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setAsking(false);
    }
  };

  const runStep = async (i) => {
    setRunning(i);
    setActionError('');
    try {
      await api(`/investigations/${id}/steps/${i}/run`, { method: 'POST' });
      await load();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setRunning(null);
    }
  };

  if (error) return <Alert type="error" title="Could not load the investigation">{error}</Alert>;
  if (!inv) return <Loader />;
  const { report, validation, incident } = inv;
  const simulated = inv.source === 'simulation';
  const canDiagnose = inv.source === 'live';
  const latest = versions[0] && String(versions[0].id) !== String(inv._id) ? versions[0] : null;
  const finishedRuns = inv.diagnosticsRun.filter((d) => d.result && d.result.status !== 'running');

  return (
    <div>
      <Link to="/investigate" className="mb-2 inline-flex items-center gap-1 text-sm text-dark-2 hover:text-dark-0"><IconArrowLeft size={14} /> AI Investigation</Link>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="mb-1 flex flex-wrap items-center gap-2">
            {incident && <Link to={`/incidents/${inv.incidentId}`} className="font-mono text-sm text-brand-4 hover:underline">{incident.ref}</Link>}
            {incident && <SeverityBadge s={incident.severity} />}
            {incident && <StatusBadge status={incident.status} />}
            <Badge color={SOURCE_COLOR[inv.source]}>{inv.source}</Badge>
            <Badge color={inv.isMock ? 'yellow' : 'blue'}>{inv.isMock ? 'mock writer' : inv.provider}</Badge>
          </div>
          <h1 className="text-xl font-bold">{incident?.title ?? 'Investigation'}</h1>
          <p className="text-sm text-dark-2">Run by {inv.createdBy?.name ?? 'unknown'} · {formatDateTime(inv.createdAt)} ({timeAgo(inv.createdAt)}) · {inv.evidence.length} evidence items</p>
        </div>
        {canAct && incident?.status !== 'merged' && (
          <Button variant="default" leftIcon={IconRefresh} loading={rerunning === inv.incidentId} onClick={() => rerun(inv.incidentId)}>Run again with current evidence</Button>
        )}
      </div>

      <div className="mb-4 space-y-3">
        {inv.isMock && <Alert type="warning" title="Written by the mock provider">Fixed rules applied to the evidence: this is not an AI model's analysis.</Alert>}
        {simulated && <Alert type="warning" title="Simulated traffic">This incident was built from simulator data: the hosts are not real, so no diagnostics can be run.</Alert>}
        {inv.source === 'replay' && <Alert type="info" title="Replayed recording">The hosts in a recording may not exist on this network, so no diagnostics can be run.</Alert>}
        {latest && <Alert type="info" title="A newer investigation exists"><Link className="underline" to={`/investigate/${latest.id}`}>Open the latest report ({timeAgo(latest.createdAt)})</Link></Alert>}
        {(rerunError || actionError) && <Alert type="error">{rerunError || actionError}</Alert>}
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card>
            <CardHeader title="Summary" />
            {report.summary ? <p className="text-sm">{report.summary.text}<Cites ids={report.summary.evidence} onPick={pick} /></p>
              : <p className="text-sm text-dark-2">No summary passed the grounding check.</p>}
          </Card>

          <Card>
            <CardHeader title={<span className="flex items-center gap-2"><IconListSearch size={18} /> Findings</span>} description="Facts taken from the evidence. Click an id to see it." />
            {report.findings.length ? (
              <ul className="space-y-2 text-sm">
                {report.findings.map((f, i) => <li key={i} className="flex gap-2"><span className="text-dark-3">•</span><span>{f.text}<Cites ids={f.evidence} onPick={pick} /></span></li>)}
              </ul>
            ) : <p className="text-sm text-dark-2">No findings.</p>}
          </Card>

          <Card>
            <CardHeader title={<span className="flex items-center gap-2"><IconBulb size={18} /> Hypotheses</span>} description="Possible explanations, not conclusions. Each lists what would argue against it." />
            {report.hypotheses.length ? (
              <div className="space-y-3">
                {report.hypotheses.map((h, i) => (
                  <div key={i} className="rounded-md border border-dark-4 p-3 text-sm">
                    <div className="mb-1"><Badge color={LIKELIHOOD_COLOR[h.likelihood]}>{h.likelihood} likelihood</Badge></div>
                    <p>{h.text}<Cites ids={h.evidence} onPick={pick} /></p>
                    {h.against?.length > 0 && <p className="mt-1 text-dark-2"><span className="font-semibold">Against: </span>{h.against.join(' ')}</p>}
                  </div>
                ))}
              </div>
            ) : <p className="text-sm text-dark-2">The evidence does not match any known pattern.</p>}
          </Card>

          <Card>
            <CardHeader title={<span className="flex items-center gap-2"><IconChecklist size={18} /> Next steps</span>}
              description="Proposed checks run only when you click them, through the normal Diagnostics module (validated and audited)." />
            {report.nextSteps.length ? (
              <ol className="space-y-3 text-sm">
                {report.nextSteps.map((s, i) => {
                  const runs = inv.diagnosticsRun.filter((d) => d.step === i);
                  const last = runs.at(-1);
                  const isRunning = last?.result?.status === 'running';
                  return (
                    <li key={i} className="rounded-md border border-dark-4 p-3">
                      <div className="mb-1 flex items-center gap-2"><span className="text-dark-2">{i + 1}.</span><Badge color={STEP_COLOR[s.kind]}>{s.kind}</Badge></div>
                      <p>{s.text}<Cites ids={s.evidence} onPick={pick} /></p>
                      {s.diagnostic && (
                        <div className="mt-2 flex flex-wrap items-center gap-2">
                          <code className="rounded bg-dark-6 px-2 py-1 text-xs">
                            {s.diagnostic.test} {s.diagnostic.target}{s.diagnostic.options?.port ? ` port ${s.diagnostic.options.port}` : ''}
                          </code>
                          {canAct && canDiagnose && (
                            <Button size="xs" variant="light" leftIcon={IconPlayerPlay} loading={running === i || isRunning} disabled={running !== null} onClick={() => runStep(i)}>
                              {runs.length ? 'Run again' : 'Run'}
                            </Button>
                          )}
                          {last?.result && (
                            <span className="flex items-center gap-2">
                              <Badge color={RESULT_COLOR[last.result.status]}>{last.result.status}</Badge>
                              <span className="text-dark-1">{last.result.observed}</span>
                              <Link className="text-xs text-brand-4 hover:underline" to="/diagnostics">details</Link>
                            </span>
                          )}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ol>
            ) : <p className="text-sm text-dark-2">No next steps.</p>}
            {finishedRuns.length > 0 && canAct && (
              <div className="mt-3"><Alert type="info">Diagnostic results become evidence in the next run. Use "Run again with current evidence" to include them.</Alert></div>
            )}
          </Card>

          <Card>
            <CardHeader title="Limitations" description="What this report cannot tell you." />
            <ul className="list-disc space-y-1 pl-5 text-sm text-dark-1">{report.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
          </Card>

          <Card>
            <CardHeader title={<span className="flex items-center gap-2"><IconMessageQuestion size={18} /> Questions</span>}
              description="Answers come only from this investigation's evidence and are grounding-checked too." />
            <div className="space-y-3">
              {inv.questions.map((q, i) => (
                <div key={i} className="text-sm">
                  <p className="font-semibold">{q.question} <span className="font-normal text-xs text-dark-3">{q.by?.name}, {timeAgo(q.at)}</span></p>
                  <p className="mt-0.5 text-dark-1">{q.answer.text}<Cites ids={q.answer.evidence} onPick={pick} /></p>
                  {!q.validation?.passed && <p className="mt-0.5 text-xs text-warn">Withheld: {q.validation.issues?.[0]?.reason}</p>}
                </div>
              ))}
              {!inv.questions.length && <p className="text-sm text-dark-2">No questions yet. Try: "Which ports were targeted?", "Could this be a false positive?", "What should I do next?"</p>}
              {canAct ? (
                <form onSubmit={ask} className="space-y-2">
                  <TextArea label="Ask about this incident" rows={2} maxLength={1000} value={question} onChange={(e) => setQuestion(e.target.value)} />
                  <Button type="submit" size="sm" loading={asking} disabled={!question.trim()}>Ask</Button>
                </form>
              ) : <p className="text-xs text-dark-3">Analysts and admins can ask questions.</p>}
            </div>
          </Card>
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader title={<span className="flex items-center gap-2"><IconShieldCheck size={18} /> Grounding check</span>} />
            {validation?.passed ? (
              <Alert type="success" title="Every statement is supported">All statements cite existing evidence, and every number and address appears in what they cite.</Alert>
            ) : (
              <div className="space-y-2">
                <Alert type="warning" title={`${validation?.removed ?? 0} statement(s) removed`}>They were not supported by the evidence and are not shown in the report.</Alert>
                <ul className="space-y-2 text-xs">
                  {(validation?.issues ?? []).map((iss, i) => (
                    <li key={i} className="rounded border border-dark-4 p-2"><span className="text-dark-2">{iss.section}:</span> “{iss.text}” <span className="text-warn">— {iss.reason}</span></li>
                  ))}
                </ul>
              </div>
            )}
          </Card>

          <Card>
            <CardHeader title="Evidence" description="Exactly what the writer received, from stored data." />
            <div className="space-y-2">
              {inv.evidence.map((e) => (
                <EvidenceItem key={e.id} item={e} open={openEv.has(e.id)} onToggle={() => toggle(e.id)} refCb={(el) => { evRefs.current[e.id] = el; }} />
              ))}
            </div>
          </Card>

          {versions.length > 1 && (
            <Card>
              <CardHeader title="All runs for this incident" />
              <ul className="space-y-1 text-sm">
                {versions.map((v) => (
                  <li key={v.id}>
                    {String(v.id) === String(inv._id) ? <span className="font-semibold">{formatDateTime(v.createdAt)} (this one)</span>
                      : <Link className="text-brand-4 hover:underline" to={`/investigate/${v.id}`}>{formatDateTime(v.createdAt)}</Link>}
                    <span className="text-dark-3"> · {v.createdBy?.name}{v.diagnostics ? ` · ${v.diagnostics} diagnostics` : ''}</span>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
