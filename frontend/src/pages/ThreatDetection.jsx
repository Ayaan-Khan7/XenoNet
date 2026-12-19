// Threat Detection: ML findings (Random Forest flow classifier + Isolation Forest
// host baseline), the models' status and honest metrics, and per-detection evidence.
import { useCallback, useEffect, useState } from 'react';
import {
  IconAlertTriangle, IconBrain, IconCircleCheck, IconInfoCircle, IconRefresh, IconShieldCheck,
} from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Badge } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert, EmptyState, Loader } from '../components/ui/Feedback.jsx';
import { Modal } from '../components/ui/Modal.jsx';
import { Select } from '../components/ui/Form.jsx';
import { Table } from '../components/ui/Table.jsx';
import { formatBytes, formatDateTime, formatNumber, timeAgo } from '../utils/format.js';

const SEVERITY_COLOR = { critical: 'red', high: 'orange', medium: 'yellow', low: 'gray' };
const SOURCE_COLOR = { live: 'green', replay: 'blue', simulation: 'yellow' };
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const LABEL_HELP = {
  PortScan: 'Probing many ports to find running services',
  DoS: 'Denial of service: overwhelming a service from one source',
  DDoS: 'Distributed denial of service: flooding from many sources',
  BruteForce: 'Repeated login attempts (FTP/SSH password guessing)',
  WebAttack: 'Web application attack (brute force, XSS, SQL injection)',
  Bot: 'Botnet command-and-control style traffic',
  Infiltration: 'Traffic from an internal host after compromise',
  Heartbleed: 'Exploit of the OpenSSL Heartbleed bug',
  Anomaly: 'Behaviour unusual for this host compared with the learned baseline',
};
const nice = (f) => f.replace(/_/g, ' ');

function SeverityBadge({ s }) {
  return (
    <Badge color={SEVERITY_COLOR[s]}>
      {(s === 'critical' || s === 'high') && <IconAlertTriangle size={11} />}
      {s}
    </Badge>
  );
}

// ── model status ──
function ModelStatus({ status, onTrained }) {
  const { hasRole } = useAuth();
  const [showMetrics, setShowMetrics] = useState(false);
  const [training, setTraining] = useState(false);
  if (!status) return <Loader />;
  const rf = status.models?.flowClassifier;
  const iforest = status.models?.hostBaseline;
  const a = status.analysis;
  const stateBadge = (st) => (
    st.state === 'ok' ? <Badge color="green">analysing</Badge>
      : st.state === 'not_trained' ? <Badge color="gray">not trained</Badge>
        : st.state === 'error' ? <Badge color="red">error</Badge> : <Badge color="gray">waiting for data</Badge>
  );

  return (
    <div className="mb-4 grid gap-4 xl:grid-cols-2">
      {status.engineError && <div className="xl:col-span-2"><Alert type="error" title="AI engine unavailable">{status.engineError}. Detections pause until it is running; traffic is still recorded.</Alert></div>}
      <Card>
        <CardHeader
          title="Flow classifier"
          description="Random Forest trained on the CIC-IDS2017 dataset. Classifies every finished flow."
          actions={rf?.available ? stateBadge(a.flowModel) : <Badge color="gray">not trained</Badge>}
        />
        {rf?.available ? (
          <>
            <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
              {[['Macro F1', rf.metrics.macroF1], ['Weighted F1', rf.metrics.weightedF1], ['Classes', rf.classes.length],
                ['Trained', timeAgo(rf.trainedAt)]].map(([k, v]) => (
                <div key={k}><dt className="text-xs text-dark-2">{k}</dt><dd className="mt-0.5 font-semibold">{v}</dd></div>
              ))}
            </dl>
            <p className="mt-3 text-xs text-dark-2">
              {rf.features.length} features{rf.excludedFeatures.length > 0 && ` (excluded: ${rf.excludedFeatures.map(nice).join(', ')})`}.
              {' '}Stored when confidence ≥ {Math.round(a.minConfidence * 100)}%.
            </p>
            <LabResult lab={rf.labEvaluation} />
            <button type="button" className="mt-3 text-sm text-brand-4 hover:underline cursor-pointer" onClick={() => setShowMetrics(true)}>
              Per-class results and confusion matrix →
            </button>
            {a.flowModel.state === 'error' && <div className="mt-3"><Alert type="error">{a.flowModel.reason}</Alert></div>}
          </>
        ) : (
          <div className="text-sm text-dark-1">
            <p>No flow model yet. Training is done from the command line because it needs the CIC-IDS2017 dataset (≈ 1 GB of CSVs):</p>
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-dark-1">
              <li>Download <b>MachineLearningCSV.zip</b> from the CIC-IDS2017 page (unb.ca/cic/datasets/ids-2017.html).</li>
              <li>Unzip the 8 CSV files into <code className="font-mono">ai-engine/data/raw/</code>.</li>
              <li>Run <code className="font-mono">.venv\Scripts\python.exe -m training.train_rf</code> in the <code>ai-engine</code> folder.</li>
            </ol>
            <p className="mt-2 text-xs text-dark-2">The AI engine picks up the new model automatically; no restart needed.</p>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Host baseline"
          description="Isolation Forest trained on YOUR network's normal per-host behaviour (60-second windows)."
          actions={iforest?.available ? stateBadge(a.hostModel) : <Badge color="gray">not trained</Badge>}
        />
        {iforest?.available ? (
          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
            {[['Trained on', `${formatNumber(iforest.windows)} windows`], ['Hosts', iforest.hosts], ['Data', iforest.source],
              ['Flags above', `${iforest.thresholdPercentile}th percentile`]].map(([k, v]) => (
              <div key={k}><dt className="text-xs text-dark-2">{k}</dt><dd className="mt-0.5 font-semibold">{v}</dd></div>
            ))}
            <div className="col-span-full text-xs text-dark-2">
              Period {formatDateTime(iforest.periodStart)} – {formatDateTime(iforest.periodEnd)} · trained {timeAgo(iforest.trainedAt)} by {iforest.requestedBy || '—'}
            </div>
          </dl>
        ) : (
          <p className="text-sm text-dark-1">
            No baseline yet. Let the agent run during a period of <b>normal</b> activity (at least 100 host windows, about
            20 minutes with a few active hosts), then train it here.
          </p>
        )}
        {hasRole('admin') && (
          <Button className="mt-4" variant={iforest?.available ? 'default' : 'filled'} leftIcon={IconBrain} onClick={() => setTraining(true)}>
            {iforest?.available ? 'Retrain baseline…' : 'Train baseline…'}
          </Button>
        )}
      </Card>

      <MetricsModal rf={rf} opened={showMetrics} onClose={() => setShowMetrics(false)} />
      <BaselineModal opened={training} onClose={() => setTraining(false)} onDone={onTrained} />
    </div>
  );
}

const pct = (v) => (v == null ? '–' : `${(v * 100).toFixed(1)}%`);

// Milestone 6: how the CIC-trained model did on traffic XenoNet recorded in the lab.
function LabResult({ lab }) {
  if (!lab) {
    return (
      <div className="mt-3">
        <Alert type="warning" title="Not yet tested on your traffic">
          These scores are on CIC-IDS2017's own lab data. Run the VirtualBox lab evaluation (docs/lab.md) to see how
          the model does on traffic XenoNet measures.
        </Alert>
      </div>
    );
  }
  if (lab.error) return <div className="mt-3"><Alert type="error">{lab.error}</Alert></div>;
  const s = lab.summary;
  return (
    <div className="mt-3 rounded-md border border-dark-4 p-3 text-sm">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold">Lab test on your traffic</span>
        <span className="text-xs text-dark-2">{lab.runId} · {timeAgo(lab.evaluatedAt)}</span>
      </div>
      {!lab.matchesCurrentModel && (
        <div className="mb-2"><Alert type="warning">This test was run on an older model. Re-run the lab evaluation for the current one.</Alert></div>
      )}
      <dl className="grid grid-cols-3 gap-x-4">
        {[['Attack recall', pct(s.macroAttackRecall)], ['Benign wrongly flagged', pct(s.benignFalsePositiveRate)],
          ['Alerts correct', pct(s.precisionOfAlerts)]].map(([k, v]) => (
          <div key={k}><dt className="text-xs text-dark-2">{k}</dt><dd className="mt-0.5 font-semibold">{v}</dd></div>
        ))}
      </dl>
      <p className="mt-2 text-xs text-dark-2">
        {formatNumber(lab.flows.scored)} flows, confidence ≥ {lab.threshold}. A small lab sample with one attacker; see
        the per-class results for details.
      </p>
    </div>
  );
}

function MetricsModal({ rf, opened, onClose }) {
  if (!rf?.available) return null;
  const { labels, matrix } = rf.metrics.confusionMatrix;
  return (
    <Modal opened={opened} onClose={onClose} title="Flow classifier: evaluation on held-out CIC-IDS2017 data" size="max-w-3xl">
      <p className="mb-3 text-sm text-dark-1">
        {formatNumber(rf.rows.train)} training / {formatNumber(rf.rows.test)} test rows. Duplicates were removed before the split.
        Precision = how many flagged flows were really that class; recall = how many of that class were found.
      </p>
      <table className="mb-5 w-full text-sm" style={{ fontVariantNumeric: 'tabular-nums' }}>
        <thead className="text-left text-xs text-dark-2"><tr><th className="py-1">Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Test rows</th></tr></thead>
        <tbody>
          {Object.entries(rf.metrics.perClass).map(([c, v]) => (
            <tr key={c} className="border-t border-dark-5">
              <td className="py-1" title={LABEL_HELP[c]}>{c}</td><td>{v.precision.toFixed(3)}</td><td>{v.recall.toFixed(3)}</td>
              <td className="font-semibold">{v.f1.toFixed(3)}</td><td>{formatNumber(v.support)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h4 className="mb-1 text-sm font-semibold">Confusion matrix</h4>
      <p className="mb-2 text-xs text-dark-2">Rows = true class, columns = predicted. The diagonal is correct.</p>
      <div className="overflow-x-auto">
        <table className="text-xs" style={{ fontVariantNumeric: 'tabular-nums' }}>
          <thead><tr><th />{labels.map((l) => <th key={l} className="px-2 py-1 text-dark-2">{l}</th>)}</tr></thead>
          <tbody>
            {matrix.map((row, i) => (
              <tr key={labels[i]}>
                <th className="pr-2 text-left text-dark-2">{labels[i]}</th>
                {row.map((v, j) => (
                  <td key={j} className={`px-2 py-1 text-right ${i === j ? 'font-semibold text-white' : v ? 'text-warn' : 'text-dark-3'}`}>{formatNumber(v)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rf.labEvaluation && !rf.labEvaluation.error && (
        <>
          <h4 className="mb-1 mt-5 text-sm font-semibold">CIC-IDS2017 test vs. your lab traffic</h4>
          <p className="mb-2 text-xs text-dark-2">
            Same model, two kinds of traffic. Lab run {rf.labEvaluation.runId}
            {!rf.labEvaluation.matchesCurrentModel && ' (run on an older model)'}.
          </p>
          <table className="w-full text-sm" style={{ fontVariantNumeric: 'tabular-nums' }}>
            <thead className="text-left text-xs text-dark-2">
              <tr><th className="py-1">Class</th><th>CIC recall</th><th>Lab result</th><th>Lab flows</th><th>Predicted as (lab)</th></tr>
            </thead>
            <tbody>
              {Object.entries(rf.labEvaluation.perLabel).map(([c, v]) => (
                <tr key={c} className="border-t border-dark-5">
                  <td className="py-1">{c}</td>
                  <td>{c === 'BENIGN' ? '—' : pct(rf.labEvaluation.cicComparison[c]?.cicRecall)}</td>
                  <td className="font-semibold">{c === 'BENIGN' ? `${pct(v.falsePositiveRate)} wrongly flagged` : `${pct(v.recall)} recall`}</td>
                  <td>{formatNumber(v.flows)}</td>
                  <td className="text-xs text-dark-1">{Object.entries(v.predicted).map(([k, n]) => `${k} ${formatNumber(n)}`).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <ul className="mt-2 list-disc pl-5 text-xs text-dark-2">{rf.labEvaluation.notes.map((n) => <li key={n}>{n}</li>)}</ul>
        </>
      )}
      <h4 className="mb-1 mt-5 text-sm font-semibold">Most important features</h4>
      <ol className="list-decimal pl-5 text-sm text-dark-1">
        {rf.featureImportances.slice(0, 8).map((f) => <li key={f.feature}>{nice(f.feature)}: {(f.importance * 100).toFixed(1)}%</li>)}
      </ol>
    </Modal>
  );
}

function BaselineModal({ opened, onClose, onDone }) {
  const [source, setSource] = useState('live');
  const [hours, setHours] = useState('24');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);
  useEffect(() => { if (opened) { setError(null); setResult(null); } }, [opened]);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api('/ml/baseline', { method: 'POST', body: { source, hours: Number(hours) } });
      setResult(r.model);
      onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={opened} onClose={onClose} title="Train host baseline" size="max-w-lg">
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Alert type="info">
          The baseline learns what <b>normal</b> looks like. Pick a period without attacks or unusual activity: anything in it
          will be treated as normal afterwards. Simulation data includes a synthetic port scan every 3 minutes
          unless <code>XENONET_SIM_ANOMALIES=false</code>.
        </Alert>
        <div className="grid grid-cols-2 gap-3">
          <Select label="Data source" value={source} onChange={(e) => setSource(e.target.value)}
            options={[{ value: 'live', label: 'Live capture' }, { value: 'replay', label: 'Pcap replay' }, { value: 'simulation', label: 'Simulation' }]} />
          <Select label="Period" value={hours} onChange={(e) => setHours(e.target.value)}
            options={[['1', 'Last hour'], ['6', 'Last 6 hours'], ['24', 'Last 24 hours'], ['168', 'Last 7 days']].map(([value, label]) => ({ value, label }))} />
        </div>
        {error && <Alert type="error">{error}</Alert>}
        {result && <Alert type="success" title="Baseline trained">{formatNumber(result.windows)} windows from {result.hosts} hosts. New host windows are scored from now on.</Alert>}
        <div className="flex justify-end gap-2">
          <Button variant="default" onClick={onClose}>Close</Button>
          <Button type="submit" loading={busy} leftIcon={IconBrain}>Train</Button>
        </div>
      </form>
    </Modal>
  );
}

// ── detection detail ──
function DetectionDetail({ id, onClose }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    if (!id) return;
    setData(null);
    api(`/detections/${id}`).then(setData).catch((e) => setError(e.message));
  }, [id]);
  const d = data?.detection;
  const ev = data?.evidence;
  return (
    <Modal opened={!!id} onClose={onClose} title="Detection details" size="max-w-2xl">
      {error && <Alert type="error">{error}</Alert>}
      {!data && !error && <Loader />}
      {d && (
        <div className="flex flex-col gap-4 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge s={d.severity} />
            <span className="text-base font-semibold">{d.label}</span>
            <Badge color={SOURCE_COLOR[d.source]}>{d.source}</Badge>
            <span className="text-dark-2">{LABEL_HELP[d.label]}</span>
          </div>
          <Alert type="info">
            This is a <b>model output</b>, not a confirmed attack.{' '}
            {d.kind === 'flow'
              ? `The flow classifier gave "${d.label}" a probability of ${Math.round(d.confidence * 100)}%.`
              : [
                (d.reasons ?? ['isolation_forest']).includes('isolation_forest')
                  && `The Isolation Forest scored this window ${d.score} (flag threshold ${d.threshold}); it is at least as unusual as ${d.percentile}% of the baseline windows.`,
                d.beyondRange?.length
                  && `Values far above anything seen while learning the baseline: ${d.beyondRange.map((b) => `${nice(b.feature)} ${formatNumber(b.value)} (baseline max ${formatNumber(b.baselineMax)})`).join(', ')}.`,
              ].filter(Boolean).join(' ')}
            {d.source === 'simulation' && ' The traffic itself was generated by the simulator.'}
          </Alert>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 sm:grid-cols-3">
            {(d.kind === 'flow'
              ? [['Source', `${d.srcIp}`], ['Destination', `${d.dstIp}:${d.dstPort}`], ['Protocol', d.protocol]]
              : [['Host', d.hostIp], ['Window', `${formatDateTime(d.windowStart)} (60 s)`], ['Model', 'Host baseline']]
            ).concat([['Observed', formatDateTime(d.observedAt)], ['Model version', d.modelTrainedAt ? formatDateTime(d.modelTrainedAt) : d.model]])
              .map(([k, v]) => <div key={k}><dt className="text-xs text-dark-2">{k}</dt><dd className="mt-0.5 font-mono text-[13px]">{v}</dd></div>)}
          </dl>
          {d.probabilities && Object.keys(d.probabilities).length > 0 && (
            <p className="text-dark-1">Class probabilities: {Object.entries(d.probabilities).map(([k, v]) => `${k} ${Math.round(v * 100)}%`).join(' · ')}</p>
          )}
          <div>
            <h4 className="mb-1 font-semibold">Why: features furthest from normal</h4>
            <p className="mb-2 text-xs text-dark-2">
              {d.kind === 'flow'
                ? 'Compared with typical BENIGN training traffic, weighted by how much the model relies on each feature.'
                : "Compared with this network's baseline. Deviation = distance from the typical value in interquartile ranges."}
            </p>
            {d.explanation.length ? (
              <table className="w-full text-xs" style={{ fontVariantNumeric: 'tabular-nums' }}>
                <thead className="text-left text-dark-2"><tr><th className="py-1">Feature</th><th>This {d.kind === 'flow' ? 'flow' : 'window'}</th><th>Typical</th><th>Deviation</th></tr></thead>
                <tbody>
                  {d.explanation.map((e) => (
                    <tr key={e.feature} className="border-t border-dark-5">
                      <td className="py-1">{nice(e.feature)}</td><td>{formatNumber(e.value)}</td><td>{formatNumber(e.typical)}</td>
                      <td>{e.deviation > 0 ? '+' : ''}{e.deviation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <p className="text-dark-2">No explanation recorded.</p>}
          </div>
          <div>
            <h4 className="mb-1 font-semibold">Evidence</h4>
            {!ev && <p className="text-dark-2">The underlying record has expired (flows are kept 7 days).</p>}
            {ev && d.kind === 'flow' && (
              <p className="text-dark-1">
                {ev.protocol} flow {ev.srcIp}:{ev.srcPort} → {ev.dstIp}:{ev.dstPort}, {formatNumber(ev.fwdPackets + ev.bwdPackets)} packets,
                {' '}{formatBytes(ev.fwdBytes + ev.bwdBytes)}, state <b>{ev.tcpState ?? '—'}</b>, ended by {ev.endReason}.
              </p>
            )}
            {ev && d.kind === 'host' && (
              <div className="grid grid-cols-2 gap-x-4 gap-y-0.5 text-xs sm:grid-cols-3">
                {Object.entries(ev.features).map(([k, v]) => <span key={k}><span className="text-dark-2">{nice(k)}:</span> {formatNumber(v)}</span>)}
              </div>
            )}
          </div>
        </div>
      )}
    </Modal>
  );
}

export default function ThreatDetection() {
  const [minutes, setMinutes] = useState(1440);
  const [source, setSource] = useState('');
  const [severity, setSeverity] = useState('');
  const [kind, setKind] = useState('');
  const [list, setList] = useState({ items: [], total: 0 });
  const [summary, setSummary] = useState(null);
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);

  const loadStatus = useCallback(() => api('/ml/status').then(setStatus).catch((e) => setError(e.message)), []);
  const load = useCallback(async () => {
    setLoading(true);
    const qs = new URLSearchParams({ minutes: String(minutes), ...(source && { source }), ...(severity && { severity }), ...(kind && { kind }) });
    try {
      const [l, s] = await Promise.all([api(`/detections?${qs}&limit=100`), api(`/detections/summary?${qs}`)]);
      setList(l);
      setSummary(s);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [minutes, source, severity, kind]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    loadStatus();
    const t = setInterval(loadStatus, 15_000);
    return () => clearInterval(t);
  }, [loadStatus]);
  useSocketEvent('detections:new', load);

  const sel = 'h-[34px] rounded-md border border-dark-4 bg-dark-6 px-3 text-sm outline-none focus:border-brand-6 cursor-pointer';
  const columns = [
    { key: 'time', header: 'Detected', render: (d) => <span className="text-dark-1" title={formatDateTime(d.detectedAt)}>{timeAgo(d.detectedAt)}</span> },
    { key: 'sev', header: 'Severity', render: (d) => <SeverityBadge s={d.severity} /> },
    { key: 'label', header: 'Finding', render: (d) => <span className="font-medium" title={LABEL_HELP[d.label]}>{d.label}</span> },
    {
      key: 'who', header: 'Where', render: (d) => (
        <span className="font-mono text-xs">{d.kind === 'flow' ? `${d.srcIp} → ${d.dstIp}:${d.dstPort}` : `host ${d.hostIp}`}</span>
      ),
    },
    {
      key: 'conf', header: 'Model', render: (d) => (
        <span className="text-dark-1">
          {d.kind === 'flow' ? `RF · ${Math.round(d.confidence * 100)}%`
            : (d.reasons ?? ['isolation_forest']).map((r) => (r === 'isolation_forest' ? `iForest p${d.percentile}` : 'beyond baseline')).join(' + ')}
        </span>
      ),
    },
    { key: 'src', header: 'Data', render: (d) => <Badge color={SOURCE_COLOR[d.source]}>{d.source}</Badge> },
    { key: 'x', header: '', className: 'text-right', render: (d) => <Button size="xs" variant="subtle" onClick={() => setSelected(d._id)}>Details</Button> },
  ];

  return (
    <>
      <PageHeader
        title="Threat Detection"
        description="Machine-learning findings on monitored traffic. Each one is a model output with its evidence, for a person to review."
        actions={<Button variant="default" leftIcon={IconRefresh} onClick={() => { load(); loadStatus(); }}>Refresh</Button>}
      />
      <ModelStatus status={status} onTrained={loadStatus} />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <select aria-label="Time window" className={sel} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
          {[[60, 'Last hour'], [1440, 'Last 24 hours'], [10080, 'Last 7 days'], [43200, 'Last 30 days']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Data source" className={sel} value={source} onChange={(e) => setSource(e.target.value)}>
          {[['', 'All sources'], ['live', 'Live'], ['replay', 'Replay'], ['simulation', 'Simulation']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Model" className={sel} value={kind} onChange={(e) => setKind(e.target.value)}>
          {[['', 'Both models'], ['flow', 'Flow classifier'], ['host', 'Host baseline']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Severity" className={sel} value={severity} onChange={(e) => setSeverity(e.target.value)}>
          {[['', 'All severities'], ...SEVERITIES.map((s) => [s, s[0].toUpperCase() + s.slice(1)])].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </div>
      {error && <div className="mb-4"><Alert type="error">{error}</Alert></div>}

      <div className={`mb-4 grid grid-cols-2 gap-3 md:grid-cols-5 transition-opacity ${loading ? 'opacity-60' : ''}`}>
        <Card className="!p-3.5">
          <p className="text-xs text-dark-2">Detections</p>
          <p className="mt-1 text-2xl font-semibold text-white">{summary ? formatNumber(summary.total) : '—'}</p>
          {summary?.bySource?.simulation > 0 && <p className="mt-0.5 text-xs text-warn">{formatNumber(summary.bySource.simulation)} from simulation</p>}
        </Card>
        {SEVERITIES.map((s) => (
          <Card key={s} className="!p-3.5">
            <p className="flex items-center gap-1.5 text-xs text-dark-2"><SeverityBadge s={s} /></p>
            <p className="mt-1.5 text-2xl font-semibold text-white">{summary ? formatNumber(summary.bySeverity[s] ?? 0) : '—'}</p>
          </Card>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
        <Card>
          <CardHeader title="Detections" description={`${formatNumber(list.total)} in this window${list.total > 100 ? ' (newest 100 shown)' : ''}`} />
          {list.items.length || loading ? (
            <Table columns={columns} rows={list.items} rowKey={(d) => d._id} loading={loading} />
          ) : (
            <EmptyState icon={IconShieldCheck} title="No detections in this window">
              {status?.models?.flowClassifier?.available || status?.models?.hostBaseline?.available
                ? 'The models are running and found nothing above their thresholds.'
                : 'No model is trained yet, so nothing is being analysed. See the model cards above.'}
            </EmptyState>
          )}
        </Card>
        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader title="By finding" />
            {summary?.byLabel?.length ? (
              <ul className="space-y-2 text-sm">
                {summary.byLabel.map((l) => (
                  <li key={l.label} className="flex items-center justify-between gap-2" title={LABEL_HELP[l.label]}>
                    <span className="flex items-center gap-1.5"><IconInfoCircle size={14} className="text-dark-3" />{l.label}</span>
                    <span className="font-semibold" style={{ fontVariantNumeric: 'tabular-nums' }}>{formatNumber(l.count)}</span>
                  </li>
                ))}
              </ul>
            ) : <p className="text-sm text-dark-2">Nothing yet.</p>}
          </Card>
          <Card>
            <CardHeader title="Most-flagged addresses" />
            {summary?.topHosts?.length ? (
              <ul className="space-y-2 text-sm">
                {summary.topHosts.map((h) => (
                  <li key={h.ip} className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs">{h.ip}<span className="ml-2 font-sans text-dark-2">{h.labels.join(', ')}</span></span>
                    <span className="font-semibold" style={{ fontVariantNumeric: 'tabular-nums' }}>{formatNumber(h.count)}</span>
                  </li>
                ))}
              </ul>
            ) : <p className="flex items-center gap-1.5 text-sm text-dark-2"><IconCircleCheck size={15} /> Nothing flagged.</p>}
          </Card>
        </div>
      </div>
      <DetectionDetail id={selected} onClose={() => setSelected(null)} />
    </>
  );
}
