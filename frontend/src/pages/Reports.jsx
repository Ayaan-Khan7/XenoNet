// Reports (Milestone 10): a security summary for a period, computed from stored
// data, plus per-incident reports. Markdown downloads; print view for PDF.
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bar, BarChart, CartesianGrid, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { IconDownload, IconPrinter } from '@tabler/icons-react';
import { api } from '../api/client.js';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Badge, SOURCE_COLOR, SeverityBadge } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert } from '../components/ui/Feedback.jsx';
import { Select } from '../components/ui/Form.jsx';
import { Table } from '../components/ui/Table.jsx';
import { ChartCard, SERIES, axisProps, compact, gridProps, makeTooltip } from '../components/charts/ChartKit.jsx';
import { formatDateTime, formatNumber, timeAgo } from '../utils/format.js';
import { StatusBadge } from './Incidents.jsx';

/** Downloads a Markdown report (the server audits the export). */
export async function downloadReport(path) {
  const res = await fetch(`/api${path}`, { credentials: 'same-origin' });
  if (!res.ok) throw new Error((await res.json().catch(() => ({})))?.error?.message ?? `HTTP ${res.status}`);
  const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? 'xenonet-report.md';
  const url = URL.createObjectURL(await res.blob());
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function Stat({ label, value, hint }) {
  return (
    <Card className="!p-4">
      <p className="text-xs text-dark-2">{label}</p>
      <p className="mt-1 text-2xl font-bold" style={{ fontVariantNumeric: 'tabular-nums' }}>{value}</p>
      {hint && <p className="mt-0.5 text-xs text-dark-3">{hint}</p>}
    </Card>
  );
}

const durationText = (min) => (min == null ? '—' : min < 60 ? `${min} min` : min < 2880 ? `${Math.round(min / 6) / 10} h` : `${Math.round(min / 144) / 10} days`);
const shortDay = (d) => new Date(`${d}T00:00:00`).toLocaleDateString([], { day: 'numeric', month: 'short' });

export default function Reports() {
  const [days, setDays] = useState('7');
  const [source, setSource] = useState('');
  const [s, setS] = useState(null);
  const [loading, setLoading] = useState(false);
  const [incidents, setIncidents] = useState(null);
  const [error, setError] = useState('');
  const query = `days=${days}${source ? `&source=${source}` : ''}&tz=${new Date().getTimezoneOffset()}`;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [sum, inc] = await Promise.all([api(`/reports/summary?${query}`), api(`/incidents?status=all&limit=10${source ? `&source=${source}` : ''}`)]);
      setS(sum);
      setIncidents(inc.items);
      setError('');
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [query, source]);
  useEffect(() => { load(); }, [load]);

  const download = (path) => downloadReport(path).catch((e) => setError(e.message));
  const peak = s ? Math.max(...s.incidents.daily.map((d) => d.incidents)) : 0;

  return (
    <div>
      <PageHeader title="Reports" description="Computed from stored data when you open them. Detections are model outputs for review, not confirmed attacks."
        actions={<Button leftIcon={IconDownload} variant="default" disabled={!s} onClick={() => download(`/reports/summary?${query}&format=md`)}>Download Markdown</Button>} />

      <div className="mb-4 flex flex-wrap items-end gap-3">
        <Select label="Period" value={days} onChange={(e) => setDays(e.target.value)}
          options={[['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['14', 'Last 14 days'], ['30', 'Last 30 days']].map(([value, label]) => ({ value, label }))} />
        <Select label="Data" value={source} onChange={(e) => setSource(e.target.value)}
          options={[['', 'All sources'], ['live', 'Live only'], ['simulation', 'Simulation only'], ['replay', 'Replay only']].map(([value, label]) => ({ value, label }))} />
        {s && <p className="pb-2 text-xs text-dark-2">{formatDateTime(s.range.since)} to {formatDateTime(s.range.until)}</p>}
      </div>

      {error && <div className="mb-4"><Alert type="error">{error}</Alert></div>}
      {s?.dataSources.containsSimulation && (
        <div className="mb-4"><Alert type="warning" title="Includes simulated data">
          {formatNumber(s.dataSources.counts.simulation)} of the incidents in this period come from the simulator, not real traffic. Choose “Live only” for real activity.
        </Alert></div>
      )}

      {s && (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-5">
            <Stat label="Incidents opened" value={formatNumber(s.incidents.opened)} />
            <Stat label="Active now" value={formatNumber(s.incidents.activeNow)} hint="open, investigating or contained" />
            <Stat label="Closed in period" value={formatNumber(s.incidents.resolved + s.incidents.falsePositives)} hint={`${s.incidents.falsePositives} false positive${s.incidents.falsePositives === 1 ? '' : 's'}`} />
            <Stat label="Median time to close" value={durationText(s.incidents.medianMinutesToClose)} hint="opened → resolved / false positive" />
            <Stat label="Detections" value={formatNumber(s.detections.total)} hint="kept 30 days" />
          </div>

          <div className="mb-4 grid gap-4 xl:grid-cols-3">
            <ChartCard className="xl:col-span-2" title="Incidents opened per day" subtitle={peak ? `Busiest day: ${peak} opened` : 'No incidents in this period'} loading={loading}
              table={{ columns: [{ key: 'day', header: 'Day' }, { key: 'incidents', header: 'Incidents opened' }], rows: s.incidents.daily }}>
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={s.incidents.daily} margin={{ top: 8, right: 8, left: -12, bottom: 0 }} barCategoryGap="20%">
                  <CartesianGrid {...gridProps} />
                  <XAxis dataKey="day" {...axisProps} tickFormatter={shortDay} minTickGap={16} />
                  <YAxis {...axisProps} allowDecimals={false} tickFormatter={compact} width={40} />
                  <Tooltip cursor={{ fill: 'var(--chart-grid)', opacity: 0.4 }}
                    content={makeTooltip({ title: (d) => shortDay(d), rows: (d) => [{ label: 'incidents opened', value: formatNumber(d.incidents), color: SERIES[0] }] })} />
                  <Bar dataKey="incidents" fill={SERIES[0]} radius={[4, 4, 0, 0]} maxBarSize={24} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>

            <Card>
              <CardHeader title="By severity" description="Incidents opened in the period" />
              <ul className="space-y-2 text-sm">
                {Object.entries(s.incidents.bySeverity).map(([k, n]) => (
                  <li key={k} className="flex items-center justify-between"><SeverityBadge s={k} /><span className="font-semibold" style={{ fontVariantNumeric: 'tabular-nums' }}>{formatNumber(n)}</span></li>
                ))}
              </ul>
              <p className="mt-4 mb-1 text-xs text-dark-2">Current status of those incidents</p>
              <div className="flex flex-wrap gap-2 text-xs">
                {Object.entries(s.incidents.byStatus).map(([k, n]) => <span key={k} className="flex items-center gap-1"><StatusBadge status={k} /> {n}</span>)}
                {!Object.keys(s.incidents.byStatus).length && <span className="text-dark-2">No incidents.</span>}
              </div>
            </Card>
          </div>

          <div className="mb-4 grid gap-4 xl:grid-cols-2">
            <ChartCard title="Detections by type" subtitle="Flow classifier and host baseline together" loading={loading}
              table={{ columns: [{ key: 'label', header: 'Type' }, { key: 'total', header: 'Total' }, { key: 'flow', header: 'Flow classifier' }, { key: 'host', header: 'Host baseline' }], rows: s.detections.byLabel }}>
              {s.detections.byLabel.length ? (
                <ResponsiveContainer width="100%" height={Math.max(80, s.detections.byLabel.length * 36 + 24)}>
                  <BarChart data={s.detections.byLabel} layout="vertical" margin={{ top: 0, right: 48, left: 8, bottom: 0 }}>
                    <XAxis type="number" hide />
                    <YAxis type="category" dataKey="label" {...axisProps} axisLine={false} width={96} />
                    <Tooltip cursor={{ fill: 'var(--chart-grid)', opacity: 0.4 }}
                      content={makeTooltip({ title: (l) => l, rows: (d) => [
                        { label: 'detections', value: formatNumber(d.total), color: SERIES[0] },
                        { label: 'from the flow classifier', value: formatNumber(d.flow) },
                        { label: 'from the host baseline', value: formatNumber(d.host) },
                      ] })} />
                    <Bar dataKey="total" fill={SERIES[0]} radius={[0, 4, 4, 0]} maxBarSize={24} isAnimationActive={false}>
                      <LabelList dataKey="total" position="right" formatter={formatNumber} style={{ fill: 'var(--chart-ink)', fontSize: 12, fontVariantNumeric: 'tabular-nums' }} />
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : <p className="py-6 text-center text-sm text-dark-2">No detections in this period.</p>}
            </ChartCard>

            <Card>
              <CardHeader title="Response" />
              <dl className="grid grid-cols-2 gap-3 text-sm">
                <div><dt className="text-xs text-dark-2">Containment requests</dt><dd className="text-lg font-semibold">{s.containment.requested} {s.containment.simulated > 0 && <Badge color="yellow">{s.containment.simulated} simulated</Badge>}</dd></div>
                <div><dt className="text-xs text-dark-2">Rule runs</dt><dd className="text-lg font-semibold">{s.automation.ruleRuns}</dd></div>
                <div><dt className="text-xs text-dark-2">AI investigations</dt><dd className="text-lg font-semibold">{s.investigations}</dd></div>
                <div><dt className="text-xs text-dark-2">Diagnostics</dt><dd className="text-sm">{Object.entries(s.diagnostics).map(([k, v]) => `${v} ${k}`).join(' · ') || 'none'}</dd></div>
              </dl>
              {Object.keys(s.containment.byStatus).length > 0 && (
                <p className="mt-3 text-xs text-dark-2">Containment outcomes: {Object.entries(s.containment.byStatus).map(([k, v]) => `${v} ${k.replace('_', ' ')}`).join(', ')}</p>
              )}
              <p className="mt-4 mb-1 text-xs text-dark-2">Detection models</p>
              {s.models.reachable ? (
                <ul className="space-y-1 text-sm">
                  <li>Flow classifier: {s.models.flowClassifier.trained ? <>trained {timeAgo(s.models.flowClassifier.trainedAt)}{s.models.flowClassifier.labTested ? ', lab-tested' : <span className="text-warn">, not yet tested on this network</span>}</> : <span className="text-warn">not trained</span>}</li>
                  <li>Host baseline: {s.models.hostBaseline.trained ? `trained ${timeAgo(s.models.hostBaseline.trainedAt)} on ${s.models.hostBaseline.source ?? 'unknown'} data` : <span className="text-warn">not trained</span>}</li>
                </ul>
              ) : <p className="text-sm text-warn">The AI engine is not reachable.</p>}
            </Card>
          </div>

          <Card className="mb-4">
            <CardHeader title="Most active source hosts" description="Hosts that caused the most incidents in the period" />
            <Table rowKey={(h) => h.ip} empty="No incidents in this period." rows={s.topSources} columns={[
              { key: 'ip', header: 'Host', render: (h) => <Link className="font-mono text-brand-4 hover:underline" to={`/incidents?ip=${h.ip}`}>{h.ip}</Link> },
              { key: 'inc', header: 'Incidents', render: (h) => formatNumber(h.incidents) },
              { key: 'det', header: 'Detections', render: (h) => formatNumber(h.detections) },
              { key: 'sev', header: 'Highest severity', render: (h) => <SeverityBadge s={h.maxSeverity} /> },
              { key: 'src', header: 'Data', render: (h) => h.sources.map((x) => <Badge key={x} color={SOURCE_COLOR[x]}>{x}</Badge>) },
              { key: 'last', header: 'Last activity', render: (h) => timeAgo(h.lastSeen) },
            ]} />
          </Card>
        </>
      )}

      <Card>
        <CardHeader title="Incident reports" description="Everything about one incident: decision, hosts, detections, AI investigation, containment, timeline and audit trail." />
        <Table loading={incidents === null} rowKey={(r) => r._id} empty="No incidents yet." rows={incidents ?? []} columns={[
          { key: 'ref', header: 'Incident', render: (r) => <Link className="font-mono text-xs text-brand-4 hover:underline" to={`/incidents/${r._id}`}>{r.ref}</Link> },
          { key: 'title', header: 'Title', render: (r) => r.title },
          { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge s={r.severity} /> },
          { key: 'st', header: 'Status', render: (r) => <StatusBadge status={r.status} /> },
          { key: 'src', header: 'Data', render: (r) => <Badge color={SOURCE_COLOR[r.source]}>{r.source}</Badge> },
          { key: 'go', header: '', render: (r) => (
            <span className="flex gap-1">
              <Button size="xs" variant="subtle" leftIcon={IconDownload} onClick={() => download(`/reports/incidents/${r._id}?format=md`)}>Markdown</Button>
              <Link to={`/reports/incidents/${r._id}`} className="inline-flex h-7 items-center gap-1 rounded-md px-2.5 text-xs font-semibold text-dark-0 hover:bg-dark-6"><IconPrinter size={14} /> Print / PDF</Link>
            </span>
          ) },
        ]} />
      </Card>
    </div>
  );
}
