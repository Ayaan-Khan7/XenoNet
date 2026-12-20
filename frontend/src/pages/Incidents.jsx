// Incident Management: correlated incidents, worst first, with live updates.
import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { IconRefresh, IconShieldCheck } from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Badge, SOURCE_COLOR, SeverityBadge } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert, EmptyState } from '../components/ui/Feedback.jsx';
import { Table } from '../components/ui/Table.jsx';
import { formatDateTime, formatNumber, timeAgo } from '../utils/format.js';

export const STATUS_COLOR = {
  open: 'red', investigating: 'blue', contained: 'orange', resolved: 'green', false_positive: 'gray', merged: 'gray',
};
export const STATUS_LABEL = {
  open: 'Open', investigating: 'Investigating', contained: 'Contained', resolved: 'Resolved', false_positive: 'False positive', merged: 'Merged',
};
export function StatusBadge({ status }) {
  return <Badge color={STATUS_COLOR[status]}>{STATUS_LABEL[status]}</Badge>;
}

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export default function Incidents() {
  const [params, setParams] = useSearchParams();
  const ip = params.get('ip') ?? ''; // e.g. from Reports → most active hosts
  const [status, setStatus] = useState(ip ? 'all' : 'active');
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');
  const [assigned, setAssigned] = useState('');
  const [page, setPage] = useState(1);
  const [data, setData] = useState({ items: [], total: 0, pages: 1 });
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    const qs = new URLSearchParams({ status, page: String(page), ...(severity && { severity }), ...(source && { source }), ...(assigned && { assigned }), ...(ip && { ip }) });
    try {
      const [list, s] = await Promise.all([api(`/incidents?${qs}`), api('/incidents/summary')]);
      setData(list);
      setSummary(s);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [status, severity, source, assigned, ip, page]);

  useEffect(() => { setLoading(true); load(); }, [load]);
  useEffect(() => { setPage(1); }, [status, severity, source, assigned, ip]);
  useSocketEvent('incidents:changed', load);

  const sel = 'h-[34px] rounded-md border border-dark-4 bg-dark-6 px-3 text-sm outline-none focus:border-brand-6 cursor-pointer';
  const columns = [
    { key: 'ref', header: 'Incident', render: (i) => <Link to={`/incidents/${i._id}`} className="font-mono text-xs text-brand-4 hover:underline">{i.ref}</Link> },
    { key: 'sev', header: 'Severity', render: (i) => <SeverityBadge s={i.severity} /> },
    {
      key: 'title', header: 'What happened', render: (i) => (
        <Link to={`/incidents/${i._id}`} className="font-medium text-dark-0 hover:underline">{i.title}</Link>
      ),
    },
    { key: 'status', header: 'Status', render: (i) => <StatusBadge status={i.status} /> },
    { key: 'n', header: 'Detections', className: 'text-right', render: (i) => <span style={{ fontVariantNumeric: 'tabular-nums' }}>{formatNumber(i.detectionCount)}</span> },
    { key: 'last', header: 'Last activity', render: (i) => <span className="text-dark-1" title={formatDateTime(i.lastSeen)}>{timeAgo(i.lastSeen)}</span> },
    { key: 'who', header: 'Assignee', render: (i) => <span className="text-dark-1">{i.assignedTo?.name ?? '—'}</span> },
    { key: 'src', header: 'Data', render: (i) => <Badge color={SOURCE_COLOR[i.source]}>{i.source}</Badge> },
  ];
  const act = summary?.activeBySeverity ?? {};

  return (
    <>
      <PageHeader
        title="Incident Management"
        description="Detections grouped by the host that caused them: one incident per attack, not one alert per packet flow."
        actions={<Button variant="default" leftIcon={IconRefresh} onClick={load}>Refresh</Button>}
      />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-6">
        <Card className="!p-3.5">
          <p className="text-xs text-dark-2">Active incidents</p>
          <p className="mt-1 text-2xl font-semibold text-white">{summary ? formatNumber(summary.active) : '—'}</p>
          {summary?.oldestOpen && (
            <p className="mt-0.5 text-xs text-dark-2">oldest open: <Link className="text-brand-4 hover:underline" to={`/incidents/${summary.oldestOpen.id}`}>{summary.oldestOpen.ref}</Link>, {timeAgo(summary.oldestOpen.since)}</p>
          )}
        </Card>
        {SEVERITIES.map((s) => (
          <Card key={s} className="!p-3.5">
            <SeverityBadge s={s} />
            <p className="mt-1.5 text-2xl font-semibold text-white">{summary ? formatNumber(act[s] ?? 0) : '—'}</p>
          </Card>
        ))}
        <Card className="!p-3.5">
          <p className="text-xs text-dark-2">Active, unassigned</p>
          <p className="mt-1 text-2xl font-semibold text-white">{summary ? formatNumber(summary.unassignedActive) : '—'}</p>
        </Card>
      </div>

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <select aria-label="Status" className={sel} value={status} onChange={(e) => setStatus(e.target.value)}>
          {[['active', 'Active (open, investigating, contained)'], ['all', 'All statuses'], ...Object.entries(STATUS_LABEL)].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Severity" className={sel} value={severity} onChange={(e) => setSeverity(e.target.value)}>
          {[['', 'All severities'], ...SEVERITIES.map((s) => [s, s[0].toUpperCase() + s.slice(1)])].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Data source" className={sel} value={source} onChange={(e) => setSource(e.target.value)}>
          {[['', 'All sources'], ['live', 'Live'], ['replay', 'Replay'], ['simulation', 'Simulation']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Assignee" className={sel} value={assigned} onChange={(e) => setAssigned(e.target.value)}>
          {[['', 'Anyone'], ['me', 'Assigned to me'], ['none', 'Unassigned']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        {ip && (
          <button type="button" onClick={() => setParams({})} className="inline-flex h-[34px] items-center gap-1 rounded-md border border-brand-7 bg-brand-8/15 px-3 text-sm text-brand-4 cursor-pointer">
            Host {ip} <span aria-hidden>×</span><span className="sr-only">clear host filter</span>
          </button>
        )}
      </div>
      {error && <div className="mb-4"><Alert type="error">{error}</Alert></div>}

      <Card>
        <CardHeader title="Incidents" description={`${formatNumber(data.total)} matching${status === 'active' ? ', worst first' : ', most recent first'}`} />
        {data.items.length || loading ? (
          <Table columns={columns} rows={data.items} rowKey={(i) => i._id} loading={loading} />
        ) : (
          <EmptyState icon={IconShieldCheck} title="No incidents here">
            Incidents are opened automatically when the ML models flag activity (see Threat Detection).
          </EmptyState>
        )}
        {data.pages > 1 && (
          <div className="mt-3 flex items-center justify-end gap-2 text-sm text-dark-1">
            <Button size="xs" variant="default" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
            <span>Page {page} of {data.pages}</span>
            <Button size="xs" variant="default" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>Next</Button>
          </div>
        )}
      </Card>
    </>
  );
}
