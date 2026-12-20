// AI Investigation overview: which writer is configured, how grounding works,
// recent investigations, and incidents that can be investigated.
import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { IconShieldCheck, IconSparkles } from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Badge, SOURCE_COLOR, SeverityBadge } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert } from '../components/ui/Feedback.jsx';
import { Table } from '../components/ui/Table.jsx';
import { timeAgo } from '../utils/format.js';
import { StatusBadge } from './Incidents.jsx';

export function ProviderNotice({ status }) {
  if (!status) return null;
  if (!status.reachable) return <Alert type="error" title="AI engine not reachable">{status.error}. Start it to run investigations.</Alert>;
  if (!status.implemented) return <Alert type="error" title={`Provider "${status.provider}" is not available`}>{status.description}</Alert>;
  if (status.isMock) {
    return (
      <Alert type="warning" title="Mock provider: rule-based, not an AI model">
        Reports are written by fixed rules from the collected evidence. This tests the whole workflow without an API key.
        Every statement cites its evidence and must pass the grounding check, whichever writer is used.
      </Alert>
    );
  }
  return <Alert type="info" title={`Provider: ${status.provider}`}>{status.description}</Alert>;
}

export function useInvestigate() {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState('');
  const run = async (incidentId) => {
    setBusy(incidentId);
    setError('');
    try {
      const r = await api(`/incidents/${incidentId}/investigations`, { method: 'POST' });
      navigate(`/investigate/${r.investigation._id}`);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  };
  return { run, busy, error };
}

export default function Investigate() {
  const { hasRole } = useAuth();
  const canAct = hasRole('analyst');
  const [status, setStatus] = useState(null);
  const [recent, setRecent] = useState(null);
  const [incidents, setIncidents] = useState(null);
  const { run, busy, error } = useInvestigate();

  const load = useCallback(async () => {
    const [s, r, i] = await Promise.all([
      api('/llm/status'), api('/investigations?limit=20'), api('/incidents?status=all&limit=15'),
    ]);
    setStatus(s);
    setRecent(r.items);
    setIncidents(i.items);
  }, []);
  useEffect(() => { load().catch(() => {}); }, [load]);

  const usable = status?.reachable && status?.implemented;

  return (
    <div>
      <PageHeader title="AI Investigation"
        description="Explains an incident from the evidence XenoNet collected, separating facts from hypotheses, and proposes checks you can run." />
      <div className="mb-4"><ProviderNotice status={status} /></div>
      {error && <div className="mb-4"><Alert type="error">{error}</Alert></div>}

      <div className="mb-4 grid gap-4 lg:grid-cols-3">
        {[
          ['1. Evidence', 'Collected from stored data only: the incident, its detections, flows, activity windows, device inventory, diagnostics and model status. Each item gets an id (E1, E2…).'],
          ['2. Report', 'Findings (facts), hypotheses (possible explanations, with what would argue against them), next steps and limitations. Each statement cites evidence ids.'],
          ['3. Grounding check', 'Statements citing nothing, citing unknown evidence, or containing numbers or addresses not in the cited evidence are removed. Test results must cite a diagnostic that was actually run.'],
        ].map(([t, d]) => (
          <Card key={t} className="!p-4">
            <div className="mb-1 flex items-center gap-2 font-semibold"><IconShieldCheck size={16} className="text-brand-5" />{t}</div>
            <p className="text-sm text-dark-2">{d}</p>
          </Card>
        ))}
      </div>

      <Card className="mb-4">
        <CardHeader title="Recent investigations" description="Each run is kept, so earlier reports stay reproducible." />
        <Table
          loading={recent === null}
          rowKey={(r) => r.id}
          empty="No investigations yet. Pick an incident below."
          rows={recent ?? []}
          columns={[
            { key: 'when', header: 'When', render: (r) => <Link className="text-brand-4 hover:underline" to={`/investigate/${r.id}`}>{timeAgo(r.createdAt)}</Link> },
            { key: 'inc', header: 'Incident', render: (r) => (r.incident ? <span><span className="font-mono text-xs">{r.incident.ref}</span> {r.incident.title}</span> : '—') },
            { key: 'by', header: 'By', render: (r) => r.createdBy?.name ?? '—' },
            { key: 'content', header: 'Report', render: (r) => `${r.findings} findings · ${r.hypotheses} hypotheses${r.questions ? ` · ${r.questions} questions` : ''}` },
            { key: 'g', header: 'Grounding', render: (r) => (r.removed ? <Badge color="orange">{r.removed} removed</Badge> : <Badge color="green">all grounded</Badge>) },
            { key: 'p', header: 'Writer', render: (r) => <Badge color={r.isMock ? 'yellow' : 'blue'}>{r.isMock ? 'mock' : r.provider}</Badge> },
          ]}
        />
      </Card>

      <Card>
        <CardHeader title="Incidents" description={canAct ? 'Start an investigation for any incident.' : 'Analysts and admins can start investigations.'} />
        <Table
          loading={incidents === null}
          rowKey={(r) => r._id}
          empty="No incidents yet."
          rows={incidents ?? []}
          columns={[
            { key: 'ref', header: 'Incident', render: (r) => <Link className="font-mono text-xs text-brand-4 hover:underline" to={`/incidents/${r._id}`}>{r.ref}</Link> },
            { key: 'title', header: 'Title', render: (r) => r.title },
            { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge s={r.severity} /> },
            { key: 'st', header: 'Status', render: (r) => <StatusBadge status={r.status} /> },
            { key: 'src', header: 'Data', render: (r) => <Badge color={SOURCE_COLOR[r.source]}>{r.source}</Badge> },
            { key: 'last', header: 'Last activity', render: (r) => timeAgo(r.lastSeen) },
            {
              key: 'go', header: '', render: (r) => (canAct && r.status !== 'merged' ? (
                <Button size="xs" variant="light" leftIcon={IconSparkles} disabled={!usable || (busy && busy !== r._id)} loading={busy === r._id} onClick={() => run(r._id)}>
                  Investigate
                </Button>
              ) : null),
            },
          ]}
        />
      </Card>
    </div>
  );
}
