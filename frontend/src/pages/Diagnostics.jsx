// Network Diagnostics: run real tests through the agent and keep every result
// as evidence. Also shows the continuous latency/packet-loss probes.
import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  IconChevronDown, IconChevronRight, IconPlayerPlayFilled, IconStethoscope, IconWorld, IconRouter,
} from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Badge, RESULT_COLOR } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Alert, EmptyState } from '../components/ui/Feedback.jsx';
import { Select, TextInput } from '../components/ui/Form.jsx';
import { formatDateTime, timeAgo } from '../utils/format.js';

const TESTS = {
  connectivity: { label: 'Connectivity check', target: 'Hostname to test (optional)', placeholder: 'example.com',
    help: 'Step-by-step check: interface → gateway → internet by IP → DNS → HTTPS. The first failing step shows where the problem is.' },
  ping: { label: 'Ping', target: 'Host or IP', placeholder: '1.1.1.1', help: 'Reachability, latency, jitter and packet loss using ICMP echo. Some hosts block ICMP, so no reply doesn\'t always mean down.' },
  traceroute: { label: 'Traceroute', target: 'Host or IP', placeholder: 'example.com', help: 'The router-by-router path to a host. Takes up to a minute.' },
  dns: { label: 'DNS lookup', target: 'Hostname', placeholder: 'example.com', help: 'Resolves a name with your system DNS and compares with a public resolver (1.1.1.1).' },
  http: { label: 'HTTP(S) check', target: 'URL', placeholder: 'https://example.com', help: 'Status code, response time, redirects and TLS certificate expiry.' },
  tcp: { label: 'TCP port check', target: 'Host or IP', placeholder: 'example.com', help: 'Tries to open one TCP connection to one port (not a scan).' },
  interfaces: { label: 'Local interfaces', target: null, help: 'Addresses, gateway, DNS servers and error counters of this machine\'s network adapters.' },
};

const fmtMs = (v) => (v == null ? '—' : `${v} ms`);

// ── structured result views (one per test type) ──
function Kv({ items }) {
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
      {items.map(([k, v]) => (
        <div key={k}>
          <dt className="text-xs text-dark-2">{k}</dt>
          <dd className="mt-0.5 font-medium">{v ?? '—'}</dd>
        </div>
      ))}
    </dl>
  );
}

function PingView({ m }) {
  return <Kv items={[['Sent / received', `${m.sent} / ${m.received}`], ['Packet loss', `${m.lossPercent}%`],
    ['Latency min / avg / max', `${m.rttMinMs ?? '—'} / ${m.rttAvgMs ?? '—'} / ${m.rttMaxMs ?? '—'} ms`], ['Jitter', fmtMs(m.jitterMs)]]} />;
}

function TracerouteView({ m }) {
  return (
    <table className="w-full text-sm">
      <thead className="text-left text-xs text-dark-2">
        <tr><th className="py-1 pr-3">Hop</th><th className="pr-3">Address</th><th>Round-trip times</th></tr>
      </thead>
      <tbody>
        {m.hops.map((h) => (
          <tr key={h.hop} className="border-t border-dark-5">
            <td className="py-1 pr-3">{h.hop}</td>
            <td className="pr-3 font-mono">{h.address ?? <span className="text-dark-3">no answer</span>}</td>
            <td className="text-dark-1">{h.rttMs.map((r) => (r == null ? '*' : `${r} ms`)).join('  ')}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function DnsView({ m }) {
  const row = (name, r) => r && (
    <tr className="border-t border-dark-5">
      <td className="py-1 pr-3">{name}<div className="text-xs text-dark-2">{r.resolvers?.join(', ')}</div></td>
      <td className="pr-3">{r.rcode}</td>
      <td className="pr-3">{fmtMs(r.latencyMs)}</td>
      <td className="font-mono text-xs">{r.answers.join(', ') || r.error}</td>
    </tr>
  );
  return (
    <table className="w-full text-sm">
      <thead className="text-left text-xs text-dark-2"><tr><th className="py-1">Resolver</th><th>Result</th><th>Time</th><th>{m.record} answers</th></tr></thead>
      <tbody>{row('System DNS', m.system)}{row('Public resolver', m.comparison)}</tbody>
    </table>
  );
}

function HttpView({ m }) {
  return (
    <Kv items={[
      ['Status code', m.statusCode], ['Response time', fmtMs(m.latencyMs)], ['Redirects', m.redirects],
      ['Server', m.server], ['Final URL', m.finalUrl && <span className="break-all text-xs">{m.finalUrl}</span>],
      ...(m.tls ? [
        ['TLS certificate', m.tls.valid ? 'valid' : <span className="text-brand-4">{m.tls.error}</span>],
        ['Expires', m.tls.expiresAt && `${m.tls.daysLeft} days`], ['Issuer', m.tls.issuer]] : []),
    ]} />
  );
}

function InterfacesView({ m }) {
  return (
    <div className="flex flex-col gap-3">
      <Kv items={[['Default gateway', m.gateway], ['DNS servers', m.dnsServers.join(', ')]]} />
      {m.interfaces.map((i) => (
        <Kv key={i.name + i.ip} items={[['Interface', i.name], ['Address', `${i.ip} (${i.network})`],
          ['Link speed', i.speedMbps ? `${i.speedMbps} Mbps` : '—'], ['Errors / drops', `${i.errorsIn + i.errorsOut} / ${i.dropsIn + i.dropsOut}`]]} />
      ))}
    </div>
  );
}

const STEP_LABEL = { interfaces: '1. Local interface', gateway: '2. Gateway', internet_ip: '3. Internet (by IP)', dns: '4. DNS', http: '5. HTTPS request' };

function ConnectivityView({ m }) {
  return (
    <ol className="flex flex-col gap-1.5 text-sm">
      {Object.entries(m.steps).map(([k, r]) => (
        <li key={k} className="flex items-start gap-2">
          <Badge color={RESULT_COLOR[r.status]} className="mt-0.5 w-12 justify-center">{r.status}</Badge>
          <span className="w-36 shrink-0 font-medium">{STEP_LABEL[k] ?? k}</span>
          <span className="text-dark-1">{r.observed}</span>
        </li>
      ))}
    </ol>
  );
}

const VIEWS = { ping: PingView, traceroute: TracerouteView, dns: DnsView, http: HttpView, interfaces: InterfacesView, connectivity: ConnectivityView,
  tcp: ({ m }) => <Kv items={[['Port', m.port], ['State', m.state], ['Connect time', fmtMs(m.connectMs ?? m.elapsedMs)]]} /> };

function ResultRow({ r }) {
  const [open, setOpen] = useState(false);
  const View = VIEWS[r.test];
  const hasDetail = r.status !== 'running' && r.measurements && Object.keys(r.measurements).length > 0;
  return (
    <li className="border-t border-dark-4 first:border-t-0">
      <button
        type="button"
        onClick={() => hasDetail && setOpen((o) => !o)}
        className={`flex w-full items-start gap-3 px-1 py-2.5 text-left text-sm ${hasDetail ? 'cursor-pointer hover:bg-dark-5/40' : 'cursor-default'}`}
        aria-expanded={hasDetail ? open : undefined}
      >
        <span className="mt-0.5 text-dark-2">{hasDetail ? (open ? <IconChevronDown size={16} /> : <IconChevronRight size={16} />) : <span className="inline-block w-4" />}</span>
        <Badge color={RESULT_COLOR[r.status]} className="mt-0.5 w-16 justify-center">{r.status === 'running' ? 'running…' : r.status}</Badge>
        <span className="w-40 shrink-0">
          <span className="font-medium">{TESTS[r.test]?.label ?? r.test}</span>
          <span className="block truncate font-mono text-xs text-dark-2">{r.target || 'this machine'}</span>
        </span>
        <span className="min-w-0 flex-1 text-dark-0">{r.observed ?? 'Waiting for the agent…'}</span>
        <span className="shrink-0 text-right text-xs text-dark-2" title={formatDateTime(r.startedAt)}>
          {timeAgo(r.startedAt)}
          {r.durationMs != null && <span className="block">{(r.durationMs / 1000).toFixed(1)} s</span>}
        </span>
      </button>
      {open && View && (
        <div className="mb-3 ml-8 rounded-lg border border-dark-4 bg-dark-7 p-3.5">
          <View m={r.measurements} />
          <p className="mt-3 text-xs text-dark-3">Run by {r.requestedBy?.email ?? 'system'} on {formatDateTime(r.startedAt)}.</p>
        </div>
      )}
    </li>
  );
}

function RunForm({ onStarted }) {
  const [params] = useSearchParams();
  const [test, setTest] = useState('connectivity');
  const [target, setTarget] = useState(params.get('target') ?? '');
  const [port, setPort] = useState('443');
  const [count, setCount] = useState('4');
  const [record, setRecord] = useState('A');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (params.get('target')) setTest('ping');
  }, [params]);

  const t = TESTS[test];
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const options = test === 'tcp' ? { port: Number(port) } : test === 'ping' ? { count: Number(count) } : test === 'dns' ? { record } : {};
    try {
      const r = await api('/diagnostics', { method: 'POST', body: { test, target: t.target ? target.trim() : '', options } });
      onStarted(r.result);
    } catch (err) {
      setError(err.fieldMessages?.length ? err.fieldMessages.join('; ') : err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <Select label="Test" value={test} onChange={(e) => { setTest(e.target.value); setError(null); }}
          options={Object.entries(TESTS).map(([value, v]) => ({ value, label: v.label }))} className="!w-48" />
        {t.target && (
          <div className="min-w-56 flex-1">
            <TextInput label={t.target} value={target} onChange={(e) => setTarget(e.target.value)} placeholder={t.placeholder}
              required={test !== 'connectivity'} maxLength={300} spellCheck={false} autoComplete="off" />
          </div>
        )}
        {test === 'tcp' && <TextInput label="Port" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} required className="!w-24" />}
        {test === 'ping' && <TextInput label="Packets" type="number" min={1} max={20} value={count} onChange={(e) => setCount(e.target.value)} className="!w-24" />}
        {test === 'dns' && <Select label="Record" value={record} onChange={(e) => setRecord(e.target.value)}
          options={['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME'].map((v) => ({ value: v, label: v }))} className="!w-24" />}
        <Button type="submit" loading={busy} leftIcon={IconPlayerPlayFilled}>Run</Button>
      </div>
      <p className="text-xs text-dark-2">{t.help}</p>
      {error && <Alert type="error">{error}</Alert>}
    </form>
  );
}

function ProbeCards() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(() => api('/diagnostics/probes?minutes=60').then(setData).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);
  useSocketEvent('monitoring:probes', load);

  return (
    <Card className="mb-4">
      <CardHeader
        title="Continuous monitoring (last 60 min)"
        description="The agent pings the gateway and 1.1.1.1 every minute. These are real measurements, in every agent mode."
      />
      {error && <Alert type="error">{error}</Alert>}
      {data && !data.targets.length && (
        <p className="text-sm text-dark-2">No probe samples yet. They appear about a minute after the agent starts.</p>
      )}
      <div className="grid gap-3 md:grid-cols-2">
        {data?.targets.map((t) => (
          <div key={t.target} className="rounded-lg border border-dark-4 bg-dark-7 p-3.5">
            <div className="mb-3 flex items-center gap-2">
              {t.kind === 'gateway' ? <IconRouter size={18} className="text-brand-4" /> : <IconWorld size={18} className="text-info" />}
              <span className="font-semibold">{t.kind === 'gateway' ? 'Gateway' : 'Internet'}</span>
              <span className="font-mono text-xs text-dark-2">{t.target}</span>
              <Badge color={t.last?.reachable ? 'green' : 'red'} className="ml-auto">{t.last?.reachable ? 'reachable' : 'no reply'}</Badge>
            </div>
            <Kv items={[
              ['Availability', `${t.availabilityPercent}%`], ['Avg latency', fmtMs(t.avgRttMs)],
              ['Avg packet loss', `${t.avgLossPercent}%`], ['Avg jitter', fmtMs(t.avgJitterMs)],
            ]} />
            <p className="mt-2 text-xs text-dark-3">{t.samples} samples · last {timeAgo(t.last.ts)}</p>
          </div>
        ))}
      </div>
    </Card>
  );
}

export default function Diagnostics() {
  const { hasRole } = useAuth();
  const [results, setResults] = useState({ items: [], total: 0 });
  const [error, setError] = useState(null);

  const load = useCallback(() => api('/diagnostics?limit=30').then(setResults).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  // Replace the "running" row when the agent finishes.
  useSocketEvent('diagnostic:finished', (r) => {
    setResults((prev) => {
      const exists = prev.items.some((i) => i._id === r._id);
      return exists ? { ...prev, items: prev.items.map((i) => (i._id === r._id ? r : i)) } : prev;
    });
  });
  // A run started by another user (or another tab): reload so it appears.
  useSocketEvent('diagnostic:started', (r) => {
    if (!results.items.some((i) => i._id === r.id)) load();
  });

  const started = (r) => setResults((prev) => ({ ...prev, total: prev.total + 1, items: [r, ...prev.items.filter((i) => i._id !== r._id)] }));

  return (
    <>
      <PageHeader title="Network Diagnostics" description="Real tests run by the agent on this machine. Every result is stored as evidence for investigations." />
      <ProbeCards />
      {hasRole('analyst') ? (
        <Card className="mb-4">
          <CardHeader title="Run a diagnostic" />
          <RunForm onStarted={started} />
        </Card>
      ) : (
        <div className="mb-4"><Alert type="info">Viewers can see results. Running diagnostics requires the analyst or admin role.</Alert></div>
      )}
      <Card>
        <CardHeader title="Results" description={`${results.total} diagnostic run${results.total === 1 ? '' : 's'} stored. Click a row for the full measurements.`} />
        {error && <Alert type="error">{error}</Alert>}
        {results.items.length ? (
          <ul>{results.items.map((r) => <ResultRow key={r._id} r={r} />)}</ul>
        ) : (
          <EmptyState icon={IconStethoscope} title="No diagnostics yet">
            Start with a <b>connectivity check</b>: it tests every layer from your network adapter to a real website.
          </EmptyState>
        )}
      </Card>
    </>
  );
}
