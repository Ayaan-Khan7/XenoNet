// Live Monitoring: throughput, flow activity, latency and the newest flows.
// One filter row at the top scopes every figure on the page.
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { api } from '../api/client.js';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { Card, PageHeader } from '../components/ui/Card.jsx';
import { Badge } from '../components/ui/Badge.jsx';
import { Alert } from '../components/ui/Feedback.jsx';
import {
  ChartCard, Legend, SERIES, axisProps, bitsPerSec, compact, gridProps, makeTooltip, timeTick,
} from '../components/charts/ChartKit.jsx';
import { formatBytes, formatDateTime, formatNumber, formatTime } from '../utils/format.js';

const RANGES = [
  { minutes: 15, label: '15 min' }, { minutes: 60, label: '1 hour' },
  { minutes: 360, label: '6 hours' }, { minutes: 1440, label: '24 hours' },
];
const SOURCES = [
  { value: '', label: 'All sources' }, { value: 'live', label: 'Live capture' },
  { value: 'replay', label: 'Pcap replay' }, { value: 'simulation', label: 'Simulation' },
];
const SOURCE_BADGE = { simulation: 'yellow', live: 'green', replay: 'blue' };
const STATE_COLOR = { closed: 'green', established: 'green', rejected: 'red', no_response: 'orange', reset: 'yellow', partial: 'gray' };
const REFRESH_MS = 10_000;
const CHART_H = 220;

// ── filter row ──
function FilterRow({ minutes, setMinutes, source, setSource }) {
  return (
    <div className="mb-4 flex flex-wrap items-center gap-3">
      <div role="radiogroup" aria-label="Time range" className="inline-flex rounded-md border border-dark-4 bg-dark-6 p-0.5">
        {RANGES.map((r) => (
          <button
            key={r.minutes}
            type="button"
            role="radio"
            aria-checked={minutes === r.minutes}
            onClick={() => setMinutes(r.minutes)}
            className={`rounded px-3 py-1 text-sm cursor-pointer ${minutes === r.minutes ? 'bg-dark-4 font-semibold text-white' : 'text-dark-1 hover:bg-dark-5'}`}
          >
            Last {r.label}
          </button>
        ))}
      </div>
      <select
        aria-label="Data source"
        value={source}
        onChange={(e) => setSource(e.target.value)}
        className="h-[34px] rounded-md border border-dark-4 bg-dark-6 px-3 text-sm outline-none focus:border-brand-6 cursor-pointer"
      >
        {SOURCES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
      </select>
      <span className="text-xs text-dark-2">Updates every {REFRESH_MS / 1000} s. Interface throughput and latency are machine-wide and not filtered by source.</span>
    </div>
  );
}

function StatTile({ label, value, note }) {
  return (
    <Card className="!p-3.5">
      <p className="text-xs text-dark-2">{label}</p>
      <p className="mt-1 text-2xl font-semibold text-white">{value}</p>
      {note && <p className="mt-0.5 text-xs text-dark-2">{note}</p>}
    </Card>
  );
}

// ── charts ──
function ThroughputChart({ data, minutes, loading }) {
  const Tip = useMemo(() => makeTooltip({
    title: (t) => formatDateTime(t),
    rows: (d) => [
      { label: 'received', value: bitsPerSec(d.recvBps), color: SERIES[0] },
      { label: 'sent', value: bitsPerSec(d.sentBps), color: SERIES[1] },
    ],
  }), []);
  const points = data?.points ?? [];
  return (
    <ChartCard
      title="Interface throughput"
      subtitle={`Bits per second (axis: K = thousand, M = million) on ${data?.interfaces?.join(', ') || 'the monitored interfaces'} (averaged per ${data?.bucketSeconds ?? '—'} s). Gaps mean the agent was not running.`}
      legend={<Legend items={[{ label: 'Received', color: SERIES[0] }, { label: 'Sent', color: SERIES[1] }]} />}
      loading={loading}
      table={{
        columns: [
          { key: 't', header: 'Time', format: formatDateTime },
          { key: 'recvBps', header: 'Received', format: bitsPerSec },
          { key: 'sentBps', header: 'Sent', format: bitsPerSec },
        ],
        rows: points.filter((p) => p.recvBps != null).reverse(),
      }}
    >
      <ResponsiveContainer width="100%" height={CHART_H}>
        <AreaChart data={points} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
          <CartesianGrid {...gridProps} />
          <XAxis dataKey="t" {...axisProps} tickFormatter={timeTick(minutes)} minTickGap={40} />
          <YAxis {...axisProps} width={44} tickFormatter={(v) => compact(v * 8)} />
          <Tooltip content={<Tip />} cursor={{ stroke: 'var(--chart-ink-2)', strokeWidth: 1 }} />
          <Area type="linear" dataKey="recvBps" stroke={SERIES[0]} strokeWidth={2} fill={SERIES[0]} fillOpacity={0.1}
            dot={false} activeDot={{ r: 4, stroke: 'var(--chart-surface)', strokeWidth: 2 }} isAnimationActive={false} connectNulls={false} />
          <Area type="linear" dataKey="sentBps" stroke={SERIES[1]} strokeWidth={2} fill={SERIES[1]} fillOpacity={0.1}
            dot={false} activeDot={{ r: 4, stroke: 'var(--chart-surface)', strokeWidth: 2 }} isAnimationActive={false} connectNulls={false} />
        </AreaChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

function FlowsChart({ data, minutes, loading }) {
  const points = useMemo(() => (data?.points ?? []).map((p) => ({ ...p, ok: p.flows - p.failed })), [data]);
  const Tip = useMemo(() => makeTooltip({
    title: (t) => formatDateTime(t),
    rows: (d) => [
      { label: 'flows completed or open', value: formatNumber(d.ok), color: SERIES[0] },
      { label: 'failed connections', value: formatNumber(d.failed), color: SERIES[1] },
      { label: 'transferred', value: formatBytes(d.bytes) },
    ],
  }), []);
  return (
    <ChartCard
      title="Flows per interval"
      subtitle={`Finished flows per ${data?.bucketSeconds ?? '—'} s. Failed = TCP connection rejected, reset or unanswered (a burst often means a port scan).`}
      legend={<Legend shape="square" items={[{ label: 'Completed or open', color: SERIES[0] }, { label: 'Failed connections', color: SERIES[1] }]} />}
      loading={loading}
      table={{
        columns: [
          { key: 't', header: 'Time', format: formatDateTime },
          { key: 'flows', header: 'Flows', format: formatNumber },
          { key: 'failed', header: 'Failed', format: formatNumber },
          { key: 'bytes', header: 'Bytes', format: formatBytes },
        ],
        rows: points.filter((p) => p.flows).reverse(),
      }}
    >
      <ResponsiveContainer width="100%" height={CHART_H}>
        <BarChart data={points} margin={{ top: 6, right: 8, bottom: 0, left: 0 }} barCategoryGap={2}>
          <CartesianGrid {...gridProps} />
          <XAxis dataKey="t" {...axisProps} tickFormatter={timeTick(minutes)} minTickGap={40} />
          <YAxis {...axisProps} width={40} allowDecimals={false} tickFormatter={compact} />
          <Tooltip content={<Tip />} cursor={{ fill: 'var(--chart-grid)', opacity: 0.5 }} />
          <Bar dataKey="ok" stackId="f" fill={SERIES[0]} maxBarSize={24} stroke="var(--chart-surface)" strokeWidth={1} isAnimationActive={false} />
          <Bar dataKey="failed" stackId="f" fill={SERIES[1]} maxBarSize={24} radius={[4, 4, 0, 0]} stroke="var(--chart-surface)" strokeWidth={1} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

function LatencyChart({ probes, minutes, loading }) {
  const targets = probes?.targets ?? [];
  // Pivot [{target,t,rtt}] → [{t, <target>: rtt}]; series colour follows the target, not its rank.
  const { rows, keys } = useMemo(() => {
    const byT = new Map();
    for (const p of probes?.series ?? []) {
      const row = byT.get(p.t) ?? { t: p.t };
      row[p.target] = p.rttAvgMs;
      row[`${p.target} loss`] = p.lossPercent;
      byT.set(p.t, row);
    }
    const sorted = [...byT.values()].map((r) => ({ ...r, t: new Date(r.t).getTime() })).sort((a, b) => a.t - b.t);
    return { rows: sorted, keys: targets.map((t) => t.target) };
  }, [probes, targets]);
  const color = (t) => (targets.find((x) => x.target === t)?.kind === 'gateway' ? SERIES[0] : SERIES[2]);
  const name = (t) => `${targets.find((x) => x.target === t)?.kind === 'gateway' ? 'Gateway' : 'Internet'} ${t}`;
  const Tip = useMemo(() => makeTooltip({
    title: (t) => formatDateTime(t),
    rows: (d) => keys.map((k) => ({
      label: `${name(k)} · ${d[`${k} loss`] ?? '—'}% loss`, value: d[k] == null ? 'no reply' : `${d[k]} ms`, color: color(k),
    })),
  }), [keys]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <ChartCard
      title="Latency"
      subtitle="Average round-trip time of the agent's ping probes (every minute). Missing points = no reply."
      legend={keys.length > 0 && <Legend items={keys.map((k) => ({ label: name(k), color: color(k) }))} />}
      loading={loading}
      table={{
        columns: [
          { key: 'target', header: 'Target', format: (v, r) => `${r.kind} ${v}` },
          { key: 'availabilityPercent', header: 'Availability', format: (v) => `${v}%` },
          { key: 'avgRttMs', header: 'Avg RTT', format: (v) => (v == null ? '—' : `${v} ms`) },
          { key: 'maxRttMs', header: 'Max RTT', format: (v) => (v == null ? '—' : `${v} ms`) },
          { key: 'avgLossPercent', header: 'Avg loss', format: (v) => `${v}%` },
          { key: 'samples', header: 'Samples' },
        ],
        rows: targets,
      }}
    >
      {rows.length ? (
        <ResponsiveContainer width="100%" height={CHART_H}>
          <LineChart data={rows} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid {...gridProps} />
            <XAxis dataKey="t" type="number" scale="time" domain={[Date.now() - minutes * 60_000, Date.now()]}
              {...axisProps} tickFormatter={timeTick(minutes)} minTickGap={40} />
            <YAxis {...axisProps} width={44} tickFormatter={(v) => `${v} ms`} />
            <Tooltip content={<Tip />} cursor={{ stroke: 'var(--chart-ink-2)', strokeWidth: 1 }} />
            {keys.map((k) => (
              <Line key={k} type="linear" dataKey={k} stroke={color(k)} strokeWidth={2} dot={false}
                activeDot={{ r: 4, stroke: 'var(--chart-surface)', strokeWidth: 2 }} isAnimationActive={false} connectNulls={false} />
            ))}
          </LineChart>
        </ResponsiveContainer>
      ) : (
        <p className="py-16 text-center text-sm text-dark-2">No probe samples in this window yet.</p>
      )}
    </ChartCard>
  );
}

// Tall segmented bar: one whole (all flows) split by protocol. ≤ 4 parts.
function ProtocolMix({ summary, loading }) {
  const rows = summary?.protocols ?? [];
  const total = rows.reduce((s, r) => s + r.flows, 0);
  const order = ['TCP', 'UDP', 'ICMP', 'OTHER'];
  const parts = order.map((p, i) => ({ ...(rows.find((r) => r.protocol === p) ?? { protocol: p, flows: 0, bytes: 0 }), color: SERIES[i] }))
    .filter((p) => p.flows > 0);
  const pct = (n) => (total ? Math.round((100 * n) / total) : 0);
  return (
    <ChartCard
      title="Protocol mix"
      subtitle={`${formatNumber(total)} flows in this window`}
      legend={parts.length > 0 && <Legend shape="square" items={parts.map((p) => ({ label: p.protocol, color: p.color }))} />}
      loading={loading}
      table={{
        columns: [
          { key: 'protocol', header: 'Protocol' }, { key: 'flows', header: 'Flows', format: formatNumber },
          { key: 'share', header: 'Share', format: (v) => `${v}%` }, { key: 'bytes', header: 'Bytes', format: formatBytes },
        ],
        rows: parts.map((p) => ({ ...p, share: pct(p.flows) })),
      }}
    >
      {total ? (
        <div className="flex h-7 w-full gap-0.5" role="img" aria-label={parts.map((p) => `${p.protocol} ${pct(p.flows)}%`).join(', ')}>
          {parts.map((p) => (
            <div
              key={p.protocol}
              tabIndex={0}
              title={`${p.protocol}: ${formatNumber(p.flows)} flows (${pct(p.flows)}%), ${formatBytes(p.bytes)}`}
              className="flex h-full items-center rounded-[4px] px-2 text-xs font-semibold outline-none hover:brightness-110 focus-visible:ring-2 focus-visible:ring-white"
              style={{ width: `${(100 * p.flows) / total}%`, background: p.color, color: p.color === SERIES[3] ? '#0b0b0b' : '#fff', minWidth: 2 }}
            >
              {(100 * p.flows) / total >= 9 && `${pct(p.flows)}%`}
            </div>
          ))}
        </div>
      ) : (
        <p className="py-3 text-center text-sm text-dark-2">No flows in this window.</p>
      )}
    </ChartCard>
  );
}

// Ranked horizontal bars: one series → one colour; value at the tip.
function RankedBars({ title, subtitle, rows, labelKey, valueKey, format, labelHeader, valueHeader, loading }) {
  const max = Math.max(1, ...rows.map((r) => r[valueKey]));
  return (
    <ChartCard
      title={title}
      subtitle={subtitle}
      loading={loading}
      table={{ columns: [{ key: labelKey, header: labelHeader }, { key: valueKey, header: valueHeader, format }], rows }}
    >
      {rows.length ? (
        <ul className="space-y-2">
          {rows.map((r) => (
            <li key={r[labelKey]} className="grid grid-cols-[8.5rem_1fr] items-center gap-3 text-xs" title={`${r[labelKey]}: ${format(r[valueKey])}`}>
              <span className="truncate font-mono text-dark-0">{r[labelKey]}</span>
              <span className="flex items-center gap-2">
                <span className="h-3 rounded-r-[4px]" style={{ width: `${Math.max(1, (r[valueKey] / max) * 85)}%`, background: SERIES[0] }} />
                <span className="shrink-0 text-dark-1" style={{ fontVariantNumeric: 'tabular-nums' }}>{format(r[valueKey])}</span>
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="py-6 text-center text-sm text-dark-2">No flows in this window.</p>
      )}
    </ChartCard>
  );
}

function LiveFeed({ source }) {
  const [rows, setRows] = useState([]);
  useEffect(() => {
    const qs = new URLSearchParams({ limit: '25', ...(source && { source }) });
    api(`/monitoring/flows?${qs}`).then((r) => setRows(r.items.map((f) => ({
      ...f, packets: f.fwdPackets + f.bwdPackets, bytes: f.fwdBytes + f.bwdBytes,
    })))).catch(() => {});
  }, [source]);
  useSocketEvent('monitoring:flows', (msg) => {
    const fresh = msg.latest.filter((f) => !source || f.source === source);
    if (!fresh.length) return;
    setRows((prev) => {
      const seen = new Set();
      return [...fresh, ...prev]
        .filter((f) => !seen.has(f.flowId) && seen.add(f.flowId))
        .sort((a, b) => new Date(b.endTs) - new Date(a.endTs))
        .slice(0, 25);
    });
  });
  return (
    <Card>
      <h3 className="mb-0.5 text-base font-semibold">Newest flows</h3>
      <p className="mb-3 text-xs text-dark-2">Pushed live as the agent reports them.</p>
      <div className="overflow-x-auto">
        <table className="w-full text-xs" style={{ fontVariantNumeric: 'tabular-nums' }}>
          <thead className="text-left text-dark-2">
            <tr>
              {['Time', 'Source', 'Destination', 'Protocol', 'State', 'Packets', 'Bytes', 'Data'].map((h) => <th key={h} className="py-1.5 pr-3 font-semibold">{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.flowId} className="border-t border-dark-5">
                <td className="py-1.5 pr-3 text-dark-1">{formatTime(f.endTs)}</td>
                <td className="pr-3 font-mono">{f.srcIp}:{f.srcPort}</td>
                <td className="pr-3 font-mono">{f.dstIp}:{f.dstPort}</td>
                <td className="pr-3">{f.protocol}</td>
                <td className="pr-3">{f.tcpState ? <Badge color={STATE_COLOR[f.tcpState]}>{f.tcpState.replace('_', ' ')}</Badge> : '—'}</td>
                <td className="pr-3">{formatNumber(f.packets)}</td>
                <td className="pr-3">{formatBytes(f.bytes)}</td>
                <td><Badge color={SOURCE_BADGE[f.source]}>{f.source}</Badge></td>
              </tr>
            ))}
            {!rows.length && <tr><td colSpan={8} className="py-6 text-center text-dark-2">No flows yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export default function LiveMonitoring() {
  const [minutes, setMinutes] = useState(15);
  const [source, setSource] = useState('');
  const [data, setData] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    const q = `minutes=${minutes}${source ? `&source=${source}` : ''}`;
    try {
      const [timeline, throughput, summary, probes] = await Promise.all([
        api(`/monitoring/timeline?${q}`),
        api(`/monitoring/throughput?minutes=${minutes}`),
        api(`/monitoring/summary?${q}`),
        api(`/diagnostics/probes?minutes=${Math.max(minutes, 5)}`),
      ]);
      setData({ timeline, throughput, summary, probes });
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [minutes, source]);

  useEffect(() => {
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  const { timeline, throughput, summary, probes } = data;
  const lastTp = throughput?.points?.findLast((p) => p.recvBps != null);
  const totals = summary?.totals;
  const failed = timeline?.points?.reduce((s, p) => s + p.failed, 0);
  const internet = probes?.targets?.find((t) => t.kind === 'internet');
  const simulated = summary?.sources?.some((s) => s.source === 'simulation');

  return (
    <>
      <PageHeader title="Live Monitoring" description="Traffic seen by the agent: flows, throughput and latency." />
      <FilterRow minutes={minutes} setMinutes={setMinutes} source={source} setSource={setSource} />
      {error && <div className="mb-4"><Alert type="error">{error}</Alert></div>}
      {simulated && source !== 'live' && (
        <div className="mb-4">
          <Alert type="warning" title="Includes simulation data">
            Some flows in this window are generated by the agent's simulator (labelled <b>simulation</b>), not real traffic.
            Choose <i>Live capture</i> above to see only real traffic.
          </Alert>
        </div>
      )}

      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Throughput now" value={lastTp ? bitsPerSec(lastTp.recvBps + lastTp.sentBps) : '—'}
          note={lastTp ? `↓ ${bitsPerSec(lastTp.recvBps)} · ↑ ${bitsPerSec(lastTp.sentBps)}` : 'no interface samples'} />
        <StatTile label="Flows" value={totals ? compact(totals.flows) : '—'} note={totals && `${formatBytes(totals.bytes)} transferred`} />
        <StatTile label="Failed connections" value={failed != null ? compact(failed) : '—'} note="rejected, reset or unanswered" />
        <StatTile label="Internet latency" value={internet?.avgRttMs != null ? `${internet.avgRttMs} ms` : '—'}
          note={internet ? `${internet.availabilityPercent}% available · ${internet.avgLossPercent}% loss` : 'no probes yet'} />
      </div>

      <div className="mb-4 grid gap-4 xl:grid-cols-2">
        <ThroughputChart data={throughput} minutes={minutes} loading={loading} />
        <FlowsChart data={timeline} minutes={minutes} loading={loading} />
        <LatencyChart probes={probes} minutes={minutes} loading={loading} />
        <div className="flex flex-col gap-4">
          <ProtocolMix summary={summary} loading={loading} />
          <RankedBars
            title="Top destination ports" subtitle="By number of flows" loading={loading}
            rows={(summary?.topPorts ?? []).slice(0, 6).map((p) => ({ ...p, port: p.port === 0 ? 'none (ICMP)' : String(p.port) }))}
            labelKey="port" valueKey="flows" format={formatNumber} labelHeader="Port" valueHeader="Flows"
          />
        </div>
      </div>
      <div className="mb-4 grid gap-4 xl:grid-cols-[1fr_2fr]">
        <RankedBars
          title="Top talkers" subtitle="Source addresses by bytes sent and received" loading={loading}
          rows={summary?.topTalkers ?? []} labelKey="ip" valueKey="bytes" format={formatBytes} labelHeader="Address" valueHeader="Bytes"
        />
        <LiveFeed source={source} />
      </div>
    </>
  );
}
