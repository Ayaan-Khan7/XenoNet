// Network Map: a hand-built SVG of the devices around each network hub.
//   Internet (top) ── hub (gateway, or a labelled virtual hub for simulated/replayed hosts) ── devices on rings
// Line width = bytes in the selected window. Everything drawn comes from stored data.
import { useCallback, useEffect, useMemo, useState } from 'react';
import { IconTable, IconTopologyStar3 } from '@tabler/icons-react';
import { api } from '../api/client.js';
import { Card, PageHeader } from '../components/ui/Card.jsx';
import { Alert } from '../components/ui/Feedback.jsx';
import { Badge } from '../components/ui/Badge.jsx';
import { formatBytes, formatNumber, timeAgo } from '../utils/format.js';
import { DeviceDetail } from './Devices.jsx';
import { useAuth } from '../context/AuthContext.jsx';

const MIN_W = 1000;
const INTERNET_Y = 56;
const RING_GAP = 62;
const FIRST_RING = 92;
const NODE_SPACING = 30; // px of arc per node
const FAILED_FLAG = 20; // ≥ this many failed outgoing connections → warning ring
const GROUP_LABEL = { live: 'Your network', simulation: 'Simulated hosts', replay: 'Replayed capture' };
const REFRESH_MS = 15_000;

// Place nodes on concentric rings around a hub, leaving a sector open for the uplink.
const GAP = (60 * Math.PI) / 180; // open sector, centred on the direction of the uplink
function ringLayout(n) {
  const out = [];
  let r = FIRST_RING;
  let i = 0;
  while (i < n) {
    const cap = Math.max(4, Math.floor(((2 * Math.PI - GAP) * r) / NODE_SPACING));
    const count = Math.min(cap, n - i);
    const span = 2 * Math.PI - GAP;
    // Store the angular offset along the ring (radians); the absolute angle is fixed once we know where the uplink points.
    for (let k = 0; k < count; k += 1) out.push({ r, frac: (span * (k + 0.5)) / count });
    i += count;
    r += RING_GAP;
  }
  return { pos: out, radius: n ? r - RING_GAP : 0 };
}

function useLayout(data) {
  return useMemo(() => {
    if (!data) return null;
    const groups = ['live', 'replay', 'simulation']
      .map((src) => {
        const nodes = data.nodes.filter((n) => n.source === src);
        const gateway = src === 'live' ? nodes.find((n) => n.isGateway) : null;
        const members = nodes.filter((n) => n !== gateway);
        return { src, gateway, members, ...ringLayout(members.length) };
      })
      .filter((g) => g.members.length || g.gateway);

    // Width of each group = its outer ring + room for labels; canvas grows if needed.
    const widths = groups.map((g) => 2 * Math.max(g.radius, 60) + 140);
    const width = Math.max(MIN_W, widths.reduce((s, w) => s + w, 0));
    const extra = (width - widths.reduce((s, w) => s + w, 0)) / Math.max(1, groups.length);
    const maxR = Math.max(60, ...groups.map((g) => g.radius));
    // The open sector faces the uplink (often diagonal), so a node may sit straight above the hub.
    const hubY = INTERNET_Y + 60 + maxR;
    const height = hubY + maxR + 64;

    const placed = [];
    let x0 = 0;
    const hubs = groups.map((g, gi) => {
      const cx = x0 + (widths[gi] + extra) / 2;
      x0 += widths[gi] + extra;
      const hub = { x: cx, y: hubY, radius: g.radius, gateway: g.gateway, label: GROUP_LABEL[g.src], src: g.src,
        internetBytes: [...g.members, ...(g.gateway ? [g.gateway] : [])].reduce((s, n) => s + n.internetBytes, 0) };
      const uplink = Math.atan2(INTERNET_Y - hubY, width / 2 - cx);
      g.members.forEach((n, i) => {
        const { r, frac } = g.pos[i];
        const angle = uplink + GAP / 2 + frac;
        placed.push({ ...n, x: cx + r * Math.cos(angle), y: hubY + r * Math.sin(angle), angle, hub });
      });
      if (g.gateway) placed.push({ ...g.gateway, x: cx, y: hubY, hub, isHub: true });
      return hub;
    });
    const byIp = new Map(placed.map((p) => [p.ip, p]));
    const maxBytes = Math.max(1, ...placed.map((p) => p.bytes), ...data.links.map((l) => l.bytes));
    const lineWidth = (b) => (b > 0 ? 1.25 + 3.75 * Math.sqrt(b / maxBytes) : 1);
    const labelled = new Set(
      [...placed].sort((a, b) => b.bytes - a.bytes).filter((p) => p.bytes > 0).slice(0, 5).map((p) => p.ip),
    );
    placed.forEach((p) => { if (p.isSelf || p.isGateway) labelled.add(p.ip); });
    return {
      width, height, internet: { x: width / 2, y: INTERNET_Y },
      hubs, nodes: placed, byIp, lineWidth, labelled,
      links: data.links.map((l) => ({ ...l, from: byIp.get(l.a), to: byIp.get(l.b) })).filter((l) => l.from && l.to),
      maxHubBytes: Math.max(1, ...hubs.map((h) => h.internetBytes)),
    };
  }, [data]);
}

function nodeRadius(n, maxBytes) {
  return 5 + 5 * Math.sqrt((n.bytes || 0) / Math.max(1, maxBytes));
}

function MapTooltip({ node, layout }) {
  if (!node) return null;
  const left = (node.x / layout.width) * 100;
  const top = (node.y / layout.height) * 100;
  const flip = node.x > layout.width * 0.7;
  return (
    <div
      role="tooltip"
      className="pointer-events-none absolute z-10 w-64 rounded-lg border border-dark-4 bg-dark-8 p-3 text-xs shadow-pop"
      style={{ left: `${left}%`, top: `${top}%`, transform: `translate(${flip ? 'calc(-100% - 14px)' : '14px'}, -50%)` }}
    >
      <p className="font-semibold text-white">{node.name || (node.isSelf ? 'This machine' : node.isGateway ? 'Default gateway' : 'Unknown device')}</p>
      <p className="mb-2 font-mono text-dark-1">{node.ip}{node.mac && ` · ${node.mac}`}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5" style={{ fontVariantNumeric: 'tabular-nums' }}>
        <dt className="text-dark-2">Status</dt><dd>{node.status} · seen {timeAgo(node.lastSeen)}</dd>
        <dt className="text-dark-2">Traffic</dt><dd>{formatBytes(node.bytes)} in {formatNumber(node.flows)} flows</dd>
        <dt className="text-dark-2">To internet</dt><dd>{formatBytes(node.internetBytes)} · {node.internetPeers} peers</dd>
        <dt className="text-dark-2">Dest. ports</dt><dd>{node.uniqueDstPorts} different</dd>
        <dt className="text-dark-2">Failed out</dt><dd>{formatNumber(node.failedOut)} connections</dd>
        <dt className="text-dark-2">Data</dt><dd>{node.source}</dd>
      </dl>
      {node.failedOut >= FAILED_FLAG && (
        <p className="mt-2 text-warn">Many failed outgoing connections: worth checking (threat scoring arrives in Milestone 5).</p>
      )}
    </div>
  );
}

function MapLegend() {
  const item = (svg, label) => (
    <li className="inline-flex items-center gap-1.5">
      <svg width="22" height="14" aria-hidden="true">{svg}</svg>{label}
    </li>
  );
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1.5 text-xs text-dark-1">
      {item(<circle cx="11" cy="7" r="5" fill="var(--series-1)" />, 'Device, online')}
      {item(<circle cx="11" cy="7" r="4.5" fill="none" stroke="var(--color-dark-2)" strokeWidth="1.5" />, 'Device, offline (not seen 5 min)')}
      {item(<><circle cx="11" cy="7" r="5" fill="var(--series-1)" /><circle cx="11" cy="7" r="6.5" fill="none" stroke="var(--color-dark-0)" strokeWidth="1.5" /></>, 'This machine')}
      {item(<rect x="5" y="1" width="12" height="12" rx="3" fill="var(--color-dark-1)" />, 'Gateway / hub')}
      {item(<line x1="1" y1="7" x2="21" y2="7" stroke="var(--series-1)" strokeOpacity="0.6" strokeWidth="3" />, 'Traffic to internet (width = bytes)')}
      {item(<line x1="1" y1="7" x2="21" y2="7" stroke="var(--series-3)" strokeWidth="2.5" />, 'Traffic between local devices')}
      {item(<circle cx="11" cy="7" r="5.5" fill="none" stroke="var(--color-warn)" strokeWidth="2" />, `≥ ${FAILED_FLAG} failed outgoing connections`)}
    </ul>
  );
}

function MapSvg({ layout, maxNodeBytes, onSelect, hovered, setHovered }) {
  const { hubs, nodes, links, lineWidth: width, labelled, height, maxHubBytes, internet: INTERNET } = layout;
  const hubWidth = (b) => (b > 0 ? 1.5 + 5.5 * Math.sqrt(b / maxHubBytes) : 1);
  return (
    <svg viewBox={`0 0 ${layout.width} ${height}`} className="block h-auto w-full select-none" role="group" aria-label="Network map">
      {/* uplinks: hub → Internet */}
      {hubs.map((h) => (
        <line key={`up-${h.src}`} x1={h.x} y1={h.y} x2={INTERNET.x} y2={INTERNET.y}
          stroke="var(--series-1)" strokeOpacity={h.internetBytes ? 0.6 : 0.25} strokeWidth={hubWidth(h.internetBytes)} strokeLinecap="round" />
      ))}
      {/* spokes: device → hub (width = the device's internet traffic) */}
      {nodes.filter((n) => !n.isHub).map((n) => (
        <line key={`sp-${n.ip}`} x1={n.hub.x} y1={n.hub.y} x2={n.x} y2={n.y}
          stroke={n.internetBytes ? 'var(--series-1)' : 'var(--chart-axis)'} strokeOpacity={n.internetBytes ? 0.55 : 1}
          strokeWidth={n.internetBytes ? width(n.internetBytes) : 1} strokeLinecap="round" />
      ))}
      {/* local device ↔ device traffic: curves bowing toward the hub */}
      {links.map((l) => {
        const hub = l.from.hub;
        const mx = (l.from.x + l.to.x) / 2;
        const my = (l.from.y + l.to.y) / 2;
        const cx = mx + (hub.x - mx) * 0.6;
        const cy = my + (hub.y - my) * 0.6;
        return (
          <path key={`ln-${l.a}-${l.b}`} d={`M${l.from.x},${l.from.y} Q${cx},${cy} ${l.to.x},${l.to.y}`}
            fill="none" stroke="var(--series-3)" strokeWidth={width(l.bytes)} strokeLinecap="round" strokeOpacity={0.85}>
            <title>{`${l.a} ↔ ${l.b}: ${formatBytes(l.bytes)}, ${l.flows} flows${l.failed ? `, ${l.failed} failed` : ''}`}</title>
          </path>
        );
      })}

      {/* Internet */}
      <g>
        <circle cx={INTERNET.x} cy={INTERNET.y} r={22} fill="var(--color-dark-7)" stroke="var(--color-dark-3)" strokeWidth={1.5} />
        <text x={INTERNET.x} y={INTERNET.y + 4} textAnchor="middle" fontSize="11" fill="var(--color-dark-0)" fontWeight="600">WAN</text>
        <text x={INTERNET.x + 32} y={INTERNET.y + 4} fontSize="12" fill="var(--color-dark-1)">Internet (addresses not in the inventory)</text>
      </g>

      {/* virtual hubs (no real gateway known for this group) */}
      {hubs.filter((h) => !h.gateway).map((h) => (
        <g key={`hub-${h.src}`}>
          <rect x={h.x - 11} y={h.y - 11} width={22} height={22} rx={5} fill="var(--color-dark-3)" stroke="var(--chart-surface)" strokeWidth={2} />
        </g>
      ))}
      {/* group names sit below each group's outer ring, clear of nodes and uplinks */}
      {hubs.map((h) => (
        <text key={`hl-${h.src}`} x={h.x} y={h.y + Math.max(h.radius, 40) + 38} textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--color-dark-1)">
          {h.label}{h.gateway ? '' : ' (virtual hub: no real gateway)'}
        </text>
      ))}

      {/* devices */}
      {nodes.map((n) => {
        const r = n.isHub ? 12 : nodeRadius(n, maxNodeBytes);
        const online = n.status === 'online';
        const isHover = hovered?.ip === n.ip;
        const showLabel = labelled.has(n.ip) || isHover;
        const out = n.isHub ? { dx: 0, dy: 30, anchor: 'middle' } : {
          dx: Math.cos(n.angle) * (r + 6), dy: Math.sin(n.angle) * (r + 6) + 4,
          anchor: Math.cos(n.angle) > 0.3 ? 'start' : Math.cos(n.angle) < -0.3 ? 'end' : 'middle',
        };
        const name = n.name || (n.isSelf ? 'This machine' : n.isGateway ? 'Gateway' : n.ip);
        return (
          <g
            key={n.ip}
            tabIndex={0}
            role="button"
            aria-label={`${name} ${n.ip}, ${n.status}, ${formatBytes(n.bytes)} traffic`}
            className="cursor-pointer outline-none"
            onMouseEnter={() => setHovered(n)}
            onMouseLeave={() => setHovered(null)}
            onFocus={() => setHovered(n)}
            onBlur={() => setHovered(null)}
            onClick={() => onSelect(n.id)}
            onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onSelect(n.id))}
          >
            <circle cx={n.x} cy={n.y} r={Math.max(14, r + 4)} fill="transparent" />
            {n.failedOut >= FAILED_FLAG && <circle cx={n.x} cy={n.y} r={r + 4} fill="none" stroke="var(--color-warn)" strokeWidth={2} />}
            {n.isHub ? (
              <rect x={n.x - r} y={n.y - r} width={r * 2} height={r * 2} rx={5} fill="var(--color-dark-1)"
                stroke={isHover ? 'var(--color-dark-0)' : 'var(--chart-surface)'} strokeWidth={2} />
            ) : online ? (
              <circle cx={n.x} cy={n.y} r={r} fill="var(--series-1)" stroke="var(--chart-surface)" strokeWidth={2}
                style={{ filter: isHover ? 'brightness(1.25)' : undefined }} />
            ) : (
              <circle cx={n.x} cy={n.y} r={r - 1} fill="var(--chart-surface)" stroke="var(--color-dark-2)" strokeWidth={1.5} />
            )}
            {n.isSelf && <circle cx={n.x} cy={n.y} r={r + 3} fill="none" stroke="var(--color-dark-0)" strokeWidth={1.5} />}
            {isHover && <circle cx={n.x} cy={n.y} r={r + 7} fill="none" stroke="var(--color-dark-0)" strokeOpacity={0.5} strokeWidth={1} />}
            {showLabel && (
              <text x={n.x + out.dx} y={n.y + out.dy} textAnchor={out.anchor} fontSize="11" fill="var(--color-dark-0)"
                stroke="var(--chart-surface)" strokeWidth={3} paintOrder="stroke">
                {name}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

function NodeTable({ nodes, onSelect }) {
  return (
    <div className="max-h-[32rem] overflow-auto rounded-md border border-dark-4">
      <table className="w-full text-xs" style={{ fontVariantNumeric: 'tabular-nums' }}>
        <thead className="sticky top-0 bg-dark-7 text-left text-dark-1">
          <tr>{['Device', 'IP', 'Status', 'Traffic', 'To internet', 'Peers', 'Dest. ports', 'Failed out', 'Data'].map((h) => <th key={h} className="px-2.5 py-1.5">{h}</th>)}</tr>
        </thead>
        <tbody>
          {nodes.map((n) => (
            <tr key={n.ip} className="border-t border-dark-5 hover:bg-dark-5/40 cursor-pointer" onClick={() => onSelect(n.id)}>
              <td className="px-2.5 py-1">{n.name || (n.isSelf ? 'This machine' : n.isGateway ? 'Gateway' : '—')}</td>
              <td className="px-2.5 font-mono">{n.ip}</td>
              <td className="px-2.5">{n.status}</td>
              <td className="px-2.5">{formatBytes(n.bytes)}</td>
              <td className="px-2.5">{formatBytes(n.internetBytes)}</td>
              <td className="px-2.5">{n.internetPeers}</td>
              <td className="px-2.5">{n.uniqueDstPorts}</td>
              <td className="px-2.5">{formatNumber(n.failedOut)}</td>
              <td className="px-2.5"><Badge color={n.source === 'live' ? 'green' : n.source === 'simulation' ? 'yellow' : 'blue'}>{n.source}</Badge></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function NetworkMap() {
  const { hasRole } = useAuth();
  const [minutes, setMinutes] = useState(15);
  const [source, setSource] = useState('');
  const [limit, setLimit] = useState(48);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [hovered, setHovered] = useState(null);
  const [selected, setSelected] = useState(null);
  const [asTable, setAsTable] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams({ minutes: String(minutes), limit: String(limit), ...(source && { source }) });
      setData(await api(`/monitoring/map?${qs}`));
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [minutes, source, limit]);

  useEffect(() => {
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  const layout = useLayout(data);
  const maxNodeBytes = Math.max(1, ...(data?.nodes ?? []).map((n) => n.bytes));
  const sel = 'h-[34px] rounded-md border border-dark-4 bg-dark-6 px-3 text-sm outline-none focus:border-brand-6 cursor-pointer';

  return (
    <>
      <PageHeader title="Network Map" description="Devices around each network hub. Line width shows how much traffic flowed in the selected window." />
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <select aria-label="Time window" className={sel} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
          {[[15, 'Last 15 min'], [60, 'Last hour'], [360, 'Last 6 hours'], [1440, 'Last 24 hours']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Data source" className={sel} value={source} onChange={(e) => setSource(e.target.value)}>
          {[['', 'All sources'], ['live', 'Live'], ['replay', 'Replay'], ['simulation', 'Simulation']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Maximum devices shown" className={sel} value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
          {[24, 48, 96, 200].map((v) => <option key={v} value={v}>Show up to {v} devices</option>)}
        </select>
        <button type="button" onClick={() => setAsTable((v) => !v)} aria-pressed={asTable}
          className="inline-flex h-[34px] items-center gap-1.5 rounded-md border border-dark-4 bg-dark-6 px-3 text-sm hover:bg-dark-5 cursor-pointer">
          {asTable ? <IconTopologyStar3 size={16} /> : <IconTable size={16} />}{asTable ? 'Map view' : 'Table view'}
        </button>
      </div>
      {error && <div className="mb-4"><Alert type="error">{error}</Alert></div>}

      <Card>
        {data && (
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <p className="text-sm text-dark-1">
              {data.nodes.length} of {data.totalDevices} devices shown
              {data.hiddenDevices > 0 && ` (${data.hiddenDevices} quieter devices hidden; raise the limit or use Device Inventory)`}
              {' · '}Internet: {formatBytes(data.internet.bytes)} with {formatNumber(data.internet.peers)} remote addresses
            </p>
            {!asTable && <p className="text-xs text-dark-2">Hover or focus a device for details · click to open it</p>}
          </div>
        )}
        {!asTable && <div className="mb-3"><MapLegend /></div>}
        <div className={`transition-opacity ${loading && data ? 'opacity-60' : ''}`}>
          {data && !data.nodes.length && (
            <p className="py-16 text-center text-sm text-dark-2">No devices yet. Start the agent; it discovers devices about a minute after starting.</p>
          )}
          {layout && data.nodes.length > 0 && (asTable ? (
            <NodeTable nodes={data.nodes} onSelect={setSelected} />
          ) : (
            <div className="relative">
              <MapSvg layout={layout} maxNodeBytes={maxNodeBytes} onSelect={setSelected} hovered={hovered} setHovered={setHovered} />
              <MapTooltip node={hovered && layout.byIp.get(hovered.ip)} layout={layout} />
            </div>
          ))}
        </div>
      </Card>
      <DeviceDetail id={selected} onClose={() => setSelected(null)} canEdit={hasRole('analyst')} onChanged={load} />
    </>
  );
}
