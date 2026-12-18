// Shared pieces for every chart in XenoNet, so all charts read as one system:
// card with a table-view twin, legend, value-first tooltip, axis styling.
import { useState } from 'react';
import { IconChartLine, IconTable } from '@tabler/icons-react';
import { Card } from '../ui/Card.jsx';

export const SERIES = ['var(--series-1)', 'var(--series-2)', 'var(--series-3)', 'var(--series-4)'];

// Recharts axis/grid props: hairline, solid, recessive.
export const axisProps = {
  stroke: 'var(--chart-axis)',
  tick: { fill: 'var(--chart-ink-2)', fontSize: 11, style: { fontVariantNumeric: 'tabular-nums' } },
  tickLine: false,
};
export const gridProps = { stroke: 'var(--chart-grid)', strokeDasharray: '0', vertical: false };

/**
 * A chart card. `table` = { columns: [{key, header, format?}], rows } is the accessible
 * twin of the chart: every value the chart shows is reachable without hovering.
 */
export function ChartCard({ title, subtitle, legend, table, loading, children, className = '' }) {
  const [asTable, setAsTable] = useState(false);
  return (
    <Card className={className}>
      <div className="mb-3 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-base font-semibold">{title}</h3>
          {subtitle && <p className="mt-0.5 text-xs text-dark-2">{subtitle}</p>}
        </div>
        {table && (
          <button
            type="button"
            onClick={() => setAsTable((v) => !v)}
            className="inline-flex shrink-0 items-center gap-1 rounded-md px-2 py-1 text-xs text-dark-1 hover:bg-dark-5 cursor-pointer"
            aria-pressed={asTable}
          >
            {asTable ? <IconChartLine size={14} /> : <IconTable size={14} />}
            {asTable ? 'Chart' : 'Table'}
          </button>
        )}
      </div>
      {legend && !asTable && <div className="mb-2">{legend}</div>}
      {/* Refetch keeps the frame: dim the previous render instead of flashing a loader. */}
      <div className={`transition-opacity ${loading ? 'opacity-50' : ''}`}>
        {asTable && table ? <DataTable {...table} /> : children}
      </div>
    </Card>
  );
}

function DataTable({ columns, rows }) {
  return (
    <div className="max-h-72 overflow-auto rounded-md border border-dark-4">
      <table className="w-full text-xs" style={{ fontVariantNumeric: 'tabular-nums' }}>
        <thead className="sticky top-0 bg-dark-7 text-dark-1">
          <tr>{columns.map((c) => <th key={c.key} className="px-2.5 py-1.5 text-left font-semibold">{c.header}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-t border-dark-5">
              {columns.map((c) => <td key={c.key} className="px-2.5 py-1">{c.format ? c.format(r[c.key], r) : r[c.key] ?? '—'}</td>)}
            </tr>
          ))}
          {!rows.length && <tr><td colSpan={columns.length} className="px-2.5 py-4 text-center text-dark-2">No data</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

/** Legend: key mirrors the mark (line for lines, square for bars/areas). Text uses text ink. */
export function Legend({ items, shape = 'line' }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-dark-1">
      {items.map((it) => (
        <li key={it.label} className="inline-flex items-center gap-1.5">
          {shape === 'line'
            ? <span className="inline-block h-0.5 w-3.5 rounded-full" style={{ background: it.color }} />
            : <span className="inline-block size-2.5 rounded-[3px]" style={{ background: it.color }} />}
          {it.label}
        </li>
      ))}
    </ul>
  );
}

/**
 * Tooltip content for Recharts: one readout listing every series at the hovered X.
 * Values lead (bright), series names follow (secondary); rows keyed by a short line.
 * React renders text safely (no innerHTML), so labels from data can't inject markup.
 */
export function makeTooltip({ title, rows }) {
  return function ChartTooltip({ active, payload, label }) {
    if (!active || !payload?.length) return null;
    const datum = payload[0].payload;
    return (
      <div className="rounded-lg border border-dark-4 bg-dark-8 px-3 py-2 text-xs shadow-pop">
        <p className="mb-1.5 text-dark-2">{title(label, datum)}</p>
        <ul className="space-y-1">
          {rows(datum).map((r) => (
            <li key={r.label} className="flex items-center gap-2">
              <span className="inline-block h-0.5 w-3 rounded-full" style={{ background: r.color ?? 'var(--chart-ink-2)' }} />
              <span className="font-semibold text-white" style={{ fontVariantNumeric: 'tabular-nums' }}>{r.value}</span>
              <span className="text-dark-2">{r.label}</span>
            </li>
          ))}
        </ul>
      </div>
    );
  };
}

// Axis tick for time: HH:MM (adds the day when the window spans days).
export const timeTick = (minutes) => (t) => {
  const d = new Date(t);
  const hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return minutes > 12 * 60 && d.getHours() === 0 && d.getMinutes() === 0 ? d.toLocaleDateString([], { day: 'numeric', month: 'short' }) : hm;
};

// Compact numbers for axes: 0 / 500 / 1K / 1.5M (one style per axis).
export const compact = (v) => new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 }).format(v);
export const bitsPerSec = (bytesPerSec) => {
  if (bytesPerSec == null) return '—';
  const bits = bytesPerSec * 8;
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps'];
  let i = 0;
  let v = bits;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i += 1; }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
};
