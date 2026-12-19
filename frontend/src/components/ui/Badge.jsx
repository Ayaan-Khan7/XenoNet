import { IconAlertTriangle } from '@tabler/icons-react';

// Mantine "light" badges + a status dot. Colours are fixed per meaning so
// green/red always mean the same thing everywhere in XenoNet.
const COLORS = {
  gray: 'bg-dark-4/60 text-dark-1',
  red: 'bg-crit/15 text-brand-4',
  orange: 'bg-high/15 text-high',
  yellow: 'bg-warn/15 text-warn',
  green: 'bg-ok/15 text-ok',
  blue: 'bg-info/15 text-info',
  brand: 'bg-brand-8/15 text-brand-4',
};

export function Badge({ color = 'gray', className = '', children }) {
  return (
    <span
      className={`inline-flex h-5 items-center gap-1 rounded-full px-2 text-[11px] font-bold uppercase
        tracking-wide whitespace-nowrap ${COLORS[color]} ${className}`}
    >
      {children}
    </span>
  );
}

// Severity and data-source badges, shared by Threat Detection and Incidents.
export const SEVERITY_COLOR = { critical: 'red', high: 'orange', medium: 'yellow', low: 'gray' };
export const SOURCE_COLOR = { live: 'green', replay: 'blue', simulation: 'yellow' };
export function SeverityBadge({ s }) {
  return (
    <Badge color={SEVERITY_COLOR[s]}>
      {(s === 'critical' || s === 'high') && <IconAlertTriangle size={11} />}
      {s}
    </Badge>
  );
}

const DOT = { up: 'bg-ok', down: 'bg-crit', degraded: 'bg-warn', unknown: 'bg-dark-3' };

export function StatusDot({ status = 'unknown', pulse = false }) {
  return (
    <span className="relative inline-flex size-2.5">
      {pulse && status === 'up' && <span className={`absolute inset-0 animate-ping rounded-full opacity-60 ${DOT.up}`} />}
      <span className={`relative inline-flex size-2.5 rounded-full ${DOT[status] || DOT.unknown}`} />
    </span>
  );
}

export const ROLE_COLOR = { admin: 'brand', analyst: 'blue', viewer: 'gray' };

// Diagnostic result status → badge colour
export const RESULT_COLOR = { pass: 'green', warn: 'yellow', fail: 'red', error: 'orange', running: 'blue' };
