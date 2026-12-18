// Overview. In Milestone 1 it shows only REAL data that exists so far: the
// health of every service and the agent's capabilities. Traffic, threat and
// incident metrics are added as those modules are built (no fake numbers).
import { useOutletContext } from 'react-router-dom';
import {
  IconServer2, IconDatabase, IconBrain, IconRadar2, IconArrowRight, IconShieldCheck, IconShieldX,
} from '@tabler/icons-react';
import { HeroBanner } from '../components/overview/HeroBanner.jsx';
import { Card, CardHeader } from '../components/ui/Card.jsx';
import { Badge, StatusDot } from '../components/ui/Badge.jsx';
import { Alert, Loader } from '../components/ui/Feedback.jsx';
import { useAuth } from '../context/AuthContext.jsx';

const SERVICES = [
  { name: 'backend', label: 'Backend API', sub: 'Node.js · Express', icon: IconServer2 },
  { name: 'mongodb', label: 'Database', sub: 'MongoDB', icon: IconDatabase },
  { name: 'ai-engine', label: 'AI Engine', sub: 'FastAPI · scikit-learn', icon: IconBrain },
  { name: 'agent', label: 'Monitoring Agent', sub: 'Python · Scapy', icon: IconRadar2 },
];

function ServiceCard({ def, svc }) {
  const status = svc?.status ?? 'unknown';
  return (
    <Card className="flex items-center gap-4">
      <div className="flex size-11 shrink-0 items-center justify-center rounded-lg bg-dark-7 text-dark-1">
        <def.icon size={22} stroke={1.5} />
      </div>
      <div className="min-w-0 flex-1">
        <p className="text-xs text-dark-2">{def.sub}</p>
        <p className="font-semibold text-white">{def.label}</p>
      </div>
      <div className="flex flex-col items-end gap-1">
        <span className="flex items-center gap-1.5 text-xs font-semibold">
          <StatusDot status={status} pulse />
          <span className={status === 'up' ? 'text-ok' : status === 'down' ? 'text-brand-4' : 'text-dark-2'}>
            {status.toUpperCase()}
          </span>
        </span>
        <span className="text-xs text-dark-2">
          {svc?.latencyMs != null ? `${svc.latencyMs} ms` : svc?.error ?? ''}
        </span>
      </div>
    </Card>
  );
}

function Check({ ok, label, hint }) {
  return (
    <li className="flex items-start gap-2.5">
      {ok ? <IconShieldCheck size={18} className="mt-px text-ok" /> : <IconShieldX size={18} className="mt-px text-warn" />}
      <div>
        <p className="text-sm">{label}</p>
        {!ok && hint && <p className="text-xs text-dark-2">{hint}</p>}
      </div>
    </li>
  );
}

function AgentCard({ agent }) {
  const info = agent?.info;
  return (
    <Card>
      <CardHeader
        title="Monitoring agent"
        description="Capabilities reported by the agent running on this machine"
        actions={info && <Badge color={info.mode === 'live' ? 'green' : 'yellow'}>{info.mode} mode</Badge>}
      />
      {!info ? (
        <Alert type="warning" title="Agent unreachable">
          Start it with <code className="font-mono">python -m xenonet_agent.main</code> in the <code>agent</code> folder.
        </Alert>
      ) : (
        <div className="grid gap-6 md:grid-cols-2">
          <ul className="space-y-3">
            <Check ok={info.npcap_installed} label="Npcap packet driver installed" hint="Install Npcap with WinPcap API-compatible mode." />
            <Check ok={info.is_admin} label="Running with administrator rights" hint="Needed for live capture. Simulation mode works without it." />
            <Check ok={info.live_capture_ready} label="Ready for live capture" hint="Requires both of the above." />
          </ul>
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-dark-2">Active interfaces</p>
            <ul className="space-y-1.5">
              {info.interfaces.map((i) => (
                <li key={i.name} className="flex items-center justify-between gap-3 rounded-md bg-dark-7 px-3 py-2 text-sm">
                  <span className="truncate">{i.name}</span>
                  <span className="font-mono text-xs text-dark-1">{i.ipv4.join(', ')}</span>
                </li>
              ))}
            </ul>
            <p className="mt-3 text-xs text-dark-2">
              Restrictions are only ever allowed inside: <span className="font-mono text-dark-1">{info.lab_cidrs.join(', ')}</span>
            </p>
          </div>
        </div>
      )}
    </Card>
  );
}

export default function Overview() {
  const { user } = useAuth();
  const { health, error, service } = useOutletContext();

  return (
    <div className="space-y-4">
      <HeroBanner name={user?.name?.split(' ')[0]} />

      {error && <Alert type="error" title="Could not load system health">{error}</Alert>}
      {!health && !error && <Loader label="Checking services…" />}

      {health && (
        <>
          <div className="flex items-center justify-between pt-2">
            <h2 className="text-lg font-semibold">System status</h2>
            <span className="flex items-center gap-2 text-xs text-dark-2">
              <Badge color={health.overall === 'healthy' ? 'green' : 'yellow'}>{health.overall}</Badge>
              checked {new Date(health.checkedAt).toLocaleTimeString()}
            </span>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {SERVICES.map((def) => (
              <ServiceCard key={def.name} def={def} svc={service(def.name)} />
            ))}
          </div>
          <AgentCard agent={service('agent')} />
          <Card className="flex items-center justify-between gap-4 text-sm text-dark-1">
            <span>
              Network metrics (traffic, devices, latency, packet loss) appear here once the agent starts streaming in Milestone 2.
            </span>
            <IconArrowRight size={16} className="shrink-0 text-dark-3" />
          </Card>
        </>
      )}
    </div>
  );
}
