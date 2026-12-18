// The sidebar's pages, in order. `milestone` marks pages that are still being
// built; they show an honest "coming in milestone N" screen until then.
import {
  IconLayoutDashboardFilled,
  IconActivityHeartbeat,
  IconTopologyStar3,
  IconDevicesPc,
  IconShieldFilled,
  IconAlertTriangleFilled,
  IconSparkles,
  IconStethoscope,
  IconBoltFilled,
  IconFileAnalyticsFilled,
  IconSettingsFilled,
} from '@tabler/icons-react';

export const NAV_ITEMS = [
  { path: '/', label: 'Overview', icon: IconLayoutDashboardFilled },
  { path: '/live', label: 'Live Monitoring', icon: IconActivityHeartbeat, milestone: 4,
    summary: 'Real-time throughput, packet rates and the latest flows captured by the agent.' },
  { path: '/map', label: 'Network Map', icon: IconTopologyStar3, milestone: 4,
    summary: 'SVG map of discovered devices around your gateway, coloured by status and risk.' },
  { path: '/devices', label: 'Device Inventory', icon: IconDevicesPc, milestone: 3,
    summary: 'Devices discovered from the ARP table and observed traffic, with availability history.' },
  { path: '/threats', label: 'Threat Detection', icon: IconShieldFilled, milestone: 5,
    summary: 'Random Forest flow classifications and Isolation Forest host anomalies, with explanations.' },
  { path: '/incidents', label: 'Incident Management', icon: IconAlertTriangleFilled, milestone: 7,
    summary: 'Correlated incidents with evidence, severity, decisions and response history.' },
  { path: '/investigate', label: 'AI Investigation', icon: IconSparkles, milestone: 8,
    summary: 'Evidence-grounded LLM investigation that separates facts from hypotheses.' },
  { path: '/diagnostics', label: 'Network Diagnostics', icon: IconStethoscope, milestone: 3,
    summary: 'Ping, packet loss, DNS, traceroute and HTTP checks with structured results.' },
  { path: '/automation', label: 'Automation Rules', icon: IconBoltFilled, milestone: 9,
    summary: 'Response rules, approval queue, time-limited lab restrictions and verification.' },
  { path: '/reports', label: 'Reports', icon: IconFileAnalyticsFilled, milestone: 10,
    summary: 'Incident and model-performance reports you can export.' },
  { path: '/settings', label: 'Settings', icon: IconSettingsFilled },
];

export const findNavItem = (pathname) =>
  NAV_ITEMS.find((i) => (i.path === '/' ? pathname === '/' : pathname.startsWith(i.path)));
