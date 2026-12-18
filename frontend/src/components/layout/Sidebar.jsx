// 300px navigation sidebar (Homarr/Mantine NavLink style) with a live
// agent-status footer.
import { NavLink } from 'react-router-dom';
import { NAV_ITEMS } from '../../navigation.js';
import { useSocket } from '../../socket/SocketContext.jsx';
import { Badge, StatusDot } from '../ui/Badge.jsx';

export function Sidebar({ health, onNavigate }) {
  const { connected } = useSocket();
  const agent = health?.services.find((s) => s.name === 'agent');
  const mode = agent?.info?.mode;

  return (
    <nav aria-label="Main" className="flex h-full flex-col p-4">
      <div className="flex-1 space-y-0.5 overflow-y-auto">
        {NAV_ITEMS.map(({ path, label, icon: Icon, milestone }) => (
          <NavLink
            key={path}
            to={path}
            end={path === '/'}
            onClick={onNavigate}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-[5px] px-3 py-2 text-sm transition-colors
               ${isActive ? 'bg-brand-8/15 font-medium text-brand-4' : 'text-dark-0 hover:bg-dark-6'}`
            }
          >
            <Icon size={20} stroke={1.5} className="shrink-0" />
            <span className="flex-1 truncate">{label}</span>
            {milestone && <span className="text-[10px] font-semibold text-dark-3">M{milestone}</span>}
          </NavLink>
        ))}
      </div>

      <div className="mt-4 space-y-2 rounded-lg border border-dark-4 bg-dark-8/60 p-3 text-xs">
        <div className="flex items-center justify-between">
          <span className="text-dark-2">Live updates</span>
          <span className="flex items-center gap-1.5">
            <StatusDot status={connected ? 'up' : 'down'} pulse />
            {connected ? 'Connected' : 'Offline'}
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-dark-2">Agent mode</span>
          {agent?.status === 'up' ? (
            <Badge color={mode === 'live' ? 'green' : 'yellow'}>{mode}</Badge>
          ) : (
            <Badge color="red">unreachable</Badge>
          )}
        </div>
      </div>
    </nav>
  );
}
