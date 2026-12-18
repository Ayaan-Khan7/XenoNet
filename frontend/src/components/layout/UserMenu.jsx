// Avatar button with a dropdown: profile info, settings, sign out.
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { IconLogout, IconSettings } from '@tabler/icons-react';
import { useAuth } from '../../context/AuthContext.jsx';
import { Badge, ROLE_COLOR } from '../ui/Badge.jsx';

const initials = (name = '') =>
  name.split(/\s+/).filter(Boolean).slice(0, 2).map((p) => p[0].toUpperCase()).join('') || '?';

export function UserMenu() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  useEffect(() => {
    const close = (e) => !ref.current?.contains(e.target) && setOpen(false);
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, []);

  if (!user) return null;
  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
        className="flex size-[34px] items-center justify-center rounded-full bg-brand-8 text-xs font-bold text-white
          ring-offset-2 ring-offset-dark-7 hover:ring-2 hover:ring-dark-4 cursor-pointer"
      >
        {initials(user.name)}
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-11 z-50 w-60 rounded-lg border border-dark-4 bg-dark-7 p-1 shadow-pop">
          <div className="px-3 py-2.5">
            <p className="truncate text-sm font-semibold text-white">{user.name}</p>
            <p className="truncate text-xs text-dark-2">{user.email}</p>
            <Badge color={ROLE_COLOR[user.role]} className="mt-2">{user.role}</Badge>
          </div>
          <div className="my-1 border-t border-dark-4" />
          <Link
            to="/settings"
            role="menuitem"
            onClick={() => setOpen(false)}
            className="flex items-center gap-2.5 rounded-md px-3 py-2 text-sm hover:bg-dark-6"
          >
            <IconSettings size={16} stroke={1.5} /> Settings
          </Link>
          <button
            type="button"
            role="menuitem"
            onClick={logout}
            className="flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm text-brand-4 hover:bg-dark-6 cursor-pointer"
          >
            <IconLogout size={16} stroke={1.5} /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}
