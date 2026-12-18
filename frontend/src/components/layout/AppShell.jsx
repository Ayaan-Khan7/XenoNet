// Page frame: fixed 60px header + 300px sidebar, like Mantine's AppShell.
// On small screens the sidebar becomes a slide-in drawer opened by the burger.
import { useEffect, useState } from 'react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import { IconMenu2, IconX, IconChevronRight } from '@tabler/icons-react';
import { Logo } from './Logo.jsx';
import { PageSearch } from './PageSearch.jsx';
import { UserMenu } from './UserMenu.jsx';
import { Sidebar } from './Sidebar.jsx';
import { ActionIcon } from '../ui/Button.jsx';
import { findNavItem } from '../../navigation.js';
import { useSystemHealth } from '../../hooks/useSystemHealth.js';

function Breadcrumb() {
  const { pathname } = useLocation();
  const item = findNavItem(pathname);
  return (
    <div className="mb-4 flex items-center gap-1.5 text-sm text-dark-2">
      <Link to="/" className="hover:text-dark-0">XenoNet</Link>
      {item && item.path !== '/' && (
        <>
          <IconChevronRight size={14} />
          <span className="text-dark-0">{item.label}</span>
        </>
      )}
    </div>
  );
}

export function AppShell() {
  const [navOpen, setNavOpen] = useState(false);
  const { pathname } = useLocation();
  const healthState = useSystemHealth();

  useEffect(() => setNavOpen(false), [pathname]);

  return (
    <div className="min-h-screen">
      <header className="fixed inset-x-0 top-0 z-40 flex h-[60px] items-center gap-6 border-b border-dark-4 bg-dark-7 px-4">
        <div className="flex flex-1 items-center gap-3">
          <ActionIcon label={navOpen ? 'Close navigation' : 'Open navigation'} className="md:hidden" onClick={() => setNavOpen((o) => !o)}>
            {navOpen ? <IconX size={20} /> : <IconMenu2 size={20} />}
          </ActionIcon>
          <Link to="/" aria-label="XenoNet home">
            <Logo size={30} />
          </Link>
        </div>
        <PageSearch />
        <div className="flex flex-1 items-center justify-end gap-2">
          <UserMenu />
        </div>
      </header>

      {navOpen && <div className="fixed inset-0 top-[60px] z-30 bg-black/50 md:hidden" onClick={() => setNavOpen(false)} />}
      <aside
        className={`fixed bottom-0 left-0 top-[60px] z-30 w-[300px] border-r border-dark-4 bg-dark-7 transition-transform
          ${navOpen ? 'translate-x-0' : '-translate-x-full'} md:translate-x-0`}
      >
        <Sidebar health={healthState.health} onNavigate={() => setNavOpen(false)} />
      </aside>

      <main className="px-4 pb-10 pt-[76px] md:pl-[316px]">
        <div className="mx-auto max-w-[1400px]">
          <Breadcrumb />
          <Outlet context={healthState} />
        </div>
      </main>
    </div>
  );
}
