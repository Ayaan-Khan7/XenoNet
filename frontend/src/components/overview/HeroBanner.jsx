// Welcome banner: soft red gradient with slowly scrolling network icons
// (animation is disabled automatically for users who prefer reduced motion).
import {
  IconRouter, IconServer, IconShieldLock, IconWifi, IconNetwork, IconLock, IconCpu, IconCloud,
  IconDeviceDesktop, IconWall, IconWorldWww, IconAccessPoint, IconDatabase, IconRadar2, IconBug,
} from '@tabler/icons-react';
import { Logo } from '../layout/Logo.jsx';

const ICONS = [
  IconRouter, IconServer, IconShieldLock, IconWifi, IconNetwork, IconLock, IconCpu, IconCloud,
  IconDeviceDesktop, IconWall, IconWorldWww, IconAccessPoint, IconDatabase, IconRadar2, IconBug,
];
const COLUMNS = [0, 1, 2].map((c) => ICONS.filter((_, i) => i % 3 === c));

export function HeroBanner({ name }) {
  return (
    <section
      className="relative overflow-hidden rounded-2xl border border-dark-4 p-6 md:p-12"
      style={{ background: 'linear-gradient(130deg, #fa52521f 0%, var(--color-dark-6) 35%, var(--color-dark-6) 100%)' }}
    >
      <p className="text-base font-bold text-dark-2 md:text-2xl">
        {name ? `Hi ${name}, welcome back to` : 'Welcome back to'}
      </p>
      <div className="mt-1">
        <h1 className="sr-only">XenoNet</h1>
        <span className="hidden md:block"><Logo size={44} /></span>
        <span className="md:hidden"><Logo size={32} /></span>
      </div>
      <p className="mt-3 max-w-lg text-sm text-dark-1">
        AI-powered network monitoring, threat detection, investigation and automated troubleshooting.
      </p>

      <div aria-hidden className="absolute -top-10 right-6 hidden h-[160%] w-[28%] rotate-[10deg] md:block">
        <div className="grid h-full grid-cols-3 gap-6">
          {COLUMNS.map((col, ci) => (
            <div key={ci} className="overflow-hidden">
              <div className="flex animate-scroll-up flex-col items-center gap-6" style={{ animationDuration: `${22 - ci * 3}s` }}>
                {[...col, ...col].map((Icon, i) => (
                  <Icon key={i} size={44} stroke={1.3} className="shrink-0 text-dark-3/70" />
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
