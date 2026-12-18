// Alerts, empty states and loaders.
import { IconAlertCircle, IconCircleCheck, IconInfoCircle, IconLoader2 } from '@tabler/icons-react';

const ALERT = {
  error: { cls: 'border-crit/40 bg-crit/10 text-brand-3', Icon: IconAlertCircle },
  success: { cls: 'border-ok/40 bg-ok/10 text-ok', Icon: IconCircleCheck },
  info: { cls: 'border-info/40 bg-info/10 text-info', Icon: IconInfoCircle },
  warning: { cls: 'border-warn/40 bg-warn/10 text-warn', Icon: IconAlertCircle },
};

export function Alert({ type = 'info', title, children }) {
  const { cls, Icon } = ALERT[type];
  return (
    <div role={type === 'error' ? 'alert' : 'status'} className={`flex gap-3 rounded-lg border px-3.5 py-3 text-sm ${cls}`}>
      <Icon size={18} className="mt-px shrink-0" />
      <div className="min-w-0">
        {title && <p className="font-semibold">{title}</p>}
        {children && <div className="text-dark-0/90">{children}</div>}
      </div>
    </div>
  );
}

export function EmptyState({ icon: Icon, title, children, action }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-dark-4 px-6 py-14 text-center">
      {Icon && (
        <div className="mb-4 flex size-12 items-center justify-center rounded-full bg-dark-6 text-dark-2">
          <Icon size={24} />
        </div>
      )}
      <h3 className="text-base font-semibold">{title}</h3>
      {children && <div className="mt-1.5 max-w-md text-sm text-dark-2">{children}</div>}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function Loader({ label = 'Loading…' }) {
  return (
    <div className="flex items-center justify-center gap-2 py-10 text-dark-2">
      <IconLoader2 size={18} className="animate-spin" /> {label}
    </div>
  );
}
