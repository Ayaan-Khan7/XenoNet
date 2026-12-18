// Buttons in the Mantine style: filled (brand), default (bordered), subtle, light.
import { IconLoader2 } from '@tabler/icons-react';

const VARIANTS = {
  filled: 'bg-brand-8 text-white hover:bg-brand-9 border border-transparent',
  default: 'bg-dark-6 text-dark-0 hover:bg-dark-5 border border-dark-4',
  subtle: 'bg-transparent text-dark-0 hover:bg-dark-6 border border-transparent',
  light: 'bg-brand-8/15 text-brand-4 hover:bg-brand-8/25 border border-transparent',
};
const SIZES = { xs: 'h-7 px-2.5 text-xs gap-1', sm: 'h-[34px] px-3.5 text-sm gap-1.5', md: 'h-9 px-4 text-sm gap-2' };

export function Button({
  variant = 'filled',
  size = 'md',
  loading = false,
  leftIcon: Left,
  className = '',
  children,
  disabled,
  type = 'button',
  ...props
}) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center rounded-md font-semibold transition-colors
        disabled:cursor-not-allowed disabled:opacity-60 cursor-pointer
        ${VARIANTS[variant]} ${SIZES[size]} ${className}`}
      {...props}
    >
      {loading ? <IconLoader2 size={16} className="animate-spin" /> : Left && <Left size={16} stroke={1.8} />}
      {children}
    </button>
  );
}

export function ActionIcon({ label, children, className = '', ...props }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className={`inline-flex size-[34px] items-center justify-center rounded-md text-dark-1
        hover:bg-dark-6 transition-colors cursor-pointer ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
