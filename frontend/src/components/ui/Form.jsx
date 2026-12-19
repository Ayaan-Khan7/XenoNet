// Form controls in the Mantine style: label above, error below, dark-6 fill.
import { useId, useState } from 'react';
import { IconEye, IconEyeOff } from '@tabler/icons-react';

const controlClass = (error) =>
  `h-9 w-full rounded-md border bg-dark-6 px-3 text-sm text-dark-0 placeholder:text-dark-3
   outline-none transition-colors focus:border-brand-6
   ${error ? 'border-brand-6' : 'border-dark-4'}`;

function Field({ id, label, description, error, required, children }) {
  return (
    <div className="flex flex-col gap-1">
      {label && (
        <label htmlFor={id} className="text-sm font-medium text-dark-0">
          {label}
          {required && <span className="ml-0.5 text-brand-6">*</span>}
        </label>
      )}
      {description && <p className="-mt-0.5 text-xs text-dark-2">{description}</p>}
      {children}
      {error && <p className="text-xs text-brand-5">{error}</p>}
    </div>
  );
}

export function TextInput({ label, description, error, required, className = '', ...props }) {
  const id = useId();
  return (
    <Field id={id} label={label} description={description} error={error} required={required}>
      <input id={id} required={required} className={`${controlClass(error)} ${className}`} {...props} />
    </Field>
  );
}

export function TextArea({ label, description, error, required, className = '', rows = 3, ...props }) {
  const id = useId();
  return (
    <Field id={id} label={label} description={description} error={error} required={required}>
      <textarea id={id} rows={rows} required={required}
        className={`${controlClass(error).replace('h-9', 'min-h-[72px]')} py-2 ${className}`} {...props} />
    </Field>
  );
}

export function PasswordInput({ label, description, error, required, ...props }) {
  const id = useId();
  const [visible, setVisible] = useState(false);
  return (
    <Field id={id} label={label} description={description} error={error} required={required}>
      <div className="relative">
        <input id={id} required={required} type={visible ? 'text' : 'password'} className={`${controlClass(error)} pr-10`} {...props} />
        <button
          type="button"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? 'Hide password' : 'Show password'}
          className="absolute inset-y-0 right-0 flex w-9 items-center justify-center text-dark-2 hover:text-dark-0 cursor-pointer"
        >
          {visible ? <IconEyeOff size={16} /> : <IconEye size={16} />}
        </button>
      </div>
    </Field>
  );
}

export function Select({ label, description, error, required, options, className = '', ...props }) {
  const id = useId();
  return (
    <Field id={id} label={label} description={description} error={error} required={required}>
      <select id={id} required={required} className={`${controlClass(error)} cursor-pointer ${className}`} {...props}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </Field>
  );
}
