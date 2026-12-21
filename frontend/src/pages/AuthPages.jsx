// Sign-in and first-time setup screens (centered card, like Homarr's login).
import { useState } from 'react';
import { useAuth } from '../context/AuthContext.jsx';
import { ApiError } from '../api/client.js';
import { Logo } from '../components/layout/Logo.jsx';
import { Card } from '../components/ui/Card.jsx';
import { Button } from '../components/ui/Button.jsx';
import { TextInput, PasswordInput } from '../components/ui/Form.jsx';
import { Alert } from '../components/ui/Feedback.jsx';

function AuthFrame({ title, subtitle, children }) {
  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-10">
      <div className="w-full max-w-[420px]">
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <Logo size={56} withTitle={false} />
          <h1 className="text-2xl font-bold">{title}</h1>
          {subtitle && <p className="text-sm text-dark-2">{subtitle}</p>}
        </div>
        <Card className="p-6">{children}</Card>
      </div>
    </div>
  );
}

// Field-level messages from the backend's validation details.
function fieldErrors(err) {
  const out = {};
  if (err instanceof ApiError) for (const d of err.details || []) if (d.field) out[d.field] = d.message;
  return out;
}

export function LoginPage() {
  const { login } = useAuth();
  const [form, setForm] = useState({ email: '', password: '' });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(form.email, form.password);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthFrame title="Sign in to XenoNet" subtitle="Network security & troubleshooting console">
      <form onSubmit={submit} className="space-y-4">
        {error && <Alert type="error">{error}</Alert>}
        <TextInput label="Email" type="email" autoComplete="username" required autoFocus
          value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        <PasswordInput label="Password" autoComplete="current-password" required
          value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
        <Button type="submit" loading={busy} className="w-full">Sign in</Button>
      </form>
    </AuthFrame>
  );
}

export function SetupPage() {
  const { setup, setupAllowedHere } = useAuth();
  const [form, setForm] = useState({ name: '', email: '', password: '', confirm: '' });
  const [errors, setErrors] = useState({});
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    if (form.password !== form.confirm) return setErrors({ confirm: 'Passwords do not match' });
    setErrors({});
    setBusy(true);
    try {
      await setup({ name: form.name, email: form.email, password: form.password });
    } catch (err) {
      setErrors(fieldErrors(err));
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (!setupAllowedHere) {
    return (
      <AuthFrame title="XenoNet is not set up yet" subtitle="No accounts exist yet.">
        <Alert type="info">
          For safety, the first administrator account can only be created on the XenoNet PC itself. Open
          http://localhost:5000 on that PC to create it, then sign in here.
        </Alert>
      </AuthFrame>
    );
  }

  return (
    <AuthFrame title="Welcome to XenoNet" subtitle="Create the administrator account. This screen is shown only once.">
      <form onSubmit={submit} className="space-y-4">
        {error && <Alert type="error">{error}</Alert>}
        <TextInput label="Name" required autoFocus value={form.name} onChange={set('name')} error={errors.name} />
        <TextInput label="Email" type="email" autoComplete="username" required value={form.email} onChange={set('email')} error={errors.email} />
        <PasswordInput label="Password" description="At least 10 characters, with a letter and a number."
          autoComplete="new-password" required value={form.password} onChange={set('password')} error={errors.password} />
        <PasswordInput label="Confirm password" autoComplete="new-password" required
          value={form.confirm} onChange={set('confirm')} error={errors.confirm} />
        <Button type="submit" loading={busy} className="w-full">Create admin account</Button>
      </form>
    </AuthFrame>
  );
}

export function OfflinePage({ onRetry }) {
  return (
    <AuthFrame title="Backend unreachable">
      <div className="space-y-4">
        <Alert type="error" title="Cannot reach the XenoNet backend">
          Start it with <code className="font-mono">npm run dev</code> in the <code>backend</code> folder, then retry.
        </Alert>
        <Button onClick={onRetry} className="w-full">Retry</Button>
      </div>
    </AuthFrame>
  );
}
