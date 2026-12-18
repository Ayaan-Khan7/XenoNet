// Settings: your profile (everyone), user management + audit log (admins).
import { useCallback, useEffect, useState } from 'react';
import { IconUserPlus, IconRefresh } from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Badge, ROLE_COLOR } from '../components/ui/Badge.jsx';
import { Table } from '../components/ui/Table.jsx';
import { Modal } from '../components/ui/Modal.jsx';
import { TextInput, PasswordInput, Select } from '../components/ui/Form.jsx';
import { Alert } from '../components/ui/Feedback.jsx';

const ROLE_OPTIONS = [
  { value: 'viewer', label: 'Viewer — read-only' },
  { value: 'analyst', label: 'Analyst — diagnostics & investigations' },
  { value: 'admin', label: 'Admin — approvals & user management' },
];
const fmt = (d) => (d ? new Date(d).toLocaleString() : '—');

function Tabs({ tabs, active, onChange }) {
  return (
    <div role="tablist" className="mb-4 flex gap-1 border-b border-dark-4">
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          aria-selected={active === t.id}
          onClick={() => onChange(t.id)}
          className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium transition-colors cursor-pointer
            ${active === t.id ? 'border-brand-6 text-white' : 'border-transparent text-dark-2 hover:text-dark-0'}`}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

function ProfilePanel() {
  const { user } = useAuth();
  return (
    <Card className="max-w-xl">
      <CardHeader title="Your account" />
      <dl className="grid grid-cols-[140px_1fr] gap-y-3 text-sm">
        <dt className="text-dark-2">Name</dt><dd>{user.name}</dd>
        <dt className="text-dark-2">Email</dt><dd>{user.email}</dd>
        <dt className="text-dark-2">Role</dt><dd><Badge color={ROLE_COLOR[user.role]}>{user.role}</Badge></dd>
        <dt className="text-dark-2">Last sign-in</dt><dd>{fmt(user.lastLoginAt)}</dd>
      </dl>
    </Card>
  );
}

function CreateUserModal({ opened, onClose, onCreated }) {
  const empty = { name: '', email: '', password: '', role: 'analyst' };
  const [form, setForm] = useState(empty);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api('/users', { method: 'POST', body: form });
      setForm(empty);
      onCreated();
      onClose();
    } catch (err) {
      setError(err.fieldMessages?.length ? err.fieldMessages.join(' · ') : err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal opened={opened} onClose={onClose} title="Create user">
      <form onSubmit={submit} className="space-y-4">
        {error && <Alert type="error">{error}</Alert>}
        <TextInput label="Name" required autoFocus value={form.name} onChange={set('name')} />
        <TextInput label="Email" type="email" required value={form.email} onChange={set('email')} />
        <PasswordInput label="Initial password" description="At least 10 characters, with a letter and a number."
          autoComplete="new-password" required value={form.password} onChange={set('password')} />
        <Select label="Role" options={ROLE_OPTIONS} value={form.role} onChange={set('role')} />
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={busy}>Create user</Button>
        </div>
      </form>
    </Modal>
  );
}

function UsersPanel() {
  const { user: me } = useAuth();
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setUsers((await api('/users')).users);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const update = async (id, body) => {
    try {
      await api(`/users/${id}`, { method: 'PATCH', body });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const columns = [
    { key: 'name', header: 'Name', render: (u) => (
      <div><p className="font-medium text-white">{u.name}</p><p className="text-xs text-dark-2">{u.email}</p></div>
    ) },
    { key: 'role', header: 'Role', render: (u) => u.id === me.id
      ? <Badge color={ROLE_COLOR[u.role]}>{u.role}</Badge>
      : (
        <select
          aria-label={`Role for ${u.name}`}
          value={u.role}
          onChange={(e) => update(u.id, { role: e.target.value })}
          className="h-8 rounded-md border border-dark-4 bg-dark-7 px-2 text-sm cursor-pointer"
        >
          {ROLE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.value}</option>)}
        </select>
      ) },
    { key: 'active', header: 'Status', render: (u) => <Badge color={u.active ? 'green' : 'gray'}>{u.active ? 'active' : 'disabled'}</Badge> },
    { key: 'lastLoginAt', header: 'Last sign-in', render: (u) => <span className="text-dark-1">{fmt(u.lastLoginAt)}</span> },
    { key: 'actions', header: '', className: 'text-right', render: (u) => u.id !== me.id && (
      <Button size="xs" variant={u.active ? 'default' : 'light'} onClick={() => update(u.id, { active: !u.active })}>
        {u.active ? 'Disable' : 'Enable'}
      </Button>
    ) },
  ];

  return (
    <Card>
      <CardHeader
        title="Users"
        description="Who can sign in and what they may do"
        actions={<Button size="sm" leftIcon={IconUserPlus} onClick={() => setCreating(true)}>Create user</Button>}
      />
      {error && <div className="mb-3"><Alert type="error">{error}</Alert></div>}
      <Table columns={columns} rows={users} rowKey={(u) => u.id} loading={loading} />
      <CreateUserModal opened={creating} onClose={() => setCreating(false)} onCreated={load} />
    </Card>
  );
}

function AuditPanel() {
  const [data, setData] = useState({ items: [], total: 0, page: 1, pages: 1 });
  const [page, setPage] = useState(1);
  const [outcome, setOutcome] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams({ page, limit: 20, ...(outcome ? { outcome } : {}) });
      setData(await api(`/audit?${qs}`));
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [page, outcome]);
  useEffect(() => { load(); }, [load]);

  const columns = [
    { key: 'ts', header: 'Time', render: (a) => <span className="whitespace-nowrap text-dark-1">{fmt(a.ts)}</span> },
    { key: 'actor', header: 'Actor', render: (a) => a.actor?.email || a.actor?.kind },
    { key: 'action', header: 'Action', render: (a) => <span className="font-mono text-xs">{a.action}</span> },
    { key: 'outcome', header: 'Outcome', render: (a) => <Badge color={a.outcome === 'success' ? 'green' : 'red'}>{a.outcome}</Badge> },
    { key: 'details', header: 'Details', render: (a) => (
      <span className="font-mono text-xs text-dark-2">{a.details ? JSON.stringify(a.details) : ''}</span>
    ) },
    { key: 'ip', header: 'IP', render: (a) => <span className="font-mono text-xs">{a.ip}</span> },
  ];

  return (
    <Card>
      <CardHeader
        title="Audit log"
        description={`${data.total} ${data.total === 1 ? 'entry' : 'entries'} · append-only record of security-relevant actions`}
        actions={
          <>
            <select
              aria-label="Filter by outcome"
              value={outcome}
              onChange={(e) => { setOutcome(e.target.value); setPage(1); }}
              className="h-[34px] rounded-md border border-dark-4 bg-dark-7 px-2 text-sm cursor-pointer"
            >
              <option value="">All outcomes</option>
              <option value="success">Success</option>
              <option value="failure">Failure</option>
            </select>
            <Button size="sm" variant="default" leftIcon={IconRefresh} onClick={load}>Refresh</Button>
          </>
        }
      />
      {error && <div className="mb-3"><Alert type="error">{error}</Alert></div>}
      <Table columns={columns} rows={data.items} rowKey={(a) => a._id} loading={loading} empty="No audit entries" />
      <div className="mt-3 flex items-center justify-end gap-2 text-sm text-dark-2">
        <Button size="xs" variant="default" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
        <span>Page {data.page} of {data.pages}</span>
        <Button size="xs" variant="default" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>Next</Button>
      </div>
    </Card>
  );
}

export default function Settings() {
  const { hasRole } = useAuth();
  const isAdmin = hasRole('admin');
  const tabs = [
    { id: 'profile', label: 'Profile' },
    ...(isAdmin ? [{ id: 'users', label: 'Users' }, { id: 'audit', label: 'Audit log' }] : []),
  ];
  const [tab, setTab] = useState('profile');

  return (
    <>
      <PageHeader title="Settings" description="Accounts, permissions and the audit trail" />
      <Tabs tabs={tabs} active={tab} onChange={setTab} />
      {tab === 'profile' && <ProfilePanel />}
      {tab === 'users' && isAdmin && <UsersPanel />}
      {tab === 'audit' && isAdmin && <AuditPanel />}
    </>
  );
}
