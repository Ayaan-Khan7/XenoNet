// Device Inventory: devices discovered from this machine's ARP table, from
// traffic, and from (authorized) ARP sweeps, with availability history.
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  IconDevicesPc, IconRadar, IconRefresh, IconRouter, IconSearch, IconStethoscope, IconUserCircle, IconPencil,
} from '@tabler/icons-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { useSocketEvent } from '../socket/SocketContext.jsx';
import { useSystemHealth } from '../hooks/useSystemHealth.js';
import { Card, CardHeader, PageHeader } from '../components/ui/Card.jsx';
import { Badge, RESULT_COLOR, StatusDot } from '../components/ui/Badge.jsx';
import { Button } from '../components/ui/Button.jsx';
import { Table } from '../components/ui/Table.jsx';
import { Alert, Loader } from '../components/ui/Feedback.jsx';
import { Modal } from '../components/ui/Modal.jsx';
import { Select, TextInput } from '../components/ui/Form.jsx';
import { formatBytes, formatDateTime, formatNumber, timeAgo } from '../utils/format.js';

const METHOD_LABEL = { self: 'this machine', arp_table: 'ARP table', arp_sweep: 'ARP sweep', traffic: 'traffic' };
const SOURCE_COLOR = { live: 'green', replay: 'blue', simulation: 'yellow' };

function DeviceName({ d }) {
  return (
    <div className="flex items-center gap-2">
      {d.isSelf ? <IconUserCircle size={16} className="text-info" /> : d.isGateway ? <IconRouter size={16} className="text-brand-4" /> : <IconDevicesPc size={16} className="text-dark-2" />}
      <div className="min-w-0">
        <p className="truncate font-medium">{d.label || d.hostname || (d.isSelf ? 'This machine' : d.isGateway ? 'Default gateway' : 'Unknown device')}</p>
        {d.label && d.hostname && <p className="truncate text-xs text-dark-2">{d.hostname}</p>}
      </div>
    </div>
  );
}

function SweepModal({ opened, onClose, allowed, onDone }) {
  const [cidr, setCidr] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);

  useEffect(() => {
    if (opened) {
      setCidr(allowed[0] ?? '');
      setError(null);
      setResult(null);
    }
  }, [opened, allowed]);

  const run = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api('/devices/sweep', { method: 'POST', body: { cidr } });
      setResult(r);
      onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal opened={opened} onClose={onClose} title="ARP sweep" size="max-w-lg">
      <form onSubmit={run} className="flex flex-col gap-4">
        <Alert type="warning" title="Only sweep networks you own or are authorized to monitor">
          A sweep sends an ARP request to every address in the range. On shared networks (campus, office, café)
          this can be against the rules, so XenoNet only allows networks listed in <code>XENONET_SWEEP_CIDRS</code>
          {' '}that are attached to this machine, at most /24 (256 addresses). The action is recorded in the audit log.
        </Alert>
        {allowed.length ? (
          <Select label="Authorized network" value={cidr} onChange={(e) => setCidr(e.target.value)}
            options={allowed.map((c) => ({ value: c, label: c }))} />
        ) : (
          <TextInput label="Network (CIDR)" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="192.168.56.0/24" required />
        )}
        {error && <Alert type="error" title="Sweep not performed">{error}</Alert>}
        {result && (
          <Alert type="success" title={`Found ${result.found} device${result.found === 1 ? '' : 's'} in ${result.network}`}>
            Probed {result.probed} addresses in {(result.durationMs / 1000).toFixed(1)} s on {result.iface}.
          </Alert>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="default" onClick={onClose}>Close</Button>
          <Button type="submit" loading={busy} disabled={!cidr} leftIcon={IconRadar}>Run sweep</Button>
        </div>
      </form>
    </Modal>
  );
}

export function DeviceDetail({ id, onClose, canEdit, onChanged }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [label, setLabel] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!id) return;
    setData(null);
    setError(null);
    api(`/devices/${id}`)
      .then((d) => {
        setData(d);
        setLabel(d.device.label ?? '');
      })
      .catch((err) => setError(err.message));
  }, [id]);

  const save = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const r = await api(`/devices/${id}`, { method: 'PATCH', body: { label: label.trim() || null } });
      setData((d) => ({ ...d, device: { ...d.device, label: r.device.label } }));
      onChanged();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const d = data?.device;
  return (
    <Modal opened={!!id} onClose={onClose} title="Device details" size="max-w-2xl">
      {error && <Alert type="error">{error}</Alert>}
      {!data && !error && <Loader />}
      {d && (
        <div className="flex flex-col gap-5">
          <div className="grid grid-cols-2 gap-x-6 gap-y-2.5 text-sm sm:grid-cols-3">
            {[
              ['IP address', <span className="font-mono">{d.ip}</span>],
              ['MAC address', d.mac ? <span className="font-mono">{d.mac}</span> : '—'],
              ['Hostname (reverse DNS)', d.hostname || '—'],
              ['Status', <span className="inline-flex items-center gap-1.5"><StatusDot status={d.status === 'online' ? 'up' : 'down'} />{d.status}</span>],
              ['First seen', formatDateTime(d.firstSeen)],
              ['Last seen', `${formatDateTime(d.lastSeen)} (${timeAgo(d.lastSeen)})`],
              ['Discovered by', d.methods.map((m) => METHOD_LABEL[m] ?? m).join(', ')],
              ['Data source', <Badge color={SOURCE_COLOR[d.source]}>{d.source}</Badge>],
              ['Traffic (24 h)', `${formatNumber(data.traffic24h.flows)} flows · ${formatBytes(data.traffic24h.bytes)} · ${data.traffic24h.uniquePeers} peers`],
            ].map(([k, v]) => (
              <div key={k}>
                <p className="text-xs text-dark-2">{k}</p>
                <div className="mt-0.5">{v}</div>
              </div>
            ))}
          </div>
          {d.macRandomized && (
            <Alert type="info">
              This device uses a <b>randomized (private) MAC address</b>. Phones and laptops do this for privacy, so the
              address may change and doesn't identify the manufacturer.
            </Alert>
          )}

          {canEdit && (
            <form onSubmit={save} className="flex items-end gap-2">
              <div className="flex-1">
                <TextInput label="Friendly name" value={label} maxLength={80} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Office printer" />
              </div>
              <Button type="submit" variant="default" loading={saving} leftIcon={IconPencil}>Save</Button>
            </form>
          )}

          <div>
            <h4 className="mb-2 text-sm font-semibold">Availability history</h4>
            <ol className="flex max-h-40 flex-col gap-1 overflow-y-auto text-sm">
              {[...d.history].reverse().map((h, i) => (
                <li key={i} className="flex items-center gap-2">
                  <StatusDot status={h.status === 'online' ? 'up' : 'down'} />
                  <span className="w-16">{h.status}</span>
                  <span className="text-dark-2">{formatDateTime(h.at)} · {h.reason}</span>
                </li>
              ))}
            </ol>
          </div>

          <div>
            <div className="mb-2 flex items-center justify-between">
              <h4 className="text-sm font-semibold">Diagnostics run against this device</h4>
              <Link to={`/diagnostics?target=${encodeURIComponent(d.ip)}`} className="text-sm text-brand-4 hover:underline">
                Run a diagnostic →
              </Link>
            </div>
            {data.diagnostics.length ? (
              <ul className="flex flex-col gap-1 text-sm">
                {data.diagnostics.map((r) => (
                  <li key={r._id} className="flex gap-2">
                    <Badge color={RESULT_COLOR[r.status]}>{r.status}</Badge>
                    <span className="text-dark-2">{r.test} · {formatDateTime(r.startedAt)}</span>
                    <span className="truncate">{r.observed}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-dark-2">None yet.</p>
            )}
          </div>
        </div>
      )}
    </Modal>
  );
}


export default function Devices() {
  const { hasRole } = useAuth();
  const canAct = hasRole('analyst');
  const { service } = useSystemHealth();
  const sweepCidrs = service('agent')?.info?.sweep_cidrs ?? [];

  const [data, setData] = useState({ items: [], summary: null });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [selected, setSelected] = useState(null);
  const [sweeping, setSweeping] = useState(false);

  const load = useCallback(async () => {
    try {
      const qs = new URLSearchParams({ ...(status && { status }), ...(q.trim() && { q: q.trim() }) });
      setData(await api(`/devices?${qs}`));
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [q, status]);

  useEffect(() => {
    const t = setTimeout(load, 250); // debounce typing in the search box
    return () => clearTimeout(t);
  }, [load]);
  useSocketEvent('devices:new', load);
  useSocketEvent('devices:status', load);

  const s = data.summary;
  const columns = useMemo(() => [
    { key: 'name', header: 'Device', render: (d) => <DeviceName d={d} /> },
    { key: 'ip', header: 'IP address', render: (d) => <span className="font-mono">{d.ip}</span> },
    {
      key: 'mac', header: 'MAC address', render: (d) => d.mac ? (
        <span className="inline-flex items-center gap-1.5 font-mono">
          {d.mac}{d.macRandomized && <Badge color="gray">private</Badge>}
        </span>
      ) : <span className="text-dark-3">—</span>,
    },
    { key: 'methods', header: 'Seen via', render: (d) => <span className="text-dark-1">{d.methods.map((m) => METHOD_LABEL[m] ?? m).join(', ')}</span> },
    {
      key: 'status', header: 'Status', render: (d) => (
        <span className="inline-flex items-center gap-1.5"><StatusDot status={d.status === 'online' ? 'up' : 'down'} />{d.status}</span>
      ),
    },
    { key: 'lastSeen', header: 'Last seen', render: (d) => <span className="text-dark-1" title={formatDateTime(d.lastSeen)}>{timeAgo(d.lastSeen)}</span> },
    { key: 'source', header: 'Source', render: (d) => <Badge color={SOURCE_COLOR[d.source]}>{d.source}</Badge> },
    {
      key: 'actions', header: '', className: 'text-right', render: (d) => (
        <Button size="xs" variant="subtle" onClick={() => setSelected(d._id)}>Details</Button>
      ),
    },
  ], []);

  return (
    <>
      <PageHeader
        title="Device Inventory"
        description="Devices this machine has seen on its local network. Read passively from the ARP table every minute, plus hosts seen in traffic."
        actions={
          <>
            <Button variant="default" leftIcon={IconRefresh} onClick={load}>Refresh</Button>
            {canAct && <Button leftIcon={IconRadar} onClick={() => setSweeping(true)}>ARP sweep…</Button>}
          </>
        }
      />

      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          ['Devices', s?.total],
          ['Online', s?.online],
          ['Offline (not seen 5 min)', s?.offline],
          ['Simulation devices', s?.bySource?.simulation ?? 0],
        ].map(([label, v]) => (
          <Card key={label} className="!p-3.5">
            <p className="text-xs text-dark-2">{label}</p>
            <p className="mt-1 text-2xl font-bold">{v ?? '—'}</p>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader
          title="Devices"
          description="An ARP-table entry means this machine exchanged traffic with the device recently. It does not prove the device is reachable right now."
        />
        <div className="mb-3 flex flex-wrap gap-2">
          <div className="relative min-w-60 flex-1">
            <IconSearch size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-dark-3" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search IP, MAC, hostname or name"
              aria-label="Search devices"
              className="h-9 w-full rounded-md border border-dark-4 bg-dark-6 pl-9 pr-3 text-sm outline-none focus:border-brand-6"
            />
          </div>
          <Select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            options={[{ value: '', label: 'All statuses' }, { value: 'online', label: 'Online' }, { value: 'offline', label: 'Offline' }]}
            className="!w-40"
          />
        </div>
        {error && <div className="mb-3"><Alert type="error">{error}</Alert></div>}
        <Table
          columns={columns}
          rows={data.items}
          rowKey={(d) => d._id}
          loading={loading}
          empty={q || status ? 'No devices match these filters.' : 'No devices yet. Start the agent: it reads the ARP table about a minute after starting.'}
        />
        {!!data.items.length && (
          <p className="mt-2 flex items-center gap-1.5 text-xs text-dark-2">
            <IconStethoscope size={14} /> Open a device to label it, view its availability history, or run diagnostics against it.
          </p>
        )}
      </Card>

      <DeviceDetail id={selected} onClose={() => setSelected(null)} canEdit={canAct} onChanged={load} />
      <SweepModal opened={sweeping} onClose={() => setSweeping(false)} allowed={sweepCidrs} onDone={load} />
    </>
  );
}
