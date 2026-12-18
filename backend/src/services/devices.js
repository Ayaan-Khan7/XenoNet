// Device inventory: merges what the agent reports (ARP table, sweeps) with
// hosts seen in traffic, and tracks availability over time.
import { Device } from '../models/Device.js';
import { emit } from '../sockets/index.js';
import { logger } from '../utils/logger.js';

export const OFFLINE_AFTER_MS = 5 * 60 * 1000; // not seen for 5 minutes => offline
const HISTORY_LIMIT = 50;

const historyPush = (status, reason, at = new Date()) => ({
  $push: { history: { $each: [{ status, at, reason }], $slice: -HISTORY_LIMIT } },
});

// Devices that were offline and are now seen again come back online (recorded in history).
async function markOnline(filter, reason) {
  const back = await Device.find({ ...filter, status: 'offline' }, { _id: 1, ip: 1 }).lean();
  if (!back.length) return;
  const now = new Date();
  await Device.updateMany(
    { _id: { $in: back.map((d) => d._id) } },
    { $set: { status: 'online', statusChangedAt: now }, ...historyPush('online', reason, now) },
  );
  emit('devices:status', back.map((d) => ({ id: d._id, ip: d.ip, status: 'online' })));
}

/** Devices reported by the agent (self, ARP table, ARP sweep). Always real ("live") data. */
export async function upsertAgentDevices(agentId, devices, method = null) {
  if (!devices.length) return { upserted: 0 };
  const now = new Date();
  const withKeys = devices.map((d) => ({ ...d, key: d.mac ? `mac:${d.mac}` : `ip:${d.ip}` }));

  // A host first seen only in traffic (key "ip:x") gets merged into its MAC record.
  const ipOnly = await Device.find({ key: { $in: withKeys.filter((d) => d.mac).map((d) => `ip:${d.ip}`) } }).lean();
  const ipOnlyByIp = new Map(ipOnly.map((d) => [d.ip, d]));

  await markOnline({ key: { $in: withKeys.map((d) => d.key) } }, method ?? 'seen by agent');

  const ops = withKeys.map((d) => {
    const merged = d.mac ? ipOnlyByIp.get(d.ip) : null;
    const methods = [method ?? d.method, ...(merged?.methods ?? [])].filter(Boolean);
    const seen = d.seenAt ? new Date(d.seenAt) : now;
    return {
      updateOne: {
        filter: { key: d.key },
        update: {
          $set: {
            ip: d.ip, mac: d.mac ?? null, macRandomized: !!d.macRandomized, agentId, source: 'live', lastSeen: seen,
            ...(d.hostname ? { hostname: d.hostname } : {}),
            ...(d.isSelf ? { isSelf: true } : {}),
            ...(d.isGateway !== undefined ? { isGateway: !!d.isGateway } : {}),
          },
          $addToSet: { methods: { $each: methods } },
          $setOnInsert: {
            firstSeen: merged?.firstSeen ?? seen, status: 'online', statusChangedAt: seen,
            history: [{ status: 'online', at: seen, reason: 'discovered' }],
          },
        },
        upsert: true,
      },
    };
  });
  const res = await Device.bulkWrite(ops, { ordered: false });
  if (ipOnly.length) await Device.deleteMany({ _id: { $in: ipOnly.map((d) => d._id) } });
  if (res.upsertedCount) emit('devices:new', { count: res.upsertedCount });
  return { upserted: res.upsertedCount, updated: res.modifiedCount };
}

/** Internal hosts seen in traffic (from per-host windows). Keeps the window's data source label. */
export async function upsertTrafficHosts(agentId, hostWindows) {
  if (!hostWindows.length) return;
  const byIp = new Map();
  for (const w of hostWindows) {
    // Replayed captures are historical: use their own time, so they don't look "online now".
    const seen = w.source === 'replay' ? new Date(w.windowEnd) : new Date();
    const prev = byIp.get(w.hostIp);
    if (!prev || seen > prev.seen) byIp.set(w.hostIp, { seen, source: w.source });
  }
  const ips = [...byIp.keys()];
  const known = await Device.find({ ip: { $in: ips } }, { ip: 1 }).lean();
  const knownIps = new Set(known.map((d) => d.ip));

  await markOnline({ ip: { $in: ips.filter((ip) => byIp.get(ip).source !== 'replay') } }, 'seen in traffic');

  const ops = ips.map((ip) => {
    const { seen, source } = byIp.get(ip);
    if (knownIps.has(ip)) {
      return { updateMany: { filter: { ip }, update: { $max: { lastSeen: seen }, $addToSet: { methods: 'traffic' } } } };
    }
    return {
      updateOne: {
        filter: { key: `ip:${ip}` },
        update: {
          $set: { ip, agentId, source },
          $max: { lastSeen: seen },
          $addToSet: { methods: 'traffic' },
          $setOnInsert: {
            firstSeen: seen, status: 'online', statusChangedAt: seen,
            history: [{ status: 'online', at: seen, reason: 'seen in traffic' }],
          },
        },
        upsert: true,
      },
    };
  });
  await Device.bulkWrite(ops, { ordered: false });
}

/** Mark devices not seen recently as offline. Runs every minute. */
export async function sweepDeviceStatus(now = new Date()) {
  const cutoff = new Date(now.getTime() - OFFLINE_AFTER_MS);
  const stale = await Device.find({ status: 'online', lastSeen: { $lt: cutoff } }, { _id: 1, ip: 1 }).lean();
  if (!stale.length) return 0;
  await Device.updateMany(
    { _id: { $in: stale.map((d) => d._id) } },
    { $set: { status: 'offline', statusChangedAt: now }, ...historyPush('offline', 'not seen for 5 minutes', now) },
  );
  emit('devices:status', stale.map((d) => ({ id: d._id, ip: d.ip, status: 'offline' })));
  logger.info({ count: stale.length }, 'devices marked offline');
  return stale.length;
}

export function startDeviceStatusJob() {
  const timer = setInterval(() => sweepDeviceStatus().catch((err) => logger.error({ err: err.message }, 'status job failed')), 60_000);
  timer.unref();
  return timer;
}
