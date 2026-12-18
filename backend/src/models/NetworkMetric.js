import mongoose from 'mongoose';

// Interface throughput samples. Stored in a MongoDB TIME-SERIES collection,
// which compresses well and makes "last N minutes" queries fast.
const networkMetricSchema = new mongoose.Schema(
  {
    ts: { type: Date, required: true },
    meta: {
      agentId: String,
      iface: String,
      source: { type: String, default: 'system' }, // real OS counters, even in simulation mode
    },
    bytesSentPerSec: Number,
    bytesRecvPerSec: Number,
    packetsSentPerSec: Number,
    packetsRecvPerSec: Number,
    errorsIn: Number,
    errorsOut: Number,
    dropsIn: Number,
    dropsOut: Number,
    linkSpeedMbps: Number,
  },
  {
    versionKey: false,
    timeseries: { timeField: 'ts', metaField: 'meta', granularity: 'seconds' },
    expireAfterSeconds: 30 * 24 * 60 * 60, // 30 days
  },
);

export const NetworkMetric = mongoose.model('NetworkMetric', networkMetricSchema);
