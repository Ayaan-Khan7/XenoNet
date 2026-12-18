import mongoose from 'mongoose';

// Periodic latency / packet-loss measurement (agent pings gateway + internet).
// Time-series collection, kept 30 days. Feeds availability/latency/loss metrics.
const probeSampleSchema = new mongoose.Schema(
  {
    ts: { type: Date, required: true },
    meta: { agentId: String, target: String, targetKind: { type: String, enum: ['gateway', 'internet'] } },
    reachable: Boolean,
    lossPercent: Number,
    rttAvgMs: Number,
    rttMinMs: Number,
    rttMaxMs: Number,
    jitterMs: Number,
  },
  {
    versionKey: false,
    timeseries: { timeField: 'ts', metaField: 'meta', granularity: 'minutes' },
    expireAfterSeconds: 30 * 24 * 60 * 60,
  },
);

export const ProbeSample = mongoose.model('ProbeSample', probeSampleSchema);
