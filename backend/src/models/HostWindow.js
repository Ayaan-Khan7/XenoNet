import mongoose from 'mongoose';

// Per-host behaviour summary for one time window (default 60 s).
// These are the training/inference rows for the Isolation Forest (Milestone 5).
const hostWindowSchema = new mongoose.Schema(
  {
    agentId: { type: String, required: true },
    hostIp: { type: String, required: true },
    source: { type: String, enum: ['live', 'replay', 'simulation'], required: true },
    windowStart: { type: Date, required: true },
    windowEnd: { type: Date, required: true },
    partial: { type: Boolean, default: false }, // not observed for the full window: excluded from ML
    features: { type: Map, of: Number },
    ingestedAt: { type: Date, default: Date.now, expires: 30 * 24 * 60 * 60 },
  },
  { versionKey: false },
);

hostWindowSchema.index({ hostIp: 1, windowStart: -1 });
hostWindowSchema.index({ agentId: 1, hostIp: 1, windowStart: 1 }, { unique: true }); // no duplicates on retry

export const HostWindow = mongoose.model('HostWindow', hostWindowSchema);
