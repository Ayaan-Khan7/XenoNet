import mongoose from 'mongoose';

// One finished network flow reported by the agent (metadata only, never payload).
// Raw flows are kept for 7 days; long-term history lives in incidents/aggregates.
export const FLOW_RETENTION_SECONDS = 7 * 24 * 60 * 60;

const networkEventSchema = new mongoose.Schema(
  {
    flowId: { type: String, required: true, unique: true }, // from the agent: makes retries idempotent
    agentId: { type: String, required: true },
    source: { type: String, enum: ['live', 'replay', 'simulation'], required: true, index: true },
    startTs: { type: Date, required: true },
    endTs: { type: Date, required: true, index: true },
    srcIp: { type: String, required: true },
    srcPort: { type: Number, min: 0, max: 65535 },
    dstIp: { type: String, required: true },
    dstPort: { type: Number, min: 0, max: 65535 },
    protocol: { type: String, enum: ['TCP', 'UDP', 'ICMP', 'OTHER'], required: true },
    protoNum: Number,
    endReason: { type: String, enum: ['fin', 'rst', 'idle_timeout', 'active_timeout', 'shutdown', 'end_of_capture'] },
    tcpState: { type: String, enum: ['established', 'closed', 'rejected', 'no_response', 'reset', 'partial', null] },
    fwdPackets: Number,
    bwdPackets: Number,
    fwdBytes: Number,
    bwdBytes: Number,
    features: { type: Map, of: Number }, // ML feature vector, names from shared/feature_spec.json
    // TTL is based on when WE received it, so replayed old captures aren't deleted instantly.
    ingestedAt: { type: Date, default: Date.now, expires: FLOW_RETENTION_SECONDS },
  },
  { versionKey: false },
);

networkEventSchema.index({ srcIp: 1, endTs: -1 });
networkEventSchema.index({ dstIp: 1, endTs: -1 });
networkEventSchema.index({ dstPort: 1, endTs: -1 });

export const NetworkEvent = mongoose.model('NetworkEvent', networkEventSchema);
