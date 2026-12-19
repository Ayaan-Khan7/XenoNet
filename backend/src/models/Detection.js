import mongoose from 'mongoose';

// One ML finding: a flow the Random Forest classified as an attack family, or a
// host-window the Isolation Forest found unusual for THIS network.
// A detection is a model output, not a confirmed incident: Milestone 7 correlates
// detections into incidents that people review.
export const SEVERITIES = ['low', 'medium', 'high', 'critical'];

const detectionSchema = new mongoose.Schema(
  {
    kind: { type: String, enum: ['flow', 'host'], required: true },
    model: { type: String, enum: ['flow_rf', 'host_iforest'], required: true },
    modelTrainedAt: String, // identifies the model version that produced it
    refId: { type: String, required: true }, // flowId, or agentId|hostIp|windowStart
    label: { type: String, required: true }, // attack family, or "Anomaly"
    severity: { type: String, enum: SEVERITIES, required: true, index: true },
    confidence: Number, // RF: probability of the predicted class
    probabilities: { type: mongoose.Schema.Types.Mixed },
    score: Number, // iForest anomaly score
    threshold: Number,
    percentile: Number, // iForest: at least as unusual as N% of the baseline
    reasons: [String], // host: isolation_forest and/or beyond_baseline_range
    beyondRange: [{ _id: false, feature: String, value: Number, baselineMax: Number }],
    explanation: [{ _id: false, feature: String, value: Number, typical: Number, deviation: Number }],
    // incident correlation (Milestone 7)
    incidentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Incident', index: true },
    incidentRole: { type: String, enum: ['actor', 'target'] },
    // context
    source: { type: String, enum: ['live', 'replay', 'simulation'], required: true },
    agentId: String,
    srcIp: String,
    dstIp: String,
    dstPort: Number,
    protocol: String,
    hostIp: String,
    windowStart: Date,
    windowEnd: Date,
    observedAt: { type: Date, required: true }, // when the traffic happened
    detectedAt: { type: Date, default: Date.now, expires: 30 * 24 * 60 * 60 },
  },
  { versionKey: false },
);

detectionSchema.index({ model: 1, refId: 1 }, { unique: true }); // never twice for the same flow/window
detectionSchema.index({ detectedAt: -1 });
detectionSchema.index({ srcIp: 1, detectedAt: -1 });
detectionSchema.index({ hostIp: 1, detectedAt: -1 });

export const Detection = mongoose.model('Detection', detectionSchema);
