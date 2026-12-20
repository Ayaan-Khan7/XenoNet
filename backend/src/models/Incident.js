import mongoose from 'mongoose';
import { SEVERITIES } from './Detection.js';

// An incident groups related detections about ONE acting host ("primaryIp"),
// so a port scan becomes one incident with hundreds of detections instead of
// hundreds of alerts. Incidents are kept long-term; detections expire after 30 days,
// so the counters below are the lasting record.
export const STATUSES = ['open', 'investigating', 'contained', 'resolved', 'false_positive', 'merged'];
export const ACTIVE_STATUSES = ['open', 'investigating', 'contained'];
export const MAX_TARGETS = 100;
export const MAX_PORTS = 1024;
export const MAX_EVENTS = 500;

const eventSchema = new mongoose.Schema(
  {
    at: { type: Date, default: Date.now },
    type: {
      type: String,
      enum: ['created', 'detections_added', 'severity_changed', 'status_changed', 'assigned', 'note', 'merged', 'title_changed', 'investigation', 'automation', 'containment'],
      required: true,
    },
    actor: { kind: { type: String, enum: ['system', 'user'], default: 'system' }, name: String, email: String },
    message: { type: String, maxlength: 4000 },
    details: mongoose.Schema.Types.Mixed,
  },
  { _id: false },
);

const incidentSchema = new mongoose.Schema(
  {
    number: { type: Number, required: true, unique: true },
    title: { type: String, required: true, maxlength: 200 },
    status: { type: String, enum: STATUSES, default: 'open', index: true },
    severity: { type: String, enum: SEVERITIES, required: true, index: true },
    severityRank: { type: Number, default: 0, index: true }, // 0 low … 3 critical, for sorting
    severityBase: { type: String, enum: SEVERITIES }, // highest detection severity
    severityReasons: [String], // why the severity is what it is (escalation rules)
    severityOverride: {
      level: { type: String, enum: SEVERITIES },
      reason: String,
      by: String,
      at: Date,
    },

    source: { type: String, enum: ['live', 'replay', 'simulation'], required: true },
    primaryIp: { type: String, required: true },

    detectionCount: { type: Number, default: 0 },
    countsByLabel: { type: Map, of: Number, default: {} },
    labelFirstSeen: { type: Map, of: Date, default: {} },
    countsBySeverity: {
      critical: { type: Number, default: 0 }, high: { type: Number, default: 0 },
      medium: { type: Number, default: 0 }, low: { type: Number, default: 0 },
    },
    kinds: { // which evidence: flow classifier, host baseline on the actor, host baseline on a target
      flow: { type: Number, default: 0 }, hostActor: { type: Number, default: 0 }, hostTarget: { type: Number, default: 0 },
    },
    // detections: detections against this host; flows: flows the actor sent it during flagged windows
    targets: [{ _id: false, ip: String, detections: { type: Number, default: 0 }, flows: { type: Number, default: 0 }, firstSeen: Date }],
    otherTargetDetections: { type: Number, default: 0 }, // beyond MAX_TARGETS
    ports: [Number],
    portsTruncated: { type: Boolean, default: false },
    firstSeen: { type: Date, required: true },
    lastSeen: { type: Date, required: true, index: true },

    assignedTo: { id: String, name: String, email: String },
    resolution: { note: String, by: String, at: Date },
    suppressUntil: Date, // false positive: keep absorbing the same activity quietly until then
    mergedInto: { type: mongoose.Schema.Types.ObjectId, ref: 'Incident' },
    relatedIncident: { type: mongoose.Schema.Types.ObjectId, ref: 'Incident' }, // earlier incident, same host

    events: [eventSchema],
  },
  { timestamps: true },
);

incidentSchema.index({ source: 1, primaryIp: 1, status: 1, lastSeen: -1 });
incidentSchema.index({ 'targets.ip': 1, status: 1 });

export const Incident = mongoose.model('Incident', incidentSchema);
export const incidentRef = (n) => `INC-${String(n).padStart(4, '0')}`;
