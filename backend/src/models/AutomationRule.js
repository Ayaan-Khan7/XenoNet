// Automation rules (Milestone 9): "when an incident matching X opens/escalates, do Y".
// Actions come from a FIXED list. Containment never runs directly from a rule:
// it creates a block REQUEST that an admin must approve.
import mongoose from 'mongoose';

export const TRIGGERS = ['incident_opened', 'incident_escalated'];
export const RULE_ACTIONS = ['add_note', 'assign', 'set_investigating', 'run_diagnostic', 'request_block'];

const ruleSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, maxlength: 100 },
    description: { type: String, maxlength: 500, default: '' },
    enabled: { type: Boolean, default: true },
    trigger: {
      event: { type: String, enum: TRIGGERS, required: true },
      minSeverity: { type: String, enum: ['low', 'medium', 'high', 'critical'], default: 'low' },
      labels: { type: [String], default: [] }, // any of these detection types; empty = any
      sources: { type: [String], default: ['live'] },
    },
    actions: {
      type: [{
        _id: false,
        type: { type: String, enum: RULE_ACTIONS, required: true },
        params: { type: mongoose.Schema.Types.Mixed, default: {} },
      }],
      validate: [(v) => v.length >= 1 && v.length <= 5, '1–5 actions'],
    },
    createdBy: { _id: false, id: mongoose.Schema.Types.ObjectId, name: String, email: String },
    updatedBy: { _id: false, id: mongoose.Schema.Types.ObjectId, name: String, email: String },
    fireCount: { type: Number, default: 0 },
    lastFiredAt: Date,
  },
  { timestamps: true },
);

export const AutomationRule = mongoose.model('AutomationRule', ruleSchema);

// One execution of a rule for one incident and trigger. The unique index makes a
// rule fire at most once per incident and trigger (no loops, no repeats).
const runSchema = new mongoose.Schema(
  {
    ruleId: { type: mongoose.Schema.Types.ObjectId, ref: 'AutomationRule', required: true },
    ruleName: String,
    incidentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Incident', required: true, index: true },
    event: { type: String, enum: TRIGGERS, required: true },
    results: [{ _id: false, type: { type: String }, outcome: { type: String, enum: ['done', 'skipped', 'failed'] }, message: String, refId: String }],
  },
  { timestamps: true },
);
runSchema.index({ ruleId: 1, incidentId: 1, event: 1 }, { unique: true });
runSchema.index({ createdAt: -1 });
export const AutomationRun = mongoose.model('AutomationRun', runSchema);
