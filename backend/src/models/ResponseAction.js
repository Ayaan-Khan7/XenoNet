// A containment action (Milestone 9): block ONE lab address for a limited time.
// Life cycle:
//   pending_approval → (admin approves) → active → expired | rolled_back
//                    → rejected | cancelled (not approved in time, or withdrawn)
//   approval → failed (the agent refused or could not apply it)
// Simulated incidents produce "simulated" actions: the whole workflow runs,
// but nothing is sent to the agent and no firewall rule exists.
import mongoose from 'mongoose';

export const ACTION_STATUSES = ['pending_approval', 'active', 'expired', 'rolled_back', 'rejected', 'cancelled', 'failed'];
export const OPEN_ACTION_STATUSES = ['pending_approval', 'active'];

const person = { _id: false, kind: { type: String, enum: ['user', 'system'] }, id: mongoose.Schema.Types.ObjectId, name: String, email: String };

const responseActionSchema = new mongoose.Schema(
  {
    type: { type: String, enum: ['block_ip'], required: true },
    target: { type: String, required: true }, // IPv4 address
    durationMinutes: { type: Number, required: true, min: 1 },
    reason: { type: String, maxlength: 1000, required: true },
    simulated: { type: Boolean, required: true },
    source: { type: String, enum: ['live', 'replay', 'simulation'], required: true },
    incidentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Incident', index: true },
    ruleId: { type: mongoose.Schema.Types.ObjectId, ref: 'AutomationRule' },
    status: { type: String, enum: ACTION_STATUSES, default: 'pending_approval', index: true },
    requestedBy: person,
    approvalDeadline: Date,
    decidedBy: person,
    decidedAt: Date,
    decisionNote: { type: String, maxlength: 1000 },
    appliedAt: Date,
    expiresAt: { type: Date, index: true },
    endedAt: Date,
    endedBy: person,
    error: { type: String, maxlength: 1000 },
    removalError: { type: String, maxlength: 1000 }, // last failed attempt to lift an active block (retried)
    history: { type: [{ _id: false, at: Date, status: String, by: person, message: String }], default: [] },
  },
  { timestamps: true },
);

responseActionSchema.index({ status: 1, expiresAt: 1 });
export const ResponseAction = mongoose.model('ResponseAction', responseActionSchema);
