// One AI investigation run for an incident: the exact evidence that was sent,
// the grounded report that came back, follow-up questions, and the diagnostics
// an analyst ran from its proposals. Kept as a snapshot: a re-run (e.g. after new
// diagnostics) creates a new investigation, so earlier reports stay reproducible.
import mongoose from 'mongoose';

const person = { _id: false, id: mongoose.Schema.Types.ObjectId, name: String, email: String };

const investigationSchema = new mongoose.Schema(
  {
    incidentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Incident', required: true, index: true },
    source: { type: String, enum: ['live', 'replay', 'simulation'], required: true },
    provider: { type: String, required: true },
    isMock: { type: Boolean, required: true },
    createdBy: person,
    evidence: { type: [mongoose.Schema.Types.Mixed], default: [] },
    report: mongoose.Schema.Types.Mixed,
    validation: mongoose.Schema.Types.Mixed, // { passed, removed, issues[] } from the grounding check
    questions: {
      type: [{
        _id: false,
        question: { type: String, maxlength: 1000 },
        answer: mongoose.Schema.Types.Mixed, // { text, evidence[] }
        validation: mongoose.Schema.Types.Mixed,
        by: person,
        at: Date,
      }],
      default: [],
    },
    diagnosticsRun: {
      type: [{ _id: false, step: Number, diagnosticId: mongoose.Schema.Types.ObjectId, by: person, at: Date }],
      default: [],
    },
  },
  { timestamps: true },
);

investigationSchema.index({ incidentId: 1, createdAt: -1 });

export const MAX_QUESTIONS = 50;
export const Investigation = mongoose.model('Investigation', investigationSchema);
