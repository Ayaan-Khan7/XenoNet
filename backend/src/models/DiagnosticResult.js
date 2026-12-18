import mongoose from 'mongoose';

// One diagnostic run (ping, traceroute, DNS, HTTP, TCP, interfaces, connectivity).
// Everything here was MEASURED by the agent – this is the evidence the AI
// investigator (Milestone 8) is allowed to cite. It never invents results.
export const DIAGNOSTIC_TESTS = ['ping', 'traceroute', 'dns', 'http', 'tcp', 'interfaces', 'connectivity'];

const diagnosticResultSchema = new mongoose.Schema(
  {
    test: { type: String, enum: DIAGNOSTIC_TESTS, required: true, index: true },
    target: { type: String, maxlength: 300 },
    options: { type: mongoose.Schema.Types.Mixed, default: {} },
    // running → pass | warn | fail | error
    status: { type: String, enum: ['running', 'pass', 'warn', 'fail', 'error'], default: 'running', index: true },
    observed: String, // one-line human summary
    measurements: { type: mongoose.Schema.Types.Mixed }, // structured numbers (RTTs, hops, answers…)
    raw: { type: String, maxlength: 4000 }, // tail of the command output, for transparency
    agentId: String,
    requestedBy: {
      userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
      email: String,
      kind: { type: String, enum: ['user', 'system'], default: 'user' },
    },
    startedAt: { type: Date, default: Date.now, index: true },
    finishedAt: Date,
    durationMs: Number,
  },
  { versionKey: false },
);

diagnosticResultSchema.index({ target: 1, startedAt: -1 });

export const DiagnosticResult = mongoose.model('DiagnosticResult', diagnosticResultSchema);
