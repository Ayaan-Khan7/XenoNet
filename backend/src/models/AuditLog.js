import mongoose from 'mongoose';

// Append-only record of who did what. There is deliberately no route that
// updates or deletes audit entries.
const auditLogSchema = new mongoose.Schema(
  {
    ts: { type: Date, default: Date.now, index: true },
    actor: {
      userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
      email: String,
      role: String,
      kind: { type: String, enum: ['user', 'system', 'agent'], default: 'user' },
    },
    action: { type: String, required: true, index: true }, // e.g. "auth.login", "user.role_changed"
    target: { type: String }, // what was affected, e.g. a user id or incident id
    outcome: { type: String, enum: ['success', 'failure'], default: 'success' },
    details: { type: mongoose.Schema.Types.Mixed }, // small JSON object; never secrets
    ip: String,
  },
  { versionKey: false },
);

// Block accidental modification through Mongoose.
for (const op of ['updateOne', 'updateMany', 'findOneAndUpdate', 'deleteOne', 'deleteMany', 'findOneAndDelete']) {
  auditLogSchema.pre(op, function blockMutation() {
    throw new Error('AuditLog is append-only');
  });
}

export const AuditLog = mongoose.model('AuditLog', auditLogSchema);
