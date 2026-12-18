import mongoose from 'mongoose';

// Roles, from least to most privileged:
//   viewer  – read-only dashboards
//   analyst – can run diagnostics, start investigations, propose actions
//   admin   – can approve network-changing actions and manage users
export const ROLES = ['viewer', 'analyst', 'admin'];

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 80 },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      match: [/^[^\s@]+@[^\s@]+\.[^\s@]+$/, 'invalid email'],
    },
    // Never store plain passwords – only the bcrypt hash. `select: false`
    // means queries leave it out unless explicitly requested.
    passwordHash: { type: String, required: true, select: false },
    role: { type: String, enum: ROLES, default: 'viewer', index: true },
    active: { type: Boolean, default: true },
    lastLoginAt: { type: Date },
  },
  { timestamps: true },
);

// Shape sent to the frontend (no hash, no internal fields).
userSchema.methods.toPublic = function toPublic() {
  return {
    id: this._id.toString(),
    name: this.name,
    email: this.email,
    role: this.role,
    active: this.active,
    lastLoginAt: this.lastLoginAt,
    createdAt: this.createdAt,
  };
};

export const User = mongoose.model('User', userSchema);
