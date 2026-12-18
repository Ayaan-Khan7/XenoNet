import { z } from 'zod';
import mongoose from 'mongoose';
import { User, ROLES } from '../models/User.js';
import { audit } from '../services/audit.js';
import { HttpError } from '../utils/httpError.js';
import { hashPassword, passwordSchema } from './authController.js';

export const createUserSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().toLowerCase().email(),
  password: passwordSchema,
  role: z.enum(ROLES),
});

export const updateUserSchema = z
  .object({ role: z.enum(ROLES).optional(), active: z.boolean().optional() })
  .refine((v) => v.role !== undefined || v.active !== undefined, 'nothing to update');

export const idParamSchema = z.object({
  id: z.string().refine((v) => mongoose.isValidObjectId(v), 'invalid id'),
});

// GET /api/users
export async function listUsers(_req, res) {
  const users = await User.find().sort({ createdAt: 1 });
  res.json({ users: users.map((u) => u.toPublic()) });
}

// POST /api/users
export async function createUser(req, res) {
  const { name, email, password, role } = req.valid.body;
  const user = await User.create({ name, email, role, passwordHash: await hashPassword(password) });
  await audit(req, 'user.created', { target: user._id.toString(), details: { email, role } });
  res.status(201).json({ user: user.toPublic() });
}

// PATCH /api/users/:id   { role?, active? }
export async function updateUser(req, res) {
  const { id } = req.valid.params;
  const changes = req.valid.body;

  // Prevent an admin from locking themselves (and possibly everyone) out.
  if (id === req.user.id) throw new HttpError(400, 'You cannot change your own role or status');

  const user = await User.findById(id);
  if (!user) throw new HttpError(404, 'User not found');

  const before = { role: user.role, active: user.active };
  Object.assign(user, changes);

  // Always keep at least one active admin.
  if (before.role === 'admin' && (user.role !== 'admin' || !user.active)) {
    const otherAdmins = await User.countDocuments({ _id: { $ne: user._id }, role: 'admin', active: true });
    if (otherAdmins === 0) throw new HttpError(400, 'Cannot remove the last active admin');
  }

  await user.save();
  await audit(req, 'user.updated', {
    target: user._id.toString(),
    details: { email: user.email, before, after: { role: user.role, active: user.active } },
  });
  res.json({ user: user.toPublic() });
}
