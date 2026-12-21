import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { User } from '../models/User.js';
import { issueSession, clearSession } from '../middleware/auth.js';
import { audit } from '../services/audit.js';
import { HttpError } from '../utils/httpError.js';

const BCRYPT_ROUNDS = 12;
// Used when the email doesn't exist, so a failed login takes the same time
// either way and attackers can't tell which emails are registered.
const DUMMY_HASH = bcrypt.hashSync('xenonet-dummy-password', BCRYPT_ROUNDS);

export const passwordSchema = z
  .string()
  .min(10, 'at least 10 characters')
  .max(128)
  .regex(/[A-Za-z]/, 'must contain a letter')
  .regex(/[0-9]/, 'must contain a number');

export const setupSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().toLowerCase().email(),
  password: passwordSchema,
});

export const loginSchema = z.object({
  email: z.string().trim().toLowerCase().email(),
  password: z.string().min(1).max(128),
});

export const hashPassword = (pw) => bcrypt.hash(pw, BCRYPT_ROUNDS);

// The first admin can only be created from this PC itself: a direct loopback connection
// with no proxy headers. Through a tunnel (Cloudflare, Tailscale) or any reverse proxy the
// connection is also loopback, but the proxy adds these headers, so setup is refused there.
const PROXY_HEADERS = ['x-forwarded-for', 'x-forwarded-host', 'x-real-ip', 'forwarded', 'cf-connecting-ip', 'cf-ray', 'via'];
export function isDirectLocal(req) {
  const addr = req.socket?.remoteAddress ?? '';
  const loopback = addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
  return loopback && !PROXY_HEADERS.some((h) => req.headers[h] !== undefined);
}

// GET /api/auth/setup-status – does the system still need its first admin?
export async function setupStatus(req, res) {
  const count = await User.estimatedDocumentCount();
  res.json({ needsSetup: count === 0, setupAllowedHere: isDirectLocal(req) });
}

// POST /api/auth/setup – create the very first admin. Disabled once any user exists.
export async function setup(req, res) {
  if (!isDirectLocal(req)) {
    throw new HttpError(403, 'The first admin account can only be created on the XenoNet PC itself (http://localhost:5000)');
  }
  if ((await User.countDocuments()) > 0) throw new HttpError(403, 'Setup already completed');
  const { name, email, password } = req.valid.body;
  const user = await User.create({ name, email, passwordHash: await hashPassword(password), role: 'admin' });
  req.user = { id: user._id.toString(), email: user.email, role: user.role };
  await audit(req, 'auth.setup_admin_created', { target: user._id.toString() });
  issueSession(res, user);
  res.status(201).json({ user: user.toPublic() });
}

// POST /api/auth/login
export async function login(req, res) {
  const { email, password } = req.valid.body;
  const user = await User.findOne({ email }).select('+passwordHash');
  const ok = await bcrypt.compare(password, user?.passwordHash ?? DUMMY_HASH);

  if (!user || !ok || !user.active) {
    await audit(req, 'auth.login', {
      outcome: 'failure',
      details: { email, reason: !user ? 'unknown_email' : !ok ? 'bad_password' : 'disabled' },
      actor: { kind: 'user', email },
    });
    throw new HttpError(401, 'Invalid email or password');
  }

  user.lastLoginAt = new Date();
  await user.save();
  req.user = { id: user._id.toString(), email: user.email, role: user.role };
  await audit(req, 'auth.login', { target: user._id.toString() });
  issueSession(res, user);
  res.json({ user: user.toPublic() });
}

// POST /api/auth/logout
export async function logout(req, res) {
  if (req.user) await audit(req, 'auth.logout', { target: req.user.id });
  clearSession(res);
  res.json({ ok: true });
}

// GET /api/auth/me
export async function me(req, res) {
  const user = await User.findById(req.user.id);
  res.json({ user: user.toPublic() });
}
