// Authentication (who are you?) and authorization (are you allowed?).
//
// After login the browser holds a JWT in an httpOnly cookie. JavaScript in the
// page cannot read httpOnly cookies, which protects the token from XSS theft.
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { env, isProd } from '../config/env.js';
import { User, ROLES } from '../models/User.js';
import { HttpError } from '../utils/httpError.js';

export const SESSION_COOKIE = 'xn_session';

export function issueSession(res, user) {
  const token = jwt.sign({ sub: user._id.toString(), role: user.role }, env.XENONET_JWT_SECRET, {
    expiresIn: env.XENONET_JWT_EXPIRES_IN,
  });
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'strict',
    secure: isProd,
    maxAge: 8 * 60 * 60 * 1000,
  });
}

export function clearSession(res) {
  res.clearCookie(SESSION_COOKIE, { httpOnly: true, sameSite: 'strict', secure: isProd });
}

// Turns a token into an active user, or null. Shared with Socket.IO auth.
export async function userFromToken(token) {
  if (!token) return null;
  let payload;
  try {
    payload = jwt.verify(token, env.XENONET_JWT_SECRET);
  } catch {
    return null;
  }
  // Re-read the user so a disabled account or changed role takes effect immediately.
  const user = await User.findById(payload.sub);
  if (!user || !user.active) return null;
  return { id: user._id.toString(), email: user.email, name: user.name, role: user.role };
}

export async function requireAuth(req, _res, next) {
  const user = await userFromToken(req.cookies?.[SESSION_COOKIE]);
  if (!user) return next(new HttpError(401, 'Not signed in'));
  req.user = user;
  next();
}

// Like requireAuth, but lets anonymous requests through (req.user stays undefined).
export async function optionalAuth(req, _res, next) {
  req.user = (await userFromToken(req.cookies?.[SESSION_COOKIE])) ?? undefined;
  next();
}

// requireRole('analyst') allows analyst AND admin (roles are ordered).
export const requireRole = (minimum) => (req, _res, next) => {
  if (!req.user) return next(new HttpError(401, 'Not signed in'));
  if (ROLES.indexOf(req.user.role) < ROLES.indexOf(minimum)) {
    return next(new HttpError(403, `Requires role: ${minimum}`));
  }
  next();
};

// Machine-to-machine auth for the monitoring agent (used from Milestone 2).
// timingSafeEqual takes the same time whether the key is almost right or totally
// wrong, so an attacker can't guess it character by character from response times.
export function requireAgentKey(req, _res, next) {
  const given = Buffer.from(req.get('x-xenonet-agent-key') ?? '');
  const expected = Buffer.from(env.XENONET_AGENT_INGEST_KEY);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    return next(new HttpError(401, 'Invalid agent key'));
  }
  next();
}
