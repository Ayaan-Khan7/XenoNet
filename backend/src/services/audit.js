// One helper for writing audit entries. Failing to write an audit entry is
// logged but never crashes the request that triggered it.
import { AuditLog } from '../models/AuditLog.js';
import { logger } from '../utils/logger.js';

export async function audit(req, action, { target, outcome = 'success', details, actor } = {}) {
  try {
    const user = req?.user;
    await AuditLog.create({
      action,
      target,
      outcome,
      details,
      ip: req?.ip,
      actor: actor ?? (user ? { userId: user.id, email: user.email, role: user.role, kind: 'user' } : { kind: 'system' }),
    });
  } catch (err) {
    logger.error({ err: err.message, action }, 'Failed to write audit log');
  }
}
