// All REST routes in one place, so the API surface is easy to review.
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import { optionalAuth, requireAgentKey, requireAuth, requireRole } from '../middleware/auth.js';
import { batchSchema } from '../services/ingestion.js';
import * as monitoring from '../controllers/monitoringController.js';
import { validate } from '../middleware/validate.js';
import { getSystemHealth } from '../services/health.js';
import * as auth from '../controllers/authController.js';
import * as users from '../controllers/userController.js';
import * as auditCtl from '../controllers/auditController.js';

export const api = Router();

// Slows down password guessing: 10 attempts per 15 minutes per IP.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: { message: 'Too many login attempts, try again later' } },
});

// ── Health ──
// Anonymous callers see only up/down per service. Signed-in users also get
// details (latency, versions, interfaces), which reveal facts about this host.
api.get('/health', optionalAuth, async (req, res) => {
  const health = await getSystemHealth();
  const body = req.user
    ? health
    : { ...health, services: health.services.map(({ name, status }) => ({ name, status })) };
  res.status(health.overall === 'healthy' ? 200 : 503).json(body);
});

// ── Auth ──
api.get('/auth/setup-status', auth.setupStatus);
api.post('/auth/setup', loginLimiter, validate({ body: auth.setupSchema }), auth.setup);
api.post('/auth/login', loginLimiter, validate({ body: auth.loginSchema }), auth.login);
api.post('/auth/logout', optionalAuth, auth.logout);
api.get('/auth/me', requireAuth, auth.me);

// ── Users (admin only) ──
api.get('/users', requireAuth, requireRole('admin'), users.listUsers);
api.post('/users', requireAuth, requireRole('admin'), validate({ body: users.createUserSchema }), users.createUser);
api.patch(
  '/users/:id',
  requireAuth,
  requireRole('admin'),
  validate({ params: users.idParamSchema, body: users.updateUserSchema }),
  users.updateUser,
);

// ── Ingestion (agent → backend, authenticated by agent key, not a user session) ──
api.post('/ingest/batch', requireAgentKey, validate({ body: batchSchema }), monitoring.ingest);

// ── Monitoring (any signed-in user) ──
const flowIdParam = z.object({ flowId: z.string().uuid() });
api.get('/monitoring/agents', requireAuth, monitoring.agents);
api.get('/monitoring/summary', requireAuth, validate({ query: monitoring.windowQuery }), monitoring.summary);
api.get('/monitoring/flows', requireAuth, validate({ query: monitoring.flowsQuery }), monitoring.flows);
api.get('/monitoring/flows/:flowId', requireAuth, validate({ params: flowIdParam }), monitoring.flowDetail);
api.get('/monitoring/metrics', requireAuth, validate({ query: monitoring.windowQuery }), monitoring.metrics);
api.get('/monitoring/host-windows', requireAuth, validate({ query: monitoring.hostWindowQuery }), monitoring.hostWindows);

// ── Audit log (admin only, read-only) ──
api.get('/audit', requireAuth, requireRole('admin'), validate({ query: auditCtl.listAuditSchema }), auditCtl.listAudit);
