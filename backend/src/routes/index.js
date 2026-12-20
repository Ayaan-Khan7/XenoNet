// All REST routes in one place, so the API surface is easy to review.
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import { optionalAuth, requireAgentKey, requireAuth, requireRole } from '../middleware/auth.js';
import { batchSchema } from '../services/ingestion.js';
import * as monitoring from '../controllers/monitoringController.js';
import * as devices from '../controllers/devicesController.js';
import * as live from '../controllers/liveController.js';
import * as detections from '../controllers/detectionsController.js';
import * as incidents from '../controllers/incidentsController.js';
import * as investigations from '../controllers/investigationsController.js';
import * as automation from '../controllers/automationController.js';
import * as reports from '../controllers/reportsController.js';
import * as diagnostics from '../controllers/diagnosticsController.js';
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
api.get('/monitoring/timeline', requireAuth, validate({ query: live.rangeQuery }), live.timeline);
api.get('/monitoring/throughput', requireAuth, validate({ query: live.rangeQuery }), live.throughput);
api.get('/monitoring/map', requireAuth, validate({ query: live.mapQuery }), live.map);
api.get('/monitoring/host-windows', requireAuth, validate({ query: monitoring.hostWindowQuery }), monitoring.hostWindows);

// ── Devices ──
// Sweeps send packets to a whole subnet: analysts/admins only, max 3 per 5 minutes.
const sweepLimiter = rateLimit({
  windowMs: 5 * 60 * 1000, limit: 3, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { error: { message: 'Too many sweeps, wait a few minutes' } },
});
api.get('/devices', requireAuth, validate({ query: devices.listQuery }), devices.list);
api.post('/devices/sweep', requireAuth, requireRole('analyst'), sweepLimiter, validate({ body: devices.sweepBody }), devices.sweep);
api.get('/devices/:id', requireAuth, validate({ params: devices.idParam }), devices.detail);
api.patch('/devices/:id', requireAuth, requireRole('analyst'),
  validate({ params: devices.idParam, body: devices.labelBody }), devices.setLabel);

// ── Diagnostics ── (running tests: analysts/admins, 20 per minute)
const diagLimiter = rateLimit({
  windowMs: 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { error: { message: 'Too many diagnostics, slow down' } },
});
api.post('/diagnostics', requireAuth, requireRole('analyst'), diagLimiter, validate({ body: diagnostics.runBody }), diagnostics.run);
api.get('/diagnostics', requireAuth, validate({ query: diagnostics.listQuery }), diagnostics.list);
api.get('/diagnostics/probes', requireAuth, validate({ query: diagnostics.probesQuery }), diagnostics.probes);
api.get('/diagnostics/:id', requireAuth, validate({ params: diagnostics.idParam }), diagnostics.detail);

// ── Threat detection (ML) ──
api.get('/detections', requireAuth, validate({ query: detections.listQuery }), detections.list);
api.get('/detections/summary', requireAuth, validate({ query: detections.listQuery }), detections.summary);
api.get('/detections/:id', requireAuth, validate({ params: detections.idParam }), detections.detail);
api.get('/ml/status', requireAuth, detections.mlStatus);
api.post('/ml/baseline', requireAuth, requireRole('admin'), validate({ body: detections.baselineBody }), detections.trainBaseline);

// ── Incidents (Milestone 7): everyone signed in can read; analysts/admins act ──
api.get('/incidents', requireAuth, validate({ query: incidents.listQuery }), incidents.list);
api.get('/incidents/summary', requireAuth, incidents.summary);
api.get('/incidents/assignable-users', requireAuth, requireRole('analyst'), incidents.assignable);
api.get('/incidents/:id', requireAuth, validate({ params: incidents.idParam }), incidents.detail);
api.patch('/incidents/:id', requireAuth, requireRole('analyst'), validate({ params: incidents.idParam, body: incidents.updateBody }), incidents.update);
api.post('/incidents/:id/notes', requireAuth, requireRole('analyst'), validate({ params: incidents.idParam, body: incidents.noteBody }), incidents.addNote);
api.post('/incidents/:id/merge', requireAuth, requireRole('analyst'), validate({ params: incidents.idParam, body: incidents.mergeBody }), incidents.merge);

// AI investigation (Milestone 8)
api.get('/llm/status', requireAuth, investigations.llmStatus);
api.get('/incidents/:id/investigations', requireAuth, validate({ params: investigations.idParam }), investigations.listForIncident);
api.post('/incidents/:id/investigations', requireAuth, requireRole('analyst'), validate({ params: investigations.idParam }), investigations.create);
api.get('/investigations', requireAuth, validate({ query: investigations.recentQuery }), investigations.listRecent);
api.get('/investigations/:id', requireAuth, validate({ params: investigations.idParam }), investigations.detail);
api.post('/investigations/:id/questions', requireAuth, requireRole('analyst'), validate({ params: investigations.idParam, body: investigations.questionBody }), investigations.ask);
api.post('/investigations/:id/steps/:step/run', requireAuth, requireRole('analyst'), diagLimiter, validate({ params: investigations.stepParams }), investigations.runStep);

// Automation and containment (Milestone 9)
api.get('/automation/status', requireAuth, automation.status);
api.get('/automation/rules', requireAuth, automation.listRules);
api.post('/automation/rules', requireAuth, requireRole('admin'), validate({ body: automation.ruleBody }), automation.createRule);
api.put('/automation/rules/:id', requireAuth, requireRole('admin'), validate({ params: automation.idParam, body: automation.ruleBody }), automation.updateRule);
api.delete('/automation/rules/:id', requireAuth, requireRole('admin'), validate({ params: automation.idParam }), automation.deleteRule);
api.get('/automation/runs', requireAuth, validate({ query: automation.runsQuery }), automation.listRuns);
api.get('/actions', requireAuth, validate({ query: automation.actionsQuery }), automation.listActions);
api.get('/actions/:id', requireAuth, validate({ params: automation.idParam }), automation.actionDetail);
api.post('/incidents/:id/actions', requireAuth, requireRole('analyst'), validate({ params: automation.idParam, body: automation.requestBody }), automation.requestAction);
api.post('/actions/:id/approve', requireAuth, requireRole('admin'), validate({ params: automation.idParam, body: automation.noteBody }), automation.approveAction);
api.post('/actions/:id/reject', requireAuth, requireRole('admin'), validate({ params: automation.idParam, body: automation.requiredNoteBody }), automation.rejectAction);
api.post('/actions/:id/rollback', requireAuth, requireRole('analyst'), validate({ params: automation.idParam, body: automation.requiredNoteBody }), automation.rollbackAction);

// Reports (Milestone 10)
api.get('/reports/summary', requireAuth, validate({ query: reports.summaryQuery }), reports.summary);
api.get('/reports/incidents/:id', requireAuth, validate({ params: reports.incidentParams, query: reports.formatQuery }), reports.incident);

// ── Audit log (admin only, read-only) ──
api.get('/audit', requireAuth, requireRole('admin'), validate({ query: auditCtl.listAuditSchema }), auditCtl.listAudit);
