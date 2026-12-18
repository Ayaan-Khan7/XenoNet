// Checks every XenoNet component and reports a single status object.
// Used by GET /api/health and pushed to dashboards over Socket.IO.
import mongoose from 'mongoose';
import { env } from '../config/env.js';
import { probe } from './clients/internalHttp.js';

async function mongoStatus() {
  if (mongoose.connection.readyState !== 1) return { name: 'mongodb', status: 'down', error: 'not connected' };
  const started = performance.now();
  try {
    await mongoose.connection.db.admin().ping();
    return { name: 'mongodb', status: 'up', latencyMs: Math.round(performance.now() - started) };
  } catch (err) {
    return { name: 'mongodb', status: 'down', error: err.message };
  }
}

export async function getSystemHealth() {
  const [mongo, aiEngine, agent] = await Promise.all([
    mongoStatus(),
    probe('ai-engine', env.XENONET_AI_ENGINE_URL),
    probe('agent', env.XENONET_AGENT_URL),
  ]);
  const services = [
    { name: 'backend', status: 'up', info: { uptimeSec: Math.round(process.uptime()), node: process.version } },
    mongo,
    aiEngine,
    agent,
  ];
  const overall = services.every((s) => s.status === 'up') ? 'healthy' : 'degraded';
  return { overall, checkedAt: new Date().toISOString(), services };
}
