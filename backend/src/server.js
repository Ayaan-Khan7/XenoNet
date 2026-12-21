// Entry point: start HTTP + Socket.IO, connect to MongoDB, shut down cleanly.
import http from 'node:http';
import mongoose from 'mongoose';
import { env } from './config/env.js';
import { connectDatabase } from './config/db.js';
import { createApp } from './app.js';
import { initSockets } from './sockets/index.js';
import { logger } from './utils/logger.js';
import { startDeviceStatusJob } from './services/devices.js';
import { startContainmentJob } from './services/responseActions.js';

const app = createApp();
const server = http.createServer(app);
initSockets(server);

server.listen(env.XENONET_BACKEND_PORT, env.XENONET_BACKEND_HOST, () => {
  logger.info(`XenoNet backend listening on http://${env.XENONET_BACKEND_HOST}:${env.XENONET_BACKEND_PORT}`
    + (env.NODE_ENV === 'production' ? ' (production)' : ''));
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    logger.fatal(`Port ${env.XENONET_BACKEND_PORT} is already in use. Stop the other process or change XENONET_BACKEND_PORT.`);
  } else {
    logger.fatal({ err: err.message }, 'HTTP server error');
  }
  process.exit(1);
});

// Not awaited on purpose: the API starts even if MongoDB is still down,
// so the health endpoint can tell you what is wrong.
connectDatabase();
startDeviceStatusJob(); // marks devices offline when not seen for 5 minutes
startContainmentJob(); // expires blocks, cancels unapproved requests, reconciles with the agent

async function shutdown(signal) {
  logger.info(`${signal} received, shutting down`);
  server.close();
  await mongoose.disconnect().catch(() => {});
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
