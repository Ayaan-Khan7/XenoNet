// Socket.IO: pushes live updates to signed-in dashboards.
// Only authenticated users may connect (same session cookie as the REST API).
import { Server } from 'socket.io';
import { env } from '../config/env.js';
import { SESSION_COOKIE, userFromToken } from '../middleware/auth.js';
import { getSystemHealth } from '../services/health.js';
import { logger } from '../utils/logger.js';

const HEALTH_INTERVAL_MS = 10_000;
let io;

function readCookie(header = '', name) {
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return undefined;
}

export function initSockets(httpServer) {
  io = new Server(httpServer, {
    cors: { origin: env.XENONET_FRONTEND_ORIGIN, credentials: true },
  });

  io.use(async (socket, next) => {
    const user = await userFromToken(readCookie(socket.handshake.headers.cookie, SESSION_COOKIE)).catch(() => null);
    if (!user) return next(new Error('unauthorized'));
    socket.data.user = user;
    next();
  });

  io.on('connection', async (socket) => {
    logger.debug({ user: socket.data.user.email }, 'socket connected');
    socket.emit('system:health', await getSystemHealth()); // immediate snapshot
  });

  // Periodic health broadcast (only does work if someone is watching).
  setInterval(async () => {
    if (io.engine.clientsCount === 0) return;
    io.emit('system:health', await getSystemHealth());
  }, HEALTH_INTERVAL_MS).unref();

  return io;
}

// Other modules call this to push events, e.g. emit('incident:created', doc).
export function emit(event, payload) {
  io?.emit(event, payload);
}
