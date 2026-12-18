// MongoDB connection. If MongoDB is down at startup we keep retrying instead
// of crashing, so /api/health can report "mongo: down" to the dashboard.
import mongoose from 'mongoose';
import { env } from './env.js';
import { logger } from '../utils/logger.js';

const RETRY_MS = 5000;

export async function connectDatabase() {
  mongoose.set('strictQuery', true);

  mongoose.connection.on('connected', () => logger.info('MongoDB connected'));
  mongoose.connection.on('disconnected', () => logger.warn('MongoDB disconnected'));
  mongoose.connection.on('error', (err) => logger.error({ err: err.message }, 'MongoDB error'));

  for (;;) {
    try {
      await mongoose.connect(env.XENONET_MONGO_URI, { serverSelectionTimeoutMS: 3000 });
      return;
    } catch (err) {
      logger.warn({ err: err.message }, `MongoDB not reachable, retrying in ${RETRY_MS / 1000}s`);
      await new Promise((r) => setTimeout(r, RETRY_MS));
    }
  }
}

export const isDatabaseUp = () => mongoose.connection.readyState === 1;
