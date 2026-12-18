// Builds the Express application (no network listening here, which makes it
// easy to test). server.js imports this and starts the HTTP server.
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { env } from './config/env.js';
import { api } from './routes/index.js';
import { notFound, errorHandler } from './middleware/errorHandler.js';

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', 'loopback');

  app.use(helmet()); // sensible security headers
  app.use(cors({ origin: env.XENONET_FRONTEND_ORIGIN, credentials: true }));
  app.use(express.json({ limit: '2mb' })); // agent batches are small JSON
  app.use(cookieParser());

  app.use('/api', api);

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
