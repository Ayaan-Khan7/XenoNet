// Builds the Express application (no network listening here, which makes it
// easy to test). server.js imports this and starts the HTTP server.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { env } from './config/env.js';
import { api } from './routes/index.js';
import { notFound, errorHandler } from './middleware/errorHandler.js';
import { logger } from './utils/logger.js';

export const FRONTEND_DIST = env.XENONET_FRONTEND_DIST
  ? path.resolve(env.XENONET_FRONTEND_DIST)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../frontend/dist');

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', 'loopback');

  app.use(helmet({
    contentSecurityPolicy: {
      // Served over plain HTTP on localhost: upgrading requests to HTTPS would break the site.
      directives: { upgradeInsecureRequests: null },
    },
  })); // sensible security headers
  app.use(cors({ origin: env.XENONET_FRONTEND_ORIGIN, credentials: true }));
  // Agent batches (up to 1000 flows with feature vectors) are larger than normal requests.
  app.use('/api/ingest', express.json({ limit: '10mb' }));
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());

  app.use('/api', api);

  // Production: the backend also serves the built website, so there is one address.
  if (env.XENONET_SERVE_FRONTEND && fs.existsSync(path.join(FRONTEND_DIST, 'index.html'))) {
    app.use(express.static(FRONTEND_DIST, {
      index: false,
      setHeaders: (res, file) => {
        // Vite fingerprints files in assets/, so they can be cached for a long time.
        res.setHeader('Cache-Control', file.includes(`${path.sep}assets${path.sep}`) ? 'public, max-age=31536000, immutable' : 'no-cache');
      },
    }));
    // Page routes (/incidents/123 …) are handled by the React app.
    app.get(/^\/(?!api\/|api$|socket\.io\/).*/, (req, res) => {
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(FRONTEND_DIST, 'index.html'));
    });
    logger.debug({ dir: FRONTEND_DIST }, 'serving the built website');
  }

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
