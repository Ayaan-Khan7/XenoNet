// Central error handling: every error becomes a consistent JSON shape
// { error: { message, details? } } and internals are never leaked to clients.
import mongoose from 'mongoose';
import { HttpError } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';

export function notFound(req, _res, next) {
  next(new HttpError(404, `Route not found: ${req.method} ${req.originalUrl}`));
}

// Express recognises error handlers by their 4 arguments.
// eslint-disable-next-line no-unused-vars
export function errorHandler(err, req, res, _next) {
  let status = err.status || 500;
  let message = err.message || 'Internal server error';
  let details = err.details;

  if (err instanceof mongoose.Error.ValidationError) {
    status = 400;
    message = 'Validation failed';
    details = Object.values(err.errors).map((e) => ({ field: e.path, message: e.message }));
  } else if (err?.code === 11000) {
    status = 409;
    message = 'Already exists';
    details = Object.keys(err.keyValue || {}).map((field) => ({ field, message: 'must be unique' }));
  } else if (err instanceof mongoose.Error && /buffering timed out|ECONNREFUSED/.test(err.message)) {
    status = 503;
    message = 'Database unavailable';
  } else if (err.type === 'entity.parse.failed') {
    status = 400;
    message = 'Malformed JSON body';
  }

  if (status >= 500) {
    logger.error({ err: err.message, stack: err.stack, path: req.originalUrl }, 'Request failed');
    if (!(err instanceof HttpError) && status === 500) message = 'Internal server error';
  }

  res.status(status).json({ error: { message, ...(details ? { details } : {}) } });
}
