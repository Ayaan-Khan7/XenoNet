// An Error that carries an HTTP status code. Throw it anywhere in a route and
// the central error handler turns it into a clean JSON response.
export class HttpError extends Error {
  constructor(status, message, details) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

// Wraps an async route handler so rejected promises reach the error handler.
// (Express 5 already does this, but being explicit keeps intent obvious.)
export const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
