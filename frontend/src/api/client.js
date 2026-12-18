// Tiny wrapper around fetch for the XenoNet REST API.
// - always sends the session cookie
// - turns error responses into ApiError with the server's message/details
// - tells the app when the session has expired (401)

export class ApiError extends Error {
  constructor(status, message, details) {
    super(message);
    this.status = status;
    this.details = details;
  }
  // "password: at least 10 characters" style text for forms
  get fieldMessages() {
    return (this.details || []).map((d) => (d.field ? `${d.field}: ${d.message}` : d.message));
  }
}

export const SESSION_EXPIRED_EVENT = 'xenonet:session-expired';

export async function api(path, { method = 'GET', body, signal } = {}) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      method,
      credentials: 'same-origin',
      headers: body ? { 'content-type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal,
    });
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    throw new ApiError(0, 'Cannot reach the XenoNet backend. Is it running?');
  }

  const data = await res.json().catch(() => ({}));
  // /health answers 503 with a valid body when something is degraded.
  if (res.ok || (path === '/health' && res.status === 503)) return data;

  if (res.status === 401 && !path.startsWith('/auth/')) {
    window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
  }
  throw new ApiError(res.status, data?.error?.message || `Request failed (${res.status})`, data?.error?.details);
}
