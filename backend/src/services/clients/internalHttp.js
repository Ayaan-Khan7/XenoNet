// Small HTTP client for talking to the Python services (ai-engine, agent).
// Every call has a timeout so a hung service can never hang the backend.
import { env } from '../../config/env.js';

export async function internalRequest(baseUrl, path, { method = 'GET', body, timeoutMs = 3000 } = {}) {
  const started = performance.now();
  const res = await fetch(new URL(path, baseUrl), {
    method,
    headers: {
      'content-type': 'application/json',
      'x-xenonet-internal-token': env.XENONET_INTERNAL_TOKEN,
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const latencyMs = Math.round(performance.now() - started);
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const err = new Error(data?.detail || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return { data, latencyMs };
}

// Probes a service's /health endpoint and never throws.
export async function probe(name, baseUrl) {
  try {
    const { data, latencyMs } = await internalRequest(baseUrl, '/health');
    // A service can be running but unable to do its job (e.g. capture failed).
    const status = data?.status === 'degraded' ? 'degraded' : 'up';
    return { name, status, latencyMs, info: data };
  } catch (err) {
    const reason = err.name === 'TimeoutError' ? 'timeout' : err.cause?.code || err.message;
    return { name, status: 'down', error: reason };
  }
}
