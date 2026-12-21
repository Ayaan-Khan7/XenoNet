// Reads and validates environment variables ONCE at startup.
// If something is missing or malformed the server refuses to start with a
// clear message, instead of failing mysteriously later.
import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  XENONET_BACKEND_PORT: z.coerce.number().int().min(1).max(65535).default(5000),
  // Only this PC by default: XenoNet controls a firewall, so it is never exposed to the
  // network by accident. Use a tunnel (see README) for remote access, or set 0.0.0.0 knowingly.
  XENONET_BACKEND_HOST: z.string().min(1).default('127.0.0.1'),
  // Serve the built website (frontend/dist) from the backend when it exists.
  XENONET_SERVE_FRONTEND: z.enum(['true', 'false']).default('true').transform((v) => v === 'true'),
  XENONET_FRONTEND_DIST: z.string().optional(), // default: frontend/dist in this repository
  XENONET_MONGO_URI: z.string().startsWith('mongodb', 'must be a mongodb:// or mongodb+srv:// URI'),
  XENONET_JWT_SECRET: z.string().min(32, 'must be at least 32 characters (run scripts/setup-env.ps1)'),
  XENONET_JWT_EXPIRES_IN: z.string().default('8h'),
  XENONET_FRONTEND_ORIGIN: z.string().url().default('http://localhost:5173'),
  XENONET_AI_ENGINE_URL: z.string().url().default('http://127.0.0.1:8000'),
  XENONET_AGENT_URL: z.string().url().default('http://127.0.0.1:8100'),
  XENONET_INTERNAL_TOKEN: z.string().min(16),
  XENONET_AGENT_INGEST_KEY: z.string().min(16),
  // Flow classifications below this confidence are not stored as detections.
  XENONET_DETECTION_MIN_CONFIDENCE: z.coerce.number().min(0.5).max(1).default(0.7),
  XENONET_DETECTION_ENABLED: z.enum(['true', 'false']).default('true').transform((v) => v === 'true'),
  // New detections join an active incident about the same host if it was last active within this window.
  XENONET_INCIDENT_WINDOW_MINUTES: z.coerce.number().int().min(5).max(24 * 60).default(60),
  // Containment (Milestone 9): only addresses in these networks (each ≤ /24) can ever be blocked.
  XENONET_LAB_CIDRS: z.string().default('192.168.56.0/24'),
  XENONET_MAX_BLOCK_MINUTES: z.coerce.number().int().min(5).max(24 * 60).default(240),
  // A block request nobody approves within this time is cancelled.
  XENONET_APPROVAL_TIMEOUT_MINUTES: z.coerce.number().int().min(5).max(24 * 60).default(60),
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  console.error('\n[config] Invalid or missing environment variables:');
  for (const issue of parsed.error.issues) {
    console.error(`  - ${issue.path.join('.')}: ${issue.message}`);
  }
  console.error('\nCreate the .env file with:  powershell -File scripts/setup-env.ps1\n');
  process.exit(1);
}

export const env = parsed.data;

// Production refuses the placeholder secrets from .env.example and mixed-up secrets.
// (Development and tests stay permissive so they work out of the box.)
if (env.NODE_ENV === 'production') {
  const problems = productionProblems(env);
  if (problems.length) {
    console.error('\n[config] Refusing to start in production:');
    for (const p of problems) console.error(`  - ${p}`);
    console.error('\nGenerate fresh secrets with:  powershell -File scripts/setup-env.ps1\n');
    process.exit(1);
  }
}

export function productionProblems(e) {
  const secrets = {
    XENONET_JWT_SECRET: e.XENONET_JWT_SECRET,
    XENONET_INTERNAL_TOKEN: e.XENONET_INTERNAL_TOKEN,
    XENONET_AGENT_INGEST_KEY: e.XENONET_AGENT_INGEST_KEY,
  };
  const problems = [];
  for (const [name, value] of Object.entries(secrets)) {
    if (/change-?me|example|placeholder|secret$|password/i.test(value)) problems.push(`${name} is a placeholder value`);
    else if (value.length < 32) problems.push(`${name} must be at least 32 characters in production`);
    else if (new Set(value).size < 10) problems.push(`${name} is not random enough`);
  }
  const values = Object.values(secrets);
  if (new Set(values).size !== values.length) problems.push('the JWT secret, internal token and ingest key must all be different');
  return problems;
}
export const isProd = env.NODE_ENV === 'production';
