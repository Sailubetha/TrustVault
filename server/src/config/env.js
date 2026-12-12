const path = require('path');
const dotenv = require('dotenv');

const SERVER_ENV_PATH = path.resolve(__dirname, '../../.env');
const VALID_NODE_ENVS = new Set(['development', 'test', 'production']);
const VALID_SAME_SITE = new Set(['lax', 'strict', 'none']);
const WEAK_SECRET_PATTERNS = new Set([
  'secret',
  'changeme',
  'password',
  'session_secret',
  'replace-with-long-random-hex-secret',
  'your-session-secret',
]);
const MIN_SESSION_SECRET_LENGTH = 32;

/**
 * Loads environment variables from server/.env regardless of process.cwd().
 * Existing process environment variables take precedence (override: false).
 */
const loadEnv = (options = {}) => {
  const envPath = options.path || SERVER_ENV_PATH;
  return dotenv.config({
    path: envPath,
    quiet: options.quiet !== undefined ? options.quiet : true,
  });
};

const isValidHttpUrl = (value) => {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
};

const isValidMongoUri = (value) => {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  return trimmed.startsWith('mongodb://') || trimmed.startsWith('mongodb+srv://');
};

const isStrongSecret = (value) => {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.length < MIN_SESSION_SECRET_LENGTH) return false;
  if (WEAK_SECRET_PATTERNS.has(trimmed.toLowerCase())) return false;
  // Reject trivial repeated single-character strings
  if (new Set(trimmed).size < 8) return false;
  return true;
};

/**
 * Validates required environment configuration without echoing secret values.
 */
const validateEnv = (env = process.env, options = {}) => {
  const {
    requireDatabase = true,
    requireClientUrl = true,
    requireSessionSecret = true,
  } = options;

  const errors = [];

  const nodeEnv = env.NODE_ENV ? String(env.NODE_ENV).trim() : 'development';
  if (!VALID_NODE_ENVS.has(nodeEnv)) {
    errors.push('NODE_ENV must be one of: development, test, production.');
  }

  let port = 5000;
  if (env.PORT !== undefined && String(env.PORT).trim() !== '') {
    const parsedPort = Number(env.PORT);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      errors.push('PORT must be an integer between 1 and 65535.');
    } else {
      port = parsedPort;
    }
  }

  const rawClientUrl = typeof env.CLIENT_URL === 'string' ? env.CLIENT_URL.trim() : '';
  const clientOrigins = rawClientUrl
    ? rawClientUrl
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean)
    : [];

  if (requireClientUrl && clientOrigins.length === 0) {
    errors.push('CLIENT_URL is required.');
  } else if (clientOrigins.some((origin) => !isValidHttpUrl(origin))) {
    errors.push('CLIENT_URL must contain valid http:// or https:// URL(s).');
  }

  const rawMongoUri = typeof env.MONGODB_URI === 'string' ? env.MONGODB_URI.trim() : '';
  if (requireDatabase && !rawMongoUri) {
    errors.push('MONGODB_URI is required.');
  } else if (rawMongoUri && !isValidMongoUri(rawMongoUri)) {
    errors.push(
      'MONGODB_URI must be a valid MongoDB connection string starting with mongodb:// or mongodb+srv:// without whitespace.'
    );
  }

  const rawSessionSecret = typeof env.SESSION_SECRET === 'string' ? env.SESSION_SECRET.trim() : '';
  if (requireSessionSecret && !rawSessionSecret) {
    errors.push('SESSION_SECRET is required.');
  } else if (rawSessionSecret && !isStrongSecret(rawSessionSecret)) {
    errors.push(
      `SESSION_SECRET must be at least ${MIN_SESSION_SECRET_LENGTH} characters with sufficient entropy and not a placeholder.`
    );
  }

  const rawSameSite = env.COOKIE_SAME_SITE
    ? String(env.COOKIE_SAME_SITE).trim().toLowerCase()
    : 'lax';
  if (!VALID_SAME_SITE.has(rawSameSite)) {
    errors.push('COOKIE_SAME_SITE must be one of: lax, strict, none.');
  } else if (rawSameSite === 'none' && nodeEnv !== 'production') {
    errors.push('COOKIE_SAME_SITE=none requires NODE_ENV=production (HTTPS / Secure cookies).');
  }

  if (errors.length > 0) {
    const err = new Error(`Environment configuration error:\n- ${errors.join('\n- ')}`);
    err.code = 'ENV_VALIDATION_ERROR';
    err.details = errors;
    throw err;
  }

  return {
    nodeEnv,
    isProduction: nodeEnv === 'production',
    port,
    clientUrl: clientOrigins.length > 0 ? clientOrigins.join(',') : undefined,
    mongoUri: rawMongoUri || undefined,
    sessionSecret: rawSessionSecret || undefined,
    cookieSameSite: rawSameSite,
  };
};

module.exports = {
  SERVER_ENV_PATH,
  MIN_SESSION_SECRET_LENGTH,
  loadEnv,
  validateEnv,
  isValidHttpUrl,
  isValidMongoUri,
  isStrongSecret,
};
