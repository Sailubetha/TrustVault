const crypto = require('crypto');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const DEFAULT_CSRF_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours (matches session TTL)

const generateCsrfToken = () => crypto.randomBytes(32).toString('hex');

const isSessionTokenValid = (session, now = Date.now()) => {
  if (!session || typeof session.csrfToken !== 'string' || !session.csrfToken) {
    return false;
  }
  if (typeof session.csrfTokenExpiresAt !== 'number') {
    return false;
  }
  return now <= session.csrfTokenExpiresAt;
};

const ensureCsrfToken = (req, ttlMs = DEFAULT_CSRF_TTL_MS) => {
  if (!req.session) {
    const err = new Error('Session is required for CSRF protection');
    err.statusCode = 500;
    throw err;
  }

  const now = Date.now();
  if (!isSessionTokenValid(req.session, now)) {
    req.session.csrfToken = generateCsrfToken();
    req.session.csrfTokenExpiresAt = now + ttlMs;
  }

  return req.session.csrfToken;
};

const rotateCsrfToken = (req, ttlMs = DEFAULT_CSRF_TTL_MS) => {
  if (!req.session) {
    const err = new Error('Session is required for CSRF protection');
    err.statusCode = 500;
    throw err;
  }

  req.session.csrfToken = generateCsrfToken();
  req.session.csrfTokenExpiresAt = Date.now() + ttlMs;
  return req.session.csrfToken;
};

const tokensMatch = (expected, provided) => {
  if (typeof expected !== 'string' || typeof provided !== 'string') {
    return false;
  }
  if (!expected || !provided) {
    return false;
  }

  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(provided, 'utf8');
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(expectedBuf, providedBuf);
};

const createRequireCsrf = (options = {}) => {
  const { auditService } = options;

  return async (req, res, next) => {
    if (SAFE_METHODS.has(req.method)) {
      return next();
    }

    if (!isSessionTokenValid(req.session)) {
      if (auditService) {
        await auditService.recordDenialBestEffort({
          action: 'access.denied',
          actorId: req.session?.userId || null,
          metadata: { reason: 'missing_or_expired_csrf', method: req.method, path: req.originalUrl },
        });
      }
      return res.status(403).json({
        success: false,
        message: 'Invalid or missing CSRF token',
      });
    }

    const expectedToken = req.session.csrfToken;
    const providedToken = req.get('x-csrf-token');

    if (!tokensMatch(expectedToken, providedToken)) {
      if (auditService) {
        await auditService.recordDenialBestEffort({
          action: 'access.denied',
          actorId: req.session?.userId || null,
          metadata: { reason: 'invalid_csrf_token', method: req.method, path: req.originalUrl },
        });
      }
      return res.status(403).json({
        success: false,
        message: 'Invalid or missing CSRF token',
      });
    }

    return next();
  };
};

const requireCsrf = createRequireCsrf();

module.exports = {
  DEFAULT_CSRF_TTL_MS,
  generateCsrfToken,
  isSessionTokenValid,
  ensureCsrfToken,
  rotateCsrfToken,
  createRequireCsrf,
  requireCsrf,
};
