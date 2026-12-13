const express = require('express');
const { createAuthController } = require('../controllers/authController');
const { createRequireAuth } = require('../middleware/auth');
const { createRequireCsrf } = require('../middleware/csrf');
const {
  DEFAULT_WINDOW_MS,
  DEFAULT_LOGIN_LIMIT,
  DEFAULT_REGISTER_LIMIT,
  DEFAULT_CSRF_LIMIT,
  createAuthRateLimiter,
} = require('../middleware/rateLimit');

const createAuthRouter = (options = {}) => {
  const {
    userRepo,
    auditService,
    bcryptCost,
    isProduction = false,
    cookieSameSite = 'lax',
    csrfTtlMs,
    rateLimitConfig = {},
  } = options;

  const router = express.Router();
  const controller = createAuthController({
    userRepo,
    auditService,
    bcryptCost,
    isProduction,
    cookieSameSite,
    csrfTtlMs,
  });
  const requireAuth = createRequireAuth(userRepo, { auditService });
  const requireCsrf = createRequireCsrf({ auditService });

  const windowMs = rateLimitConfig.windowMs || DEFAULT_WINDOW_MS;
  const csrfLimiter = createAuthRateLimiter({
    windowMs,
    limit: rateLimitConfig.csrfLimit || DEFAULT_CSRF_LIMIT,
    message: 'Too many CSRF token requests. Please try again later.',
  });
  const loginLimiter = createAuthRateLimiter({
    windowMs,
    limit: rateLimitConfig.loginLimit || DEFAULT_LOGIN_LIMIT,
    message: 'Too many login attempts. Please try again later.',
  });
  const registerLimiter = createAuthRateLimiter({
    windowMs,
    limit: rateLimitConfig.registerLimit || DEFAULT_REGISTER_LIMIT,
    message: 'Too many registration attempts. Please try again later.',
  });

  router.get('/csrf-token', csrfLimiter, controller.getCsrfToken);
  router.post('/register', registerLimiter, requireCsrf, controller.register);
  router.post('/login', loginLimiter, requireCsrf, controller.login);
  router.post('/logout', requireAuth, requireCsrf, controller.logout);
  router.get('/me', requireAuth, controller.me);

  return router;
};

module.exports = { createAuthRouter };
