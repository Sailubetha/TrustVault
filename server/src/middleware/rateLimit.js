const { rateLimit } = require('express-rate-limit');

const DEFAULT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const DEFAULT_LOGIN_LIMIT = 10;
const DEFAULT_REGISTER_LIMIT = 10;
const DEFAULT_CSRF_LIMIT = 60;

const createAuthRateLimiter = ({
  windowMs = DEFAULT_WINDOW_MS,
  limit = DEFAULT_LOGIN_LIMIT,
  message = 'Too many requests. Please try again later.',
} = {}) =>
  rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler(_req, res) {
      res.status(429).json({
        success: false,
        message,
      });
    },
  });

module.exports = {
  DEFAULT_WINDOW_MS,
  DEFAULT_LOGIN_LIMIT,
  DEFAULT_REGISTER_LIMIT,
  DEFAULT_CSRF_LIMIT,
  createAuthRateLimiter,
};
