const bcrypt = require('bcryptjs');
const { SESSION_COOKIE_NAME } = require('../config/session');
const {
  DEFAULT_CSRF_TTL_MS,
  ensureCsrfToken,
  rotateCsrfToken,
} = require('../middleware/csrf');
const { validateRegisterInput, validateLoginInput } = require('../utils/validators');
const userRepository = require('../repositories/userRepository');

const DEFAULT_BCRYPT_COST = 12;
// Precomputed valid bcrypt hash used when an email is not found to equalize timing.
const DUMMY_BCRYPT_HASH = '$2b$12$C6UzMDM.H6dfI/f/IKcEeO6V5Z6rY0N0fW9w2iQ6y9vJ5vD7G8uK2';

const regenerateSession = (req) =>
  new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      return resolve();
    });
  });

const saveSession = (req) =>
  new Promise((resolve, reject) => {
    req.session.save((err) => {
      if (err) return reject(err);
      return resolve();
    });
  });

const destroySession = (req) =>
  new Promise((resolve, reject) => {
    req.session.destroy((err) => {
      if (err) return reject(err);
      return resolve();
    });
  });

const createAuthController = (options = {}) => {
  const {
    userRepo = userRepository,
    auditService,
    bcryptCost = DEFAULT_BCRYPT_COST,
    isProduction = false,
    cookieSameSite = 'lax',
    csrfTtlMs = DEFAULT_CSRF_TTL_MS,
  } = options;

  const register = async (req, res, next) => {
    try {
      const { name, email, password } = validateRegisterInput(req.body);
      const passwordHash = await bcrypt.hash(password, bcryptCost);
      const user = await userRepo.create({ name, email, passwordHash });

      if (auditService) {
        await auditService.recordEvent({
          action: 'auth.registration',
          actorId: user.id,
          metadata: { email: user.email },
        });
      }

      await regenerateSession(req);
      req.session.userId = user.id;
      const csrfToken = rotateCsrfToken(req, csrfTtlMs);
      await saveSession(req);

      return res.status(201).json({
        success: true,
        user,
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  };

  const login = async (req, res, next) => {
    try {
      const { email, password } = validateLoginInput(req.body);
      const record = await userRepo.findByEmailWithPasswordHash(email);

      const hashToCheck = record?.passwordHash || DUMMY_BCRYPT_HASH;
      const passwordMatches = await bcrypt.compare(password, hashToCheck);

      if (!record || !passwordMatches) {
        if (auditService) {
          await auditService.recordDenialBestEffort({
            action: 'access.denied',
            actorId: record?.user?.id || null,
            metadata: { reason: 'invalid_credentials', email },
          });
        }
        return res.status(401).json({
          success: false,
          message: 'Invalid email or password',
        });
      }

      if (auditService) {
        await auditService.recordEvent({
          action: 'auth.login',
          actorId: record.user.id,
          metadata: { email: record.user.email },
        });
      }

      await regenerateSession(req);
      req.session.userId = record.user.id;
      const csrfToken = rotateCsrfToken(req, csrfTtlMs);
      await saveSession(req);

      return res.status(200).json({
        success: true,
        user: record.user,
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  };

  const logout = async (req, res, next) => {
    try {
      const actorId = req.user?.id || req.session?.userId || null;
      if (auditService) {
        await auditService.recordEvent({
          action: 'auth.logout',
          actorId,
        });
      }

      await destroySession(req);
      res.clearCookie(SESSION_COOKIE_NAME, {
        httpOnly: true,
        secure: Boolean(isProduction),
        sameSite: cookieSameSite,
        path: '/',
      });

      return res.status(200).json({
        success: true,
        message: 'Logged out successfully',
      });
    } catch (error) {
      return next(error);
    }
  };

  const me = async (req, res, next) => {
    try {
      const csrfToken = ensureCsrfToken(req, csrfTtlMs);
      await saveSession(req);
      return res.status(200).json({
        success: true,
        user: req.user,
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  };

  const getCsrfToken = async (req, res, next) => {
    try {
      const csrfToken = ensureCsrfToken(req, csrfTtlMs);
      await saveSession(req);
      return res.status(200).json({
        success: true,
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  };

  return {
    register,
    login,
    logout,
    me,
    getCsrfToken,
  };
};

module.exports = {
  DEFAULT_BCRYPT_COST,
  createAuthController,
};
