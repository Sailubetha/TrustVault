const userRepository = require('../repositories/userRepository');

const createRequireAuth = (userRepo = userRepository, options = {}) => async (req, res, next) => {
  const { auditService } = options;

  try {
    const userId = req.session?.userId;
    if (!userId) {
      if (auditService) {
        await auditService.recordDenialBestEffort({
          action: 'access.denied',
          actorId: null,
          metadata: { reason: 'unauthenticated', method: req.method, path: req.originalUrl },
        });
      }
      return res.status(401).json({
        success: false,
        message: 'Authentication required',
      });
    }

    const user = await userRepo.findById(userId);
    if (!user) {
      if (req.session) {
        req.session.destroy(() => {});
      }
      if (auditService) {
        await auditService.recordDenialBestEffort({
          action: 'access.denied',
          actorId: null,
          metadata: { reason: 'session_user_missing', method: req.method, path: req.originalUrl },
        });
      }
      return res.status(401).json({
        success: false,
        message: 'Authentication required',
      });
    }

    req.user = user;
    return next();
  } catch (error) {
    return next(error);
  }
};

module.exports = { createRequireAuth };
