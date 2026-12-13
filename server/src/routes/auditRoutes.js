const express = require('express');
const { createAuditController } = require('../controllers/auditController');
const { createRequireAuth } = require('../middleware/auth');

const createAuditRouter = (options = {}) => {
  const {
    userRepo,
    auditRepo,
    documentRepo,
    auditHmacSecret,
    auditService,
  } = options;

  const router = express.Router();
  const requireAuth = createRequireAuth(userRepo, { auditService });
  const controller = createAuditController({
    auditRepo,
    documentRepo,
    auditHmacSecret,
    auditService,
  });

  router.use(requireAuth);

  router.get('/documents/:id', controller.getDocumentHistory);
  router.get('/documents/:id/verify', controller.verifyDocumentChain);

  return router;
};

module.exports = { createAuditRouter };
