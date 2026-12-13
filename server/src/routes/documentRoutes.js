const express = require('express');
const { createDocumentController } = require('../controllers/documentController');
const { createRequireAuth } = require('../middleware/auth');
const { createRequireCsrf } = require('../middleware/csrf');
const { createUploadMiddleware } = require('../middleware/upload');

const createDocumentRouter = (options = {}) => {
  const {
    userRepo,
    documentRepo,
    shareRepo,
    storageService,
    previewService,
    documentService,
    shareService,
    auditService,
    maxFileSizeBytes,
  } = options;

  const router = express.Router();
  const requireAuth = createRequireAuth(userRepo, { auditService });
  const requireCsrf = createRequireCsrf({ auditService });
  const uploadSingleFile = createUploadMiddleware({ maxFileSizeBytes });
  const controller = createDocumentController({
    userRepo,
    documentRepo,
    shareRepo,
    storageService,
    previewService,
    documentService,
    shareService,
    auditService,
  });

  router.use(requireAuth);

  router.get('/', controller.list);
  router.get('/shared-with-me', controller.listSharedWithMe);
  router.post('/', requireCsrf, uploadSingleFile, controller.upload);

  router.get('/:id', controller.getById);
  router.get('/:id/preview', controller.preview);
  router.get('/:id/preview/pages/:pageNumber', controller.previewPage);
  router.get('/:id/download', controller.download);
  router.delete('/:id', requireCsrf, controller.remove);

  router.get('/:id/shares', controller.listShares);
  router.post('/:id/shares', requireCsrf, controller.createShare);
  router.patch('/:id/shares/:shareId', requireCsrf, controller.updateShare);
  router.delete('/:id/shares/:shareId', requireCsrf, controller.revokeShare);

  return router;
};

module.exports = { createDocumentRouter };
