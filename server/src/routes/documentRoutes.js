const express = require('express');
const { createDocumentController } = require('../controllers/documentController');
const { createRequireAuth } = require('../middleware/auth');
const { requireCsrf } = require('../middleware/csrf');
const { createUploadMiddleware } = require('../middleware/upload');

const createDocumentRouter = (options = {}) => {
  const {
    userRepo,
    documentRepo,
    storageService,
    documentService,
    maxFileSizeBytes,
  } = options;

  const router = express.Router();
  const requireAuth = createRequireAuth(userRepo);
  const uploadSingleFile = createUploadMiddleware({ maxFileSizeBytes });
  const controller = createDocumentController({
    documentRepo,
    storageService,
    documentService,
  });

  router.use(requireAuth);

  router.get('/', controller.list);
  router.post('/', requireCsrf, uploadSingleFile, controller.upload);
  router.get('/:id', controller.getById);
  router.get('/:id/download', controller.download);
  router.delete('/:id', requireCsrf, controller.remove);

  return router;
};

module.exports = { createDocumentRouter };
