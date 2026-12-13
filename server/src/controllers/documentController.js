const { createDocumentService } = require('../services/documentService');

const buildContentDisposition = (filename) => {
  const safeAscii = String(filename || 'document')
    .replace(/[^\x20-\x7E]/g, '_')
    .replace(/["\\;]/g, '_');
  const encoded = encodeURIComponent(String(filename || 'document'));
  return `attachment; filename="${safeAscii}"; filename*=UTF-8''${encoded}`;
};

const createDocumentController = (options = {}) => {
  const documentService =
    options.documentService ||
    createDocumentService({
      documentRepo: options.documentRepo,
      storageService: options.storageService,
    });

  const upload = async (req, res, next) => {
    try {
      const document = await documentService.uploadDocument({
        ownerId: req.user.id,
        file: req.file,
      });

      return res.status(201).json({
        success: true,
        document,
      });
    } catch (error) {
      return next(error);
    }
  };

  const list = async (req, res, next) => {
    try {
      const documents = await documentService.listOwnedDocuments(req.user.id);
      return res.status(200).json({
        success: true,
        documents,
      });
    } catch (error) {
      return next(error);
    }
  };

  const getById = async (req, res, next) => {
    try {
      const document = await documentService.getOwnedDocument({
        id: req.params.id,
        ownerId: req.user.id,
      });

      return res.status(200).json({
        success: true,
        document,
      });
    } catch (error) {
      return next(error);
    }
  };

  const download = async (req, res, next) => {
    try {
      const { document, buffer } = await documentService.downloadOwnedDocument({
        id: req.params.id,
        ownerId: req.user.id,
      });

      const contentType =
        document.mimeType === 'text/plain' ? 'text/plain; charset=utf-8' : document.mimeType;

      res.setHeader('Content-Type', contentType);
      res.setHeader('Content-Length', String(buffer.length));
      res.setHeader('Content-Disposition', buildContentDisposition(document.originalName));
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");

      return res.status(200).send(buffer);
    } catch (error) {
      return next(error);
    }
  };

  const remove = async (req, res, next) => {
    try {
      await documentService.deleteOwnedDocument({
        id: req.params.id,
        ownerId: req.user.id,
      });

      return res.status(200).json({
        success: true,
        message: 'Document deleted successfully',
      });
    } catch (error) {
      return next(error);
    }
  };

  return {
    upload,
    list,
    getById,
    download,
    remove,
  };
};

module.exports = {
  buildContentDisposition,
  createDocumentController,
};
