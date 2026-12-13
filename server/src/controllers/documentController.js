const { createDocumentService } = require('../services/documentService');
const { createShareService } = require('../services/shareService');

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
      shareRepo: options.shareRepo,
      storageService: options.storageService,
      previewService: options.previewService,
      auditService: options.auditService,
    });

  const shareService =
    options.shareService ||
    createShareService({
      documentRepo: options.documentRepo,
      shareRepo: options.shareRepo,
      userRepo: options.userRepo,
      auditService: options.auditService,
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

  const listSharedWithMe = async (req, res, next) => {
    try {
      const documents = await shareService.listSharedWithUser(req.user.id);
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
      const { document, access } = await documentService.getAccessibleDocument({
        id: req.params.id,
        userId: req.user.id,
      });

      return res.status(200).json({
        success: true,
        document,
        access,
      });
    } catch (error) {
      return next(error);
    }
  };

  const preview = async (req, res, next) => {
    try {
      const previewData = await documentService.previewDocument({
        id: req.params.id,
        userId: req.user.id,
      });

      return res.status(200).json({
        success: true,
        preview: previewData,
      });
    } catch (error) {
      return next(error);
    }
  };

  const previewPage = async (req, res, next) => {
    try {
      const rawPage = req.params.pageNumber;
      const parsedPage = /^\d+$/.test(String(rawPage)) ? Number(rawPage) : NaN;

      const { contentType, buffer } = await documentService.getPreviewPage({
        id: req.params.id,
        userId: req.user.id,
        pageNumber: parsedPage,
      });

      res.setHeader('Content-Type', contentType);
      res.setHeader('Content-Length', String(buffer.length));
      res.setHeader('Content-Disposition', 'inline');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Security-Policy', "default-src 'none'");

      return res.status(200).send(buffer);
    } catch (error) {
      return next(error);
    }
  };

  const download = async (req, res, next) => {
    try {
      const { document, buffer } = await documentService.downloadDocument({
        id: req.params.id,
        userId: req.user.id,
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

  const createShare = async (req, res, next) => {
    try {
      const payload = req.body && typeof req.body === 'object' ? req.body : {};
      const share = await shareService.shareDocument({
        documentId: req.params.id,
        ownerId: req.user.id,
        email: payload.email,
        permission: payload.permission,
      });

      return res.status(201).json({
        success: true,
        share,
      });
    } catch (error) {
      return next(error);
    }
  };

  const listShares = async (req, res, next) => {
    try {
      const shares = await shareService.listDocumentShares({
        documentId: req.params.id,
        ownerId: req.user.id,
      });

      return res.status(200).json({
        success: true,
        shares,
      });
    } catch (error) {
      return next(error);
    }
  };

  const updateShare = async (req, res, next) => {
    try {
      const payload = req.body && typeof req.body === 'object' ? req.body : {};
      const share = await shareService.updateSharePermission({
        documentId: req.params.id,
        shareId: req.params.shareId,
        ownerId: req.user.id,
        permission: payload.permission,
      });

      return res.status(200).json({
        success: true,
        share,
      });
    } catch (error) {
      return next(error);
    }
  };

  const revokeShare = async (req, res, next) => {
    try {
      await shareService.revokeShare({
        documentId: req.params.id,
        shareId: req.params.shareId,
        ownerId: req.user.id,
      });

      return res.status(200).json({
        success: true,
        message: 'Share revoked successfully',
      });
    } catch (error) {
      return next(error);
    }
  };

  return {
    upload,
    list,
    listSharedWithMe,
    getById,
    preview,
    previewPage,
    download,
    remove,
    createShare,
    listShares,
    updateShare,
    revokeShare,
  };
};

module.exports = {
  buildContentDisposition,
  createDocumentController,
};
