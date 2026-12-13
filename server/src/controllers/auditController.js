const { createAuditService } = require('../services/auditService');

const createAuditController = (options = {}) => {
  const auditService =
    options.auditService ||
    createAuditService({
      auditRepo: options.auditRepo,
      documentRepo: options.documentRepo,
      hmacSecret: options.auditHmacSecret,
    });

  const getDocumentHistory = async (req, res, next) => {
    try {
      const result = await auditService.getDocumentAuditHistory({
        documentId: req.params.id,
        ownerId: req.user.id,
        limit: req.query?.limit,
        cursor: req.query?.cursor,
      });

      return res.status(200).json({
        success: true,
        ...result,
      });
    } catch (error) {
      return next(error);
    }
  };

  const verifyDocumentChain = async (req, res, next) => {
    try {
      const verification = await auditService.verifyDocumentAuditChain({
        documentId: req.params.id,
        ownerId: req.user.id,
      });

      return res.status(200).json({
        success: true,
        verification,
      });
    } catch (error) {
      return next(error);
    }
  };

  return {
    getDocumentHistory,
    verifyDocumentChain,
  };
};

module.exports = { createAuditController };
