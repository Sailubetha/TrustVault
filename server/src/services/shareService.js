const mongoose = require('mongoose');
const { EMAIL_REGEX } = require('../models/User');
const { SHARE_PERMISSIONS } = require('../models/Share');
const documentRepository = require('../repositories/documentRepository');
const shareRepository = require('../repositories/shareRepository');
const userRepository = require('../repositories/userRepository');

const VALID_PERMISSIONS = new Set(SHARE_PERMISSIONS);

const shareError = (message, statusCode) => {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
};

const assertValidObjectId = (id, label = 'ID') => {
  if (typeof id !== 'string' || !mongoose.isValidObjectId(id)) {
    throw shareError(`Invalid ${label}`, 400);
  }
};

const validateSharePermission = (permission) => {
  if (typeof permission !== 'string' || !VALID_PERMISSIONS.has(permission)) {
    throw shareError('Permission must be either "view" or "download".', 400);
  }
  return permission;
};

const validateRecipientEmail = (email) => {
  const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
  if (!normalized || normalized.length > 254 || !EMAIL_REGEX.test(normalized)) {
    throw shareError('Please provide a valid recipient email address.', 400);
  }
  return normalized;
};

const createShareService = (options = {}) => {
  const {
    documentRepo = documentRepository,
    shareRepo = shareRepository,
    userRepo = userRepository,
    auditService,
  } = options;

  const recordAudit = async (event) => {
    if (!auditService) return null;
    return auditService.recordEvent(event);
  };

  const recordDenial = async (event) => {
    if (!auditService) return;
    await auditService.recordDenialBestEffort(event);
  };

  const formatShareWithRecipient = async (share) => {
    const recipient = await userRepo.findById(share.recipientId);
    return {
      id: share.id,
      documentId: share.documentId,
      permission: share.permission,
      createdAt: share.createdAt,
      updatedAt: share.updatedAt,
      recipient: recipient
        ? { id: recipient.id, name: recipient.name, email: recipient.email }
        : { id: share.recipientId },
    };
  };

  const shareDocument = async ({ documentId, ownerId, email, permission }) => {
    assertValidObjectId(documentId, 'document ID');
    const normalizedEmail = validateRecipientEmail(email);
    const validatedPermission = validateSharePermission(permission);

    // Owner verification comes first; non-owners get 404 to prevent IDOR enumeration
    const document = await documentRepo.findOwnedById(documentId, ownerId);
    if (!document) {
      await recordDenial({
        action: 'share.access_denied',
        actorId: ownerId,
        documentId,
        metadata: { operation: 'share.create', reason: 'not_owner_or_not_found' },
      });
      throw shareError('Document not found', 404);
    }

    const recipient = await userRepo.findByEmail(normalizedEmail);
    if (!recipient) {
      throw shareError('Recipient user not found', 404);
    }

    if (String(recipient.id) === String(ownerId)) {
      throw shareError('Cannot share a document with yourself.', 400);
    }

    const share = await shareRepo.create({
      documentId,
      ownerId,
      recipientId: recipient.id,
      permission: validatedPermission,
    });

    try {
      await recordAudit({
        action: 'share.created',
        actorId: ownerId,
        documentId,
        recipientId: recipient.id,
        metadata: {
          shareId: share.id,
          permission: validatedPermission,
        },
      });
    } catch (auditErr) {
      // Fail-closed rollback if audit persistence fails
      await shareRepo
        .deleteByOwner({ shareId: share.id, documentId, ownerId })
        .catch(() => {});
      throw auditErr;
    }

    return formatShareWithRecipient(share);
  };

  const listDocumentShares = async ({ documentId, ownerId }) => {
    assertValidObjectId(documentId, 'document ID');

    const document = await documentRepo.findOwnedById(documentId, ownerId);
    if (!document) {
      await recordDenial({
        action: 'share.access_denied',
        actorId: ownerId,
        documentId,
        metadata: { operation: 'share.list', reason: 'not_owner_or_not_found' },
      });
      throw shareError('Document not found', 404);
    }

    const shares = await shareRepo.findAllByDocumentAndOwner(documentId, ownerId);
    return Promise.all(shares.map(formatShareWithRecipient));
  };

  const updateSharePermission = async ({ documentId, shareId, ownerId, permission }) => {
    assertValidObjectId(documentId, 'document ID');
    assertValidObjectId(shareId, 'share ID');
    const validatedPermission = validateSharePermission(permission);

    const document = await documentRepo.findOwnedById(documentId, ownerId);
    if (!document) {
      await recordDenial({
        action: 'share.access_denied',
        actorId: ownerId,
        documentId,
        metadata: { operation: 'share.update', reason: 'not_owner_or_not_found' },
      });
      throw shareError('Document not found', 404);
    }

    const existing = await shareRepo.findByIdAndOwner({ shareId, documentId, ownerId });
    if (!existing) {
      throw shareError('Share not found', 404);
    }

    const updated = await shareRepo.updatePermissionByOwner({
      shareId,
      documentId,
      ownerId,
      permission: validatedPermission,
    });

    if (!updated) {
      throw shareError('Share not found', 404);
    }

    try {
      await recordAudit({
        action: 'share.permission_updated',
        actorId: ownerId,
        documentId,
        recipientId: updated.recipientId,
        metadata: {
          shareId: updated.id,
          previousPermission: existing.permission,
          newPermission: validatedPermission,
        },
      });
    } catch (auditErr) {
      await shareRepo
        .updatePermissionByOwner({
          shareId,
          documentId,
          ownerId,
          permission: existing.permission,
        })
        .catch(() => {});
      throw auditErr;
    }

    return formatShareWithRecipient(updated);
  };

  const revokeShare = async ({ documentId, shareId, ownerId }) => {
    assertValidObjectId(documentId, 'document ID');
    assertValidObjectId(shareId, 'share ID');

    const document = await documentRepo.findOwnedById(documentId, ownerId);
    if (!document) {
      await recordDenial({
        action: 'share.access_denied',
        actorId: ownerId,
        documentId,
        metadata: { operation: 'share.revoke', reason: 'not_owner_or_not_found' },
      });
      throw shareError('Document not found', 404);
    }

    const deleted = await shareRepo.deleteByOwner({
      shareId,
      documentId,
      ownerId,
    });

    if (!deleted) {
      throw shareError('Share not found', 404);
    }

    try {
      await recordAudit({
        action: 'share.revoked',
        actorId: ownerId,
        documentId,
        recipientId: deleted.recipientId,
        metadata: {
          shareId: deleted.id,
          previousPermission: deleted.permission,
        },
      });
    } catch (auditErr) {
      // Fail-closed rollback if audit persistence fails
      await shareRepo
        .create({
          documentId: deleted.documentId,
          ownerId: deleted.ownerId,
          recipientId: deleted.recipientId,
          permission: deleted.permission,
        })
        .catch(() => {});
      throw auditErr;
    }

    return deleted;
  };

  const listSharedWithUser = async (recipientId) => {
    const shares = await shareRepo.findAllByRecipient(recipientId);
    if (shares.length === 0) {
      return [];
    }

    const docIds = shares.map((s) => s.documentId);
    const documents = await documentRepo.findByIds(docIds);
    const docMap = new Map(documents.map((doc) => [String(doc.id), doc]));

    const results = [];
    for (const share of shares) {
      const doc = docMap.get(String(share.documentId));
      if (!doc) continue;

      const owner = await userRepo.findById(doc.ownerId);
      results.push({
        shareId: share.id,
        permission: share.permission,
        canDownload: share.permission === 'download',
        sharedAt: share.createdAt,
        document: doc,
        owner: owner
          ? { id: owner.id, name: owner.name, email: owner.email }
          : { id: doc.ownerId },
      });
    }

    return results;
  };

  return {
    shareDocument,
    listDocumentShares,
    updateSharePermission,
    revokeShare,
    listSharedWithUser,
  };
};

module.exports = {
  createShareService,
  validateSharePermission,
  validateRecipientEmail,
};
