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
  } = options;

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

    return formatShareWithRecipient(share);
  };

  const listDocumentShares = async ({ documentId, ownerId }) => {
    assertValidObjectId(documentId, 'document ID');

    const document = await documentRepo.findOwnedById(documentId, ownerId);
    if (!document) {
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
      throw shareError('Document not found', 404);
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

    return formatShareWithRecipient(updated);
  };

  const revokeShare = async ({ documentId, shareId, ownerId }) => {
    assertValidObjectId(documentId, 'document ID');
    assertValidObjectId(shareId, 'share ID');

    const document = await documentRepo.findOwnedById(documentId, ownerId);
    if (!document) {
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
