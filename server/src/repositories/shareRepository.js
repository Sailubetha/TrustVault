const mongoose = require('mongoose');
const { Share } = require('../models/Share');

const toPublicShare = (doc) => {
  if (!doc) return null;
  if (typeof doc.toJSON === 'function') {
    return doc.toJSON();
  }
  return {
    id: String(doc._id || doc.id),
    documentId: String(doc.documentId),
    ownerId: String(doc.ownerId),
    recipientId: String(doc.recipientId),
    permission: doc.permission,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
};

const shareRepository = {
  async create({ documentId, ownerId, recipientId, permission }) {
    try {
      const share = await Share.create({
        documentId,
        ownerId,
        recipientId,
        permission,
      });
      return toPublicShare(share);
    } catch (error) {
      if (error?.code === 11000) {
        const conflict = new Error('Document is already shared with this user');
        conflict.statusCode = 409;
        conflict.code = 'DUPLICATE_SHARE';
        throw conflict;
      }
      if (error?.name === 'ValidationError') {
        const validation = new Error('Invalid share input');
        validation.statusCode = 400;
        validation.code = 'VALIDATION_ERROR';
        throw validation;
      }
      throw error;
    }
  },

  async findByDocumentAndRecipient(documentId, recipientId) {
    if (!mongoose.isValidObjectId(documentId) || !mongoose.isValidObjectId(recipientId)) {
      return null;
    }
    const share = await Share.findOne({ documentId, recipientId });
    return toPublicShare(share);
  },

  async findByIdAndOwner({ shareId, documentId, ownerId }) {
    if (
      !mongoose.isValidObjectId(shareId) ||
      !mongoose.isValidObjectId(documentId) ||
      !mongoose.isValidObjectId(ownerId)
    ) {
      return null;
    }
    const share = await Share.findOne({ _id: shareId, documentId, ownerId });
    return toPublicShare(share);
  },

  async findAllByDocumentAndOwner(documentId, ownerId) {
    if (!mongoose.isValidObjectId(documentId) || !mongoose.isValidObjectId(ownerId)) {
      return [];
    }
    const shares = await Share.find({ documentId, ownerId }).sort({ createdAt: -1 });
    return shares.map(toPublicShare);
  },

  async findAllByRecipient(recipientId) {
    if (!mongoose.isValidObjectId(recipientId)) {
      return [];
    }
    const shares = await Share.find({ recipientId }).sort({ createdAt: -1 });
    return shares.map(toPublicShare);
  },

  async updatePermissionByOwner({ shareId, documentId, ownerId, permission }) {
    if (
      !mongoose.isValidObjectId(shareId) ||
      !mongoose.isValidObjectId(documentId) ||
      !mongoose.isValidObjectId(ownerId)
    ) {
      return null;
    }

    const updated = await Share.findOneAndUpdate(
      { _id: shareId, documentId, ownerId },
      { permission },
      { returnDocument: 'after', runValidators: true }
    );
    return toPublicShare(updated);
  },

  async deleteByOwner({ shareId, documentId, ownerId }) {
    if (
      !mongoose.isValidObjectId(shareId) ||
      !mongoose.isValidObjectId(documentId) ||
      !mongoose.isValidObjectId(ownerId)
    ) {
      return null;
    }

    const deleted = await Share.findOneAndDelete({
      _id: shareId,
      documentId,
      ownerId,
    });
    return toPublicShare(deleted);
  },

  async deleteAllForDocument(documentId) {
    if (!mongoose.isValidObjectId(documentId)) {
      return 0;
    }
    const result = await Share.deleteMany({ documentId });
    return result.deletedCount || 0;
  },
};

module.exports = shareRepository;
