const mongoose = require('mongoose');
const { Document } = require('../models/Document');

const toPublicDocument = (doc) => {
  if (!doc) return null;
  if (typeof doc.toJSON === 'function') {
    return doc.toJSON();
  }
  return {
    id: String(doc._id || doc.id),
    ownerId: String(doc.ownerId),
    originalName: doc.originalName,
    mimeType: doc.mimeType,
    size: doc.size,
    sha256: doc.sha256,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
};

const documentRepository = {
  async create({ ownerId, originalName, storagePath, mimeType, size, sha256 }) {
    try {
      const doc = await Document.create({
        ownerId,
        originalName,
        storagePath,
        mimeType,
        size,
        sha256,
      });
      return toPublicDocument(doc);
    } catch (error) {
      if (error?.name === 'ValidationError') {
        const err = new Error('Invalid document metadata');
        err.statusCode = 400;
        err.code = 'VALIDATION_ERROR';
        throw err;
      }
      if (error?.code === 11000) {
        const err = new Error('Document storage path conflict');
        err.statusCode = 409;
        err.code = 'STORAGE_PATH_CONFLICT';
        throw err;
      }
      throw error;
    }
  },

  async findAllByOwner(ownerId) {
    if (!mongoose.isValidObjectId(ownerId)) {
      return [];
    }
    const docs = await Document.find({ ownerId }).sort({ createdAt: -1 });
    return docs.map(toPublicDocument);
  },

  async findById(id) {
    if (!mongoose.isValidObjectId(id)) {
      return null;
    }
    const doc = await Document.findById(id);
    return toPublicDocument(doc);
  },

  async findByIds(ids) {
    const validIds = Array.isArray(ids)
      ? ids.filter((id) => mongoose.isValidObjectId(id))
      : [];
    if (validIds.length === 0) {
      return [];
    }
    const docs = await Document.find({ _id: { $in: validIds } }).sort({ createdAt: -1 });
    return docs.map(toPublicDocument);
  },

  async findByIdWithStoragePath(id) {
    if (!mongoose.isValidObjectId(id)) {
      return null;
    }
    const doc = await Document.findById(id).select('+storagePath');
    if (!doc) return null;

    return {
      document: toPublicDocument(doc),
      storagePath: doc.storagePath,
    };
  },

  async findOwnedById(id, ownerId) {
    if (!mongoose.isValidObjectId(id) || !mongoose.isValidObjectId(ownerId)) {
      return null;
    }
    const doc = await Document.findOne({ _id: id, ownerId });
    return toPublicDocument(doc);
  },

  async findOwnedByIdWithStoragePath(id, ownerId) {
    if (!mongoose.isValidObjectId(id) || !mongoose.isValidObjectId(ownerId)) {
      return null;
    }
    const doc = await Document.findOne({ _id: id, ownerId }).select('+storagePath');
    if (!doc) return null;

    return {
      document: toPublicDocument(doc),
      storagePath: doc.storagePath,
    };
  },

  async deleteOwnedById(id, ownerId) {
    if (!mongoose.isValidObjectId(id) || !mongoose.isValidObjectId(ownerId)) {
      return null;
    }
    const deleted = await Document.findOneAndDelete({ _id: id, ownerId });
    return toPublicDocument(deleted);
  },
};

module.exports = documentRepository;
