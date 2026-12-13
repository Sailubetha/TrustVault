const crypto = require('crypto');
const mongoose = require('mongoose');
const { inspectAndValidateFile } = require('../utils/fileValidation');
const documentRepository = require('../repositories/documentRepository');
const { createStorageService } = require('./storageService');

const serviceError = (message, statusCode) => {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
};

const assertValidObjectId = (id) => {
  if (typeof id !== 'string' || !mongoose.isValidObjectId(id)) {
    throw serviceError('Invalid document ID', 400);
  }
};

const createDocumentService = (options = {}) => {
  const {
    documentRepo = documentRepository,
    storageService = createStorageService(),
  } = options;

  const uploadDocument = async ({ ownerId, file }) => {
    const validated = inspectAndValidateFile(file);

    const { storagePath } = await storageService.uploadObject({
      ownerId: String(ownerId),
      buffer: validated.buffer,
      mimeType: validated.mimeType,
    });

    try {
      const document = await documentRepo.create({
        ownerId,
        originalName: validated.originalName,
        storagePath,
        mimeType: validated.mimeType,
        size: validated.size,
        sha256: validated.sha256,
      });

      return document;
    } catch (dbError) {
      // Compensating cleanup so failed metadata creation does not orphan private blobs
      try {
        await storageService.deleteObject(storagePath);
      } catch {
        // Preserve original failure without leaking internal storage details
      }
      throw dbError;
    }
  };

  const listOwnedDocuments = async (ownerId) => documentRepo.findAllByOwner(ownerId);

  const getOwnedDocument = async ({ id, ownerId }) => {
    assertValidObjectId(id);

    const document = await documentRepo.findOwnedById(id, ownerId);
    if (!document) {
      throw serviceError('Document not found', 404);
    }

    return document;
  };

  const downloadOwnedDocument = async ({ id, ownerId }) => {
    assertValidObjectId(id);

    const record = await documentRepo.findOwnedByIdWithStoragePath(id, ownerId);
    if (!record) {
      throw serviceError('Document not found', 404);
    }

    const buffer = await storageService.downloadObject(record.storagePath);
    const actualSha256 = crypto.createHash('sha256').update(buffer).digest('hex');

    if (actualSha256 !== record.document.sha256) {
      throw serviceError('Stored document failed integrity verification.', 502);
    }

    return {
      document: record.document,
      buffer,
    };
  };

  const deleteOwnedDocument = async ({ id, ownerId }) => {
    assertValidObjectId(id);

    const record = await documentRepo.findOwnedByIdWithStoragePath(id, ownerId);
    if (!record) {
      throw serviceError('Document not found', 404);
    }

    // Delete storage object first so a storage outage leaves metadata intact for retry.
    await storageService.deleteObject(record.storagePath);

    let deleted;
    try {
      deleted = await documentRepo.deleteOwnedById(id, ownerId);
    } catch (dbError) {
      const err = new Error('Document metadata deletion failed after storage removal.');
      err.statusCode = 500;
      err.cause = dbError;
      throw err;
    }

    if (!deleted) {
      throw serviceError('Document not found', 404);
    }

    return deleted;
  };

  return {
    uploadDocument,
    listOwnedDocuments,
    getOwnedDocument,
    downloadOwnedDocument,
    deleteOwnedDocument,
  };
};

module.exports = { createDocumentService };
