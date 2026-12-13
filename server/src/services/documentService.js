const crypto = require('crypto');
const mongoose = require('mongoose');
const { inspectAndValidateFile } = require('../utils/fileValidation');
const documentRepository = require('../repositories/documentRepository');
const shareRepository = require('../repositories/shareRepository');
const { createStorageService } = require('./storageService');
const { createPreviewService } = require('./previewService');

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
    shareRepo = shareRepository,
    storageService = createStorageService(),
    previewService = createPreviewService(),
  } = options;

  /**
   * Resolves live authorization from the database on every request.
   * Returns { document, storagePath?, access } or throws 404/403.
   */
  const resolveDocumentAccess = async ({
    id,
    userId,
    requiredAction = 'view',
    includeStoragePath = false,
  }) => {
    assertValidObjectId(id);

    const record = includeStoragePath
      ? await documentRepo.findByIdWithStoragePath(id)
      : { document: await documentRepo.findById(id), storagePath: undefined };

    const document = record?.document || null;
    if (!document) {
      throw serviceError('Document not found', 404);
    }

    const isOwner = String(document.ownerId) === String(userId);
    if (isOwner) {
      return {
        document,
        storagePath: record.storagePath,
        access: {
          role: 'owner',
          permission: 'owner',
          canDownload: true,
          canManageSharing: true,
        },
      };
    }

    const share = await shareRepo.findByDocumentAndRecipient(id, userId);
    if (!share) {
      // Uniform 404 prevents unauthorized users from probing whether a document ID exists
      throw serviceError('Document not found', 404);
    }

    const canDownload = share.permission === 'download';
    if (requiredAction === 'download' && !canDownload) {
      throw serviceError('Download permission is required for this document.', 403);
    }

    return {
      document,
      storagePath: record.storagePath,
      access: {
        role: 'recipient',
        permission: share.permission,
        canDownload,
        canManageSharing: false,
      },
    };
  };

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

  const getAccessibleDocument = async ({ id, userId }) => {
    const { document, access } = await resolveDocumentAccess({
      id,
      userId,
      requiredAction: 'view',
      includeStoragePath: false,
    });

    return { document, access };
  };

  const fetchVerifiedContent = async ({ document, storagePath }) => {
    const buffer = await storageService.downloadObject(storagePath);
    const actualSha256 = crypto.createHash('sha256').update(buffer).digest('hex');

    if (actualSha256 !== document.sha256) {
      throw serviceError('Stored document failed integrity verification.', 502);
    }

    return buffer;
  };

  const downloadDocument = async ({ id, userId }) => {
    const { document, storagePath } = await resolveDocumentAccess({
      id,
      userId,
      requiredAction: 'download',
      includeStoragePath: true,
    });

    const buffer = await fetchVerifiedContent({ document, storagePath });
    return { document, buffer };
  };

  const previewDocument = async ({ id, userId }) => {
    const { document, storagePath, access } = await resolveDocumentAccess({
      id,
      userId,
      requiredAction: 'view',
      includeStoragePath: true,
    });

    const buffer = await fetchVerifiedContent({ document, storagePath });
    return previewService.buildPreviewDescriptor({ document, buffer, access });
  };

  const getPreviewPage = async ({ id, userId, pageNumber }) => {
    const { document, storagePath } = await resolveDocumentAccess({
      id,
      userId,
      requiredAction: 'view',
      includeStoragePath: true,
    });

    if (!Number.isInteger(pageNumber) || pageNumber < 1) {
      throw serviceError('Invalid preview page number.', 400);
    }

    const buffer = await fetchVerifiedContent({ document, storagePath });
    return previewService.renderPreviewPage({ document, buffer, pageNumber });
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

    await shareRepo.deleteAllForDocument(id);

    return deleted;
  };

  return {
    uploadDocument,
    listOwnedDocuments,
    getOwnedDocument: async ({ id, ownerId }) => {
      const doc = await documentRepo.findOwnedById(id, ownerId);
      if (!doc) throw serviceError('Document not found', 404);
      return doc;
    },
    getAccessibleDocument,
    downloadOwnedDocument: async ({ id, ownerId }) =>
      downloadDocument({ id, userId: ownerId }),
    downloadDocument,
    previewDocument,
    getPreviewPage,
    deleteOwnedDocument,
  };
};

module.exports = { createDocumentService };
