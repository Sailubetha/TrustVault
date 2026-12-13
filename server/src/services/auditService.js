const crypto = require('crypto');
const mongoose = require('mongoose');
const { AUDIT_ACTIONS } = require('../models/AuditEvent');
const { GENESIS_HASH } = require('../models/AuditChainHead');
const auditRepository = require('../repositories/auditRepository');
const documentRepository = require('../repositories/documentRepository');
const {
  sanitizeMetadata,
  buildCanonicalEventPayload,
  computeEntryHash,
  computeEventHmac,
  verifyEventCrypto,
} = require('../utils/auditCrypto');

const VALID_ACTIONS = new Set(AUDIT_ACTIONS);
const DEFAULT_PAGE_LIMIT = 25;
const MAX_PAGE_LIMIT = 100;

const auditError = (message, statusCode = 500) => {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
};

const createAuditService = (options = {}) => {
  const {
    auditRepo = auditRepository,
    documentRepo = documentRepository,
    hmacSecret = process.env.AUDIT_HMAC_SECRET,
  } = options;

  const requireHmacSecret = () => {
    if (!hmacSecret || typeof hmacSecret !== 'string' || hmacSecret.length < 32) {
      throw auditError('AUDIT_HMAC_SECRET is not configured for audit logging.', 500);
    }
    return hmacSecret;
  };

  const recordEvent = async ({
    action,
    actorId = null,
    documentId = null,
    recipientId = null,
    metadata = {},
  }) => {
    if (!VALID_ACTIONS.has(action)) {
      throw auditError('Unsupported audit event action.', 400);
    }

    const secret = requireHmacSecret();
    const safeMetadata = sanitizeMetadata(metadata);
    const eventId = crypto.randomUUID();
    const timestamp = new Date();

    const normalizedActorId = actorId ? String(actorId) : null;
    const normalizedDocId =
      documentId && mongoose.isValidObjectId(String(documentId)) ? String(documentId) : null;
    const normalizedRecipientId = recipientId ? String(recipientId) : null;

    return auditRepo.appendAtomic(({ seq, prevHash }) => {
      const canonicalPayload = buildCanonicalEventPayload({
        eventId,
        seq,
        action,
        actorId: normalizedActorId,
        documentId: normalizedDocId,
        recipientId: normalizedRecipientId,
        timestamp,
        metadata: safeMetadata,
        prevHash,
      });

      const entryHash = computeEntryHash(canonicalPayload);
      const hmac = computeEventHmac({
        canonicalPayload,
        entryHash,
        hmacSecret: secret,
      });

      return {
        eventId,
        seq,
        action,
        actorId: normalizedActorId,
        documentId: normalizedDocId,
        recipientId: normalizedRecipientId,
        timestamp,
        metadata: safeMetadata,
        prevHash,
        entryHash,
        hmac,
      };
    });
  };

  const recordDenialBestEffort = async (params) => {
    try {
      await recordEvent(params);
    } catch (error) {
      // Denials must still block the unauthorized request even if audit storage fails
      console.error('Failed to persist denial audit event:', error?.message || 'Unknown error');
    }
  };

  const verifyChain = async () => {
    const secret = requireHmacSecret();
    const { head, events } = await auditRepo.getChainForVerification();

    if (events.length === 0) {
      if (head && (head.lastSeq !== 0 || head.lastHash !== GENESIS_HASH)) {
        return {
          valid: false,
          checkedEvents: 0,
          headSeq: head.lastSeq,
          firstIssue: {
            type: 'HEAD_MISMATCH',
            seq: head.lastSeq,
            reason: 'Audit chain head references events that are missing from storage.',
          },
        };
      }

      return {
        valid: true,
        checkedEvents: 0,
        headSeq: 0,
        firstIssue: null,
      };
    }

    const seenSeqs = new Set();
    let expectedSeq = 1;
    let expectedPrevHash = GENESIS_HASH;

    for (const event of events) {
      if (seenSeqs.has(event.seq)) {
        return {
          valid: false,
          checkedEvents: events.length,
          headSeq: head ? head.lastSeq : null,
          firstIssue: {
            type: 'DUPLICATE_SEQUENCE',
            seq: event.seq,
            reason: 'Duplicate audit sequence number detected.',
          },
        };
      }
      seenSeqs.add(event.seq);

      if (event.seq !== expectedSeq) {
        return {
          valid: false,
          checkedEvents: events.length,
          headSeq: head ? head.lastSeq : null,
          firstIssue: {
            type: 'SEQUENCE_GAP',
            seq: expectedSeq,
            reason: 'Missing or out-of-order audit sequence number detected.',
          },
        };
      }

      if (event.prevHash !== expectedPrevHash) {
        return {
          valid: false,
          checkedEvents: events.length,
          headSeq: head ? head.lastSeq : null,
          firstIssue: {
            type: 'PREV_HASH_MISMATCH',
            seq: event.seq,
            reason: 'Previous event hash link does not match predecessor.',
          },
        };
      }

      const { hashValid, hmacValid } = verifyEventCrypto({
        event,
        hmacSecret: secret,
      });

      if (!hashValid) {
        return {
          valid: false,
          checkedEvents: events.length,
          headSeq: head ? head.lastSeq : null,
          firstIssue: {
            type: 'HASH_MISMATCH',
            seq: event.seq,
            reason: 'Event SHA-256 hash does not match canonical payload.',
          },
        };
      }

      if (!hmacValid) {
        return {
          valid: false,
          checkedEvents: events.length,
          headSeq: head ? head.lastSeq : null,
          firstIssue: {
            type: 'HMAC_MISMATCH',
            seq: event.seq,
            reason: 'Event HMAC signature failed authenticity verification.',
          },
        };
      }

      expectedSeq += 1;
      expectedPrevHash = event.entryHash;
    }

    const finalEvent = events[events.length - 1];
    if (!head || head.lastSeq !== finalEvent.seq || head.lastHash !== finalEvent.entryHash) {
      return {
        valid: false,
        checkedEvents: events.length,
        headSeq: head ? head.lastSeq : null,
        firstIssue: {
          type: 'HEAD_MISMATCH',
          seq: finalEvent.seq,
          reason: 'Stored audit chain head does not match the final audit event.',
        },
      };
    }

    return {
      valid: true,
      checkedEvents: events.length,
      headSeq: head.lastSeq,
      firstIssue: null,
    };
  };

  const parsePagination = ({ limit, cursor }) => {
    let parsedLimit = DEFAULT_PAGE_LIMIT;
    if (limit !== undefined && limit !== '') {
      if (!/^\d+$/.test(String(limit))) {
        throw auditError('limit must be a positive integer between 1 and 100.', 400);
      }
      parsedLimit = Number(limit);
      if (parsedLimit < 1 || parsedLimit > MAX_PAGE_LIMIT) {
        throw auditError('limit must be between 1 and 100.', 400);
      }
    }

    let parsedCursor = 0;
    if (cursor !== undefined && cursor !== '') {
      if (!/^\d+$/.test(String(cursor))) {
        throw auditError('cursor must be a non-negative integer sequence number.', 400);
      }
      parsedCursor = Number(cursor);
    }

    return { limit: parsedLimit, cursor: parsedCursor };
  };

  const assertDocumentOwnerForAudit = async ({ documentId, ownerId }) => {
    if (typeof documentId !== 'string' || !mongoose.isValidObjectId(documentId)) {
      throw auditError('Invalid document ID', 400);
    }

    const document = await documentRepo.findOwnedById(documentId, ownerId);
    if (!document) {
      await recordDenialBestEffort({
        action: 'document.access_denied',
        actorId: ownerId,
        documentId,
        metadata: { operation: 'audit.read', reason: 'not_owner_or_not_found' },
      });
      throw auditError('Document not found', 404);
    }

    return document;
  };

  const getDocumentAuditHistory = async ({ documentId, ownerId, limit, cursor }) => {
    const pagination = parsePagination({ limit, cursor });
    await assertDocumentOwnerForAudit({ documentId, ownerId });

    const page = await auditRepo.findByDocumentId({
      documentId,
      limit: pagination.limit,
      afterSeq: pagination.cursor,
    });

    return {
      documentId,
      events: page.events,
      pagination: {
        limit: pagination.limit,
        cursor: pagination.cursor,
        nextCursor: page.nextCursor,
        hasMore: page.hasMore,
        totalCount: page.totalCount,
      },
    };
  };

  const verifyDocumentAuditChain = async ({ documentId, ownerId }) => {
    await assertDocumentOwnerForAudit({ documentId, ownerId });

    const [verification, documentEventCount] = await Promise.all([
      verifyChain(),
      auditRepo.countByDocumentId(documentId),
    ]);

    return {
      ...verification,
      documentId,
      documentEventCount,
    };
  };

  return {
    recordEvent,
    recordDenialBestEffort,
    verifyChain,
    getDocumentAuditHistory,
    verifyDocumentAuditChain,
  };
};

module.exports = {
  DEFAULT_PAGE_LIMIT,
  MAX_PAGE_LIMIT,
  createAuditService,
};
