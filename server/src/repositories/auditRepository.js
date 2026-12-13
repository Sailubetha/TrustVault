const mongoose = require('mongoose');
const { AuditEvent } = require('../models/AuditEvent');
const {
  AuditChainHead,
  GENESIS_HASH,
  GLOBAL_CHAIN_ID,
} = require('../models/AuditChainHead');

const MAX_TRANSACTION_RETRIES = 5;

const toPublicAuditEvent = (doc) => {
  if (!doc) return null;
  if (typeof doc.toJSON === 'function') {
    return doc.toJSON();
  }
  return {
    id: String(doc._id || doc.id),
    eventId: doc.eventId,
    seq: doc.seq,
    action: doc.action,
    actorId: doc.actorId ? String(doc.actorId) : null,
    documentId: doc.documentId ? String(doc.documentId) : null,
    recipientId: doc.recipientId ? String(doc.recipientId) : null,
    timestamp: doc.timestamp,
    metadata: doc.metadata || {},
    prevHash: doc.prevHash,
    entryHash: doc.entryHash,
    hmac: doc.hmac,
  };
};

const isRetryableError = (error) => {
  if (!error) return false;
  if (typeof error.hasErrorLabel === 'function' && error.hasErrorLabel('TransientTransactionError')) {
    return true;
  }
  return error.code === 11000 || error.code === 112 || error.codeName === 'WriteConflict';
};

// Serializes in-process appends to prevent local race bursts while MongoDB transactions protect across instances.
let appendMutex = Promise.resolve();

const runSerialized = (fn) => {
  const next = appendMutex.then(fn, fn);
  appendMutex = next.catch(() => {});
  return next;
};

const auditRepository = {
  async appendAtomic(buildEvent) {
    return runSerialized(async () => {
      let lastError = null;

      for (let attempt = 0; attempt < MAX_TRANSACTION_RETRIES; attempt += 1) {
        const session = await mongoose.startSession();
        try {
          let createdEvent = null;

          await session.withTransaction(async () => {
            let head = await AuditChainHead.findById(GLOBAL_CHAIN_ID).session(session);
            if (!head) {
              await AuditChainHead.create(
                [{ _id: GLOBAL_CHAIN_ID, lastSeq: 0, lastHash: GENESIS_HASH, updatedAt: new Date() }],
                { session }
              );
              head = await AuditChainHead.findById(GLOBAL_CHAIN_ID).session(session);
            }

            const nextSeq = head.lastSeq + 1;
            const prevHash = head.lastHash;
            const eventData = buildEvent({ seq: nextSeq, prevHash });

            const [inserted] = await AuditEvent.create([eventData], { session });

            const updatedHead = await AuditChainHead.findOneAndUpdate(
              { _id: GLOBAL_CHAIN_ID, lastSeq: head.lastSeq },
              {
                $set: {
                  lastSeq: nextSeq,
                  lastHash: eventData.entryHash,
                  updatedAt: eventData.timestamp,
                },
              },
              { session, returnDocument: 'after' }
            );

            if (!updatedHead) {
              const conflict = new Error('Concurrent audit chain head modification');
              conflict.code = 112;
              throw conflict;
            }

            createdEvent = toPublicAuditEvent(inserted);
          });

          return createdEvent;
        } catch (error) {
          lastError = error;
          if (!isRetryableError(error) || attempt === MAX_TRANSACTION_RETRIES - 1) {
            throw error;
          }
        } finally {
          await session.endSession();
        }
      }

      throw lastError;
    });
  },

  async findByDocumentId({ documentId, limit = 25, afterSeq = 0 }) {
    if (!mongoose.isValidObjectId(documentId)) {
      return { events: [], totalCount: 0, hasMore: false, nextCursor: null };
    }

    const query = { documentId };
    if (afterSeq > 0) {
      query.seq = { $gt: afterSeq };
    }

    const [rows, totalCount] = await Promise.all([
      AuditEvent.find(query)
        .sort({ seq: 1 })
        .limit(limit + 1),
      AuditEvent.countDocuments({ documentId }),
    ]);

    const hasMore = rows.length > limit;
    const sliced = hasMore ? rows.slice(0, limit) : rows;
    const events = sliced.map(toPublicAuditEvent);
    const nextCursor = hasMore && events.length > 0 ? events[events.length - 1].seq : null;

    return {
      events,
      totalCount,
      hasMore,
      nextCursor,
    };
  },

  async countByDocumentId(documentId) {
    if (!mongoose.isValidObjectId(documentId)) {
      return 0;
    }
    return AuditEvent.countDocuments({ documentId });
  },

  async getChainForVerification() {
    const [head, events] = await Promise.all([
      AuditChainHead.findById(GLOBAL_CHAIN_ID).lean(),
      AuditEvent.find({}).sort({ seq: 1 }).lean(),
    ]);

    return {
      head: head || null,
      events: events.map(toPublicAuditEvent),
    };
  },
};

module.exports = auditRepository;
