const crypto = require('crypto');
const session = require('express-session');
const { User } = require('../../src/models/User');
const { Document } = require('../../src/models/Document');
const { Share } = require('../../src/models/Share');
const { AuditEvent } = require('../../src/models/AuditEvent');
const { GENESIS_HASH, GLOBAL_CHAIN_ID } = require('../../src/models/AuditChainHead');

/**
 * Isolated express-session Store for offline unit/Supertest testing.
 * Never used in application source code.
 */
class TestSessionStore extends session.Store {
  constructor() {
    super();
    this.sessions = new Map();
  }

  get(sid, callback) {
    const raw = this.sessions.get(sid);
    if (!raw) return callback(null, null);
    try {
      return callback(null, JSON.parse(raw));
    } catch (err) {
      return callback(err);
    }
  }

  set(sid, sess, callback) {
    try {
      this.sessions.set(sid, JSON.stringify(sess));
      return callback && callback(null);
    } catch (err) {
      return callback && callback(err);
    }
  }

  destroy(sid, callback) {
    this.sessions.delete(sid);
    return callback && callback(null);
  }

  touch(sid, sess, callback) {
    if (this.sessions.has(sid)) {
      this.sessions.set(sid, JSON.stringify(sess));
    }
    return callback && callback(null);
  }
}

/**
 * Isolated in-memory user repository backed by Mongoose User schema validation
 * for offline, repeatable Supertest suites.
 */
class InMemoryUserRepository {
  constructor() {
    this.records = new Map();
  }

  async create({ name, email, passwordHash }) {
    const doc = new User({ name, email, passwordHash });
    try {
      await doc.validate();
    } catch {
      const err = new Error('Invalid user input');
      err.statusCode = 400;
      throw err;
    }

    for (const existing of this.records.values()) {
      if (existing.email === doc.email) {
        const conflict = new Error('An account with that email already exists');
        conflict.statusCode = 409;
        conflict.code = 'DUPLICATE_EMAIL';
        throw conflict;
      }
    }

    const now = new Date();
    const stored = {
      _id: doc._id,
      id: String(doc._id),
      name: doc.name,
      email: doc.email,
      passwordHash: doc.passwordHash,
      createdAt: now,
      updatedAt: now,
    };

    this.records.set(stored.id, stored);
    return this.toPublic(stored);
  }

  async findByEmail(email) {
    const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
    for (const record of this.records.values()) {
      if (record.email === normalized) {
        return this.toPublic(record);
      }
    }
    return null;
  }

  async findByEmailWithPasswordHash(email) {
    const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
    for (const record of this.records.values()) {
      if (record.email === normalized) {
        return {
          user: this.toPublic(record),
          passwordHash: record.passwordHash,
        };
      }
    }
    return null;
  }

  async findById(id) {
    const record = this.records.get(String(id));
    return record ? this.toPublic(record) : null;
  }

  getRawRecordByEmail(email) {
    const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
    for (const record of this.records.values()) {
      if (record.email === normalized) {
        return { ...record };
      }
    }
    return null;
  }

  toPublic(record) {
    return {
      id: record.id,
      name: record.name,
      email: record.email,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
    };
  }
}

const TEST_SESSION_SECRET = crypto.randomBytes(32).toString('hex');
const TEST_AUDIT_HMAC_SECRET = crypto.randomBytes(32).toString('hex');

/**
 * Isolated in-memory document repository backed by Mongoose Document validation.
 */
class InMemoryDocumentRepository {
  constructor() {
    this.records = new Map();
    this.failNextCreate = false;
    this.failNextDelete = false;
  }

  async create({ ownerId, originalName, storagePath, mimeType, size, sha256 }) {
    if (this.failNextCreate) {
      this.failNextCreate = false;
      throw new Error('Simulated database insert failure');
    }

    const doc = new Document({
      ownerId,
      originalName,
      storagePath,
      mimeType,
      size,
      sha256,
    });
    await doc.validate();

    for (const existing of this.records.values()) {
      if (existing.storagePath === doc.storagePath) {
        const conflict = new Error('Document storage path conflict');
        conflict.statusCode = 409;
        throw conflict;
      }
    }

    const now = new Date();
    const stored = {
      _id: doc._id,
      id: String(doc._id),
      ownerId: String(doc.ownerId),
      originalName: doc.originalName,
      storagePath: doc.storagePath,
      mimeType: doc.mimeType,
      size: doc.size,
      sha256: doc.sha256,
      createdAt: now,
      updatedAt: now,
    };

    this.records.set(stored.id, stored);
    return this.toPublic(stored);
  }

  async findById(id) {
    const record = this.records.get(String(id));
    if (!record) return null;
    return this.toPublic(record);
  }

  async findByIds(ids) {
    const idSet = new Set((ids || []).map((id) => String(id)));
    return Array.from(this.records.values())
      .filter((r) => idSet.has(r.id))
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => this.toPublic(r));
  }

  async findByIdWithStoragePath(id) {
    const record = this.records.get(String(id));
    if (!record) return null;
    return {
      document: this.toPublic(record),
      storagePath: record.storagePath,
    };
  }

  async findAllByOwner(ownerId) {
    return Array.from(this.records.values())
      .filter((r) => r.ownerId === String(ownerId))
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => this.toPublic(r));
  }

  async findOwnedById(id, ownerId) {
    const record = this.records.get(String(id));
    if (!record || record.ownerId !== String(ownerId)) return null;
    return this.toPublic(record);
  }

  async findOwnedByIdWithStoragePath(id, ownerId) {
    const record = this.records.get(String(id));
    if (!record || record.ownerId !== String(ownerId)) return null;
    return {
      document: this.toPublic(record),
      storagePath: record.storagePath,
    };
  }

  async deleteOwnedById(id, ownerId) {
    if (this.failNextDelete) {
      this.failNextDelete = false;
      throw new Error('Simulated database delete failure');
    }
    const record = this.records.get(String(id));
    if (!record || record.ownerId !== String(ownerId)) return null;
    this.records.delete(String(id));
    return this.toPublic(record);
  }

  toPublic(record) {
    return {
      id: record.id,
      ownerId: record.ownerId,
      originalName: record.originalName,
      mimeType: record.mimeType,
      size: record.size,
      sha256: record.sha256,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
    };
  }
}

/**
 * Fake Supabase Storage client for offline unit and Supertest tests.
 */
class FakeSupabaseClient {
  constructor(options = {}) {
    this.bucketName = options.bucketName || 'trustvault-documents';
    this.bucketPublic = Boolean(options.bucketPublic);
    this.bucketMissing = Boolean(options.bucketMissing);
    this.objects = new Map();
    this.uploadCalls = [];
    this.removedPaths = [];
    this.failUpload = false;
    this.failDownload = false;
    this.failDelete = false;

    const self = this;
    this.storage = {
      async getBucket(name) {
        if (self.bucketMissing || name !== self.bucketName) {
          return { data: null, error: { message: 'Bucket not found' } };
        }
        return {
          data: { id: name, name, public: self.bucketPublic },
          error: null,
        };
      },

      from(bucket) {
        return {
          async upload(path, buffer, opts) {
            self.uploadCalls.push({ bucket, path, opts });
            if (self.failUpload) {
              return { data: null, error: { message: 'Simulated storage upload error' } };
            }
            if (!opts?.upsert && self.objects.has(path)) {
              return { data: null, error: { message: 'Resource already exists' } };
            }
            self.objects.set(path, {
              buffer: Buffer.from(buffer),
              contentType: opts?.contentType,
            });
            return { data: { path }, error: null };
          },

          async download(path) {
            if (self.failDownload) {
              return { data: null, error: { message: 'Simulated storage download error' } };
            }
            const entry = self.objects.get(path);
            if (!entry) {
              return { data: null, error: { message: 'Object not found' } };
            }
            return {
              data: new Blob([entry.buffer]),
              error: null,
            };
          },

          async remove(paths) {
            if (self.failDelete) {
              return { data: null, error: { message: 'Simulated storage delete error' } };
            }
            for (const p of paths) {
              self.removedPaths.push(p);
              self.objects.delete(p);
            }
            return { data: paths, error: null };
          },

          getPublicUrl() {
            throw new Error('getPublicUrl must never be called on private storage');
          },

          createSignedUrl() {
            throw new Error('createSignedUrl must never be called for unrestricted URLs');
          },
        };
      },
    };
  }
}

/**
 * Isolated in-memory share repository backed by Mongoose Share validation.
 */
class InMemoryShareRepository {
  constructor() {
    this.records = new Map();
  }

  async create({ documentId, ownerId, recipientId, permission }) {
    const doc = new Share({ documentId, ownerId, recipientId, permission });
    await doc.validate();

    for (const existing of this.records.values()) {
      if (
        existing.documentId === String(doc.documentId) &&
        existing.recipientId === String(doc.recipientId)
      ) {
        const conflict = new Error('Document is already shared with this user');
        conflict.statusCode = 409;
        conflict.code = 'DUPLICATE_SHARE';
        throw conflict;
      }
    }

    const now = new Date();
    const stored = {
      _id: doc._id,
      id: String(doc._id),
      documentId: String(doc.documentId),
      ownerId: String(doc.ownerId),
      recipientId: String(doc.recipientId),
      permission: doc.permission,
      createdAt: now,
      updatedAt: now,
    };

    this.records.set(stored.id, stored);
    return { ...stored };
  }

  async findByDocumentAndRecipient(documentId, recipientId) {
    for (const record of this.records.values()) {
      if (
        record.documentId === String(documentId) &&
        record.recipientId === String(recipientId)
      ) {
        return { ...record };
      }
    }
    return null;
  }

  async findByIdAndOwner({ shareId, documentId, ownerId }) {
    const record = this.records.get(String(shareId));
    if (
      !record ||
      record.documentId !== String(documentId) ||
      record.ownerId !== String(ownerId)
    ) {
      return null;
    }
    return { ...record };
  }

  async findAllByDocumentAndOwner(documentId, ownerId) {
    return Array.from(this.records.values())
      .filter(
        (r) => r.documentId === String(documentId) && r.ownerId === String(ownerId)
      )
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => ({ ...r }));
  }

  async findAllByRecipient(recipientId) {
    return Array.from(this.records.values())
      .filter((r) => r.recipientId === String(recipientId))
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => ({ ...r }));
  }

  async updatePermissionByOwner({ shareId, documentId, ownerId, permission }) {
    const record = this.records.get(String(shareId));
    if (
      !record ||
      record.documentId !== String(documentId) ||
      record.ownerId !== String(ownerId)
    ) {
      return null;
    }

    const probe = new Share({
      documentId: record.documentId,
      ownerId: record.ownerId,
      recipientId: record.recipientId,
      permission,
    });
    await probe.validate();

    record.permission = permission;
    record.updatedAt = new Date();
    return { ...record };
  }

  async deleteByOwner({ shareId, documentId, ownerId }) {
    const record = this.records.get(String(shareId));
    if (
      !record ||
      record.documentId !== String(documentId) ||
      record.ownerId !== String(ownerId)
    ) {
      return null;
    }
    this.records.delete(String(shareId));
    return { ...record };
  }

  async deleteAllForDocument(documentId) {
    let count = 0;
    for (const [id, record] of this.records.entries()) {
      if (record.documentId === String(documentId)) {
        this.records.delete(id);
        count += 1;
      }
    }
    return count;
  }
}

/**
 * Isolated in-memory audit repository simulating atomic MongoDB transaction
 * chain appends, duplicate/conflict retries, and Mongoose AuditEvent validation.
 */
class InMemoryAuditRepository {
  constructor() {
    this.events = [];
    this.head = {
      _id: GLOBAL_CHAIN_ID,
      lastSeq: 0,
      lastHash: GENESIS_HASH,
      updatedAt: new Date(),
    };
    this.failNextAppend = false;
    this.simulateConflictOnce = false;
    this._mutex = Promise.resolve();
  }

  async appendAtomic(buildEvent) {
    const run = async () => {
      if (this.failNextAppend) {
        this.failNextAppend = false;
        const err = new Error('Simulated audit persistence failure');
        err.statusCode = 500;
        throw err;
      }

      for (let attempt = 0; attempt < 5; attempt += 1) {
        if (this.simulateConflictOnce) {
          this.simulateConflictOnce = false;
          continue; // Simulate WriteConflict retry before committing
        }

        const nextSeq = this.head.lastSeq + 1;
        const prevHash = this.head.lastHash;
        const eventData = buildEvent({ seq: nextSeq, prevHash });

        const doc = new AuditEvent(eventData);
        await doc.validate();

        if (this.events.some((e) => e.seq === eventData.seq)) {
          const dupErr = new Error('Duplicate audit sequence');
          dupErr.code = 11000;
          throw dupErr;
        }

        const stored = {
          _id: doc._id,
          id: String(doc._id),
          eventId: doc.eventId,
          seq: doc.seq,
          action: doc.action,
          actorId: doc.actorId ? String(doc.actorId) : null,
          documentId: doc.documentId ? String(doc.documentId) : null,
          recipientId: doc.recipientId ? String(doc.recipientId) : null,
          timestamp: doc.timestamp,
          metadata: structuredClone(doc.metadata || {}),
          prevHash: doc.prevHash,
          entryHash: doc.entryHash,
          hmac: doc.hmac,
        };

        this.events.push(stored);
        this.head = {
          _id: GLOBAL_CHAIN_ID,
          lastSeq: stored.seq,
          lastHash: stored.entryHash,
          updatedAt: stored.timestamp,
        };

        return { ...stored, metadata: structuredClone(stored.metadata) };
      }

      throw new Error('Audit append retry limit exceeded');
    };

    const next = this._mutex.then(run, run);
    this._mutex = next.catch(() => {});
    return next;
  }

  async findByDocumentId({ documentId, limit = 25, afterSeq = 0 }) {
    const allForDoc = this.events
      .filter((e) => e.documentId === String(documentId))
      .sort((a, b) => a.seq - b.seq);

    const filtered = afterSeq > 0 ? allForDoc.filter((e) => e.seq > afterSeq) : allForDoc;
    const hasMore = filtered.length > limit;
    const sliced = hasMore ? filtered.slice(0, limit) : filtered;
    const events = sliced.map((e) => ({ ...e, metadata: structuredClone(e.metadata) }));
    const nextCursor = hasMore && events.length > 0 ? events[events.length - 1].seq : null;

    return {
      events,
      totalCount: allForDoc.length,
      hasMore,
      nextCursor,
    };
  }

  async countByDocumentId(documentId) {
    return this.events.filter((e) => e.documentId === String(documentId)).length;
  }

  async getChainForVerification() {
    return {
      head: this.head ? { ...this.head } : null,
      events: this.events
        .slice()
        .sort((a, b) => a.seq - b.seq)
        .map((e) => ({ ...e, metadata: structuredClone(e.metadata) })),
    };
  }
}

module.exports = {
  TestSessionStore,
  InMemoryUserRepository,
  InMemoryDocumentRepository,
  InMemoryShareRepository,
  InMemoryAuditRepository,
  FakeSupabaseClient,
  TEST_SESSION_SECRET,
  TEST_AUDIT_HMAC_SECRET,
};
