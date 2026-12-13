const mongoose = require('mongoose');

const AUDIT_ACTIONS = [
  'document.uploaded',
  'document.viewed',
  'document.previewed',
  'document.downloaded',
  'document.deleted',
  'share.created',
  'share.permission_updated',
  'share.revoked',
  'access.denied',
  'document.access_denied',
  'share.access_denied',
  'auth.registration',
  'auth.login',
  'auth.logout',
];

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

const sanitizeAuditEventJSON = (_doc, ret) => {
  ret.id = ret._id ? String(ret._id) : undefined;
  ret.actorId = ret.actorId ? String(ret.actorId) : null;
  ret.documentId = ret.documentId ? String(ret.documentId) : null;
  ret.recipientId = ret.recipientId ? String(ret.recipientId) : null;
  delete ret._id;
  delete ret.__v;
  return ret;
};

const rejectMutation = function () {
  throw new Error('Audit events are append-only and cannot be modified or deleted.');
};

const auditEventSchema = new mongoose.Schema(
  {
    eventId: {
      type: String,
      required: true,
      unique: true,
    },
    seq: {
      type: Number,
      required: true,
      unique: true,
      min: 1,
    },
    action: {
      type: String,
      required: true,
      enum: AUDIT_ACTIONS,
      index: true,
    },
    actorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
      index: true,
    },
    documentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Document',
      default: null,
      index: true,
    },
    recipientId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    timestamp: {
      type: Date,
      required: true,
      index: true,
    },
    metadata: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
    prevHash: {
      type: String,
      required: true,
      match: SHA256_HEX_REGEX,
    },
    entryHash: {
      type: String,
      required: true,
      match: SHA256_HEX_REGEX,
    },
    hmac: {
      type: String,
      required: true,
      match: SHA256_HEX_REGEX,
    },
  },
  {
    timestamps: false,
    toJSON: { transform: sanitizeAuditEventJSON },
    toObject: { transform: sanitizeAuditEventJSON },
  }
);

auditEventSchema.index({ documentId: 1, seq: 1 });

// Application-layer append-only guards (database admins remain a separate threat boundary)
for (const hook of [
  'updateOne',
  'updateMany',
  'findOneAndUpdate',
  'findOneAndReplace',
  'replaceOne',
  'deleteOne',
  'deleteMany',
  'findOneAndDelete',
]) {
  auditEventSchema.pre(hook, rejectMutation);
}

const AuditEvent = mongoose.model('AuditEvent', auditEventSchema);

module.exports = {
  AuditEvent,
  AUDIT_ACTIONS,
  SHA256_HEX_REGEX,
};
