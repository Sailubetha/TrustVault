const mongoose = require('mongoose');

const SHARE_PERMISSIONS = ['view', 'download'];

const sanitizeShareJSON = (_doc, ret) => {
  ret.id = ret._id ? String(ret._id) : undefined;
  ret.documentId = ret.documentId ? String(ret.documentId) : undefined;
  ret.ownerId = ret.ownerId ? String(ret.ownerId) : undefined;
  ret.recipientId = ret.recipientId ? String(ret.recipientId) : undefined;
  delete ret._id;
  delete ret.__v;
  return ret;
};

const shareSchema = new mongoose.Schema(
  {
    documentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Document',
      required: [true, 'documentId is required'],
      index: true,
    },
    ownerId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'ownerId is required'],
      index: true,
    },
    recipientId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'recipientId is required'],
      index: true,
    },
    permission: {
      type: String,
      required: [true, 'permission is required'],
      enum: {
        values: SHARE_PERMISSIONS,
        message: 'Permission must be either view or download',
      },
    },
  },
  {
    timestamps: true,
    toJSON: { transform: sanitizeShareJSON },
    toObject: { transform: sanitizeShareJSON },
  }
);

shareSchema.index({ documentId: 1, recipientId: 1 }, { unique: true });
shareSchema.index({ recipientId: 1, createdAt: -1 });

const Share = mongoose.model('Share', shareSchema);

module.exports = {
  Share,
  SHARE_PERMISSIONS,
};
