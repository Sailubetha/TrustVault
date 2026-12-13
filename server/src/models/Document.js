const mongoose = require('mongoose');

const ALLOWED_MIME_TYPES = ['application/pdf', 'image/png', 'image/jpeg', 'text/plain'];
const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB

const sanitizeDocumentJSON = (_doc, ret) => {
  ret.id = ret._id ? String(ret._id) : undefined;
  ret.ownerId = ret.ownerId ? String(ret.ownerId) : undefined;
  delete ret._id;
  delete ret.__v;
  delete ret.storagePath;
  return ret;
};

const documentSchema = new mongoose.Schema(
  {
    ownerId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'ownerId is required'],
      index: true,
    },
    originalName: {
      type: String,
      required: [true, 'originalName is required'],
      trim: true,
      minlength: [1, 'originalName cannot be empty'],
      maxlength: [255, 'originalName cannot exceed 255 characters'],
    },
    storagePath: {
      type: String,
      required: [true, 'storagePath is required'],
      unique: true,
      select: false,
    },
    mimeType: {
      type: String,
      required: [true, 'mimeType is required'],
      enum: {
        values: ALLOWED_MIME_TYPES,
        message: 'Unsupported document MIME type',
      },
    },
    size: {
      type: Number,
      required: [true, 'size is required'],
      min: [1, 'File cannot be empty'],
      max: [MAX_FILE_SIZE_BYTES, 'File exceeds 10 MB limit'],
    },
    sha256: {
      type: String,
      required: [true, 'sha256 is required'],
      match: [/^[a-f0-9]{64}$/, 'sha256 must be a valid 64-character hex digest'],
    },
  },
  {
    timestamps: true,
    toJSON: { transform: sanitizeDocumentJSON },
    toObject: { transform: sanitizeDocumentJSON },
  }
);

documentSchema.index({ ownerId: 1, createdAt: -1 });

const Document = mongoose.model('Document', documentSchema);

module.exports = {
  Document,
  ALLOWED_MIME_TYPES,
  MAX_FILE_SIZE_BYTES,
};
