const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { Document, MAX_FILE_SIZE_BYTES } = require('../src/models/Document');

describe('Document Mongoose model', () => {
  it('strips storagePath, __v, and formats id/ownerId in JSON and Object serialization', async () => {
    const ownerId = new mongoose.Types.ObjectId();
    const doc = new Document({
      ownerId,
      originalName: 'quarterly-report.pdf',
      storagePath: `${ownerId}/random-uuid.pdf`,
      mimeType: 'application/pdf',
      size: 2048,
      sha256: 'a'.repeat(64),
    });

    await doc.validate();

    const json = doc.toJSON();
    assert.equal(typeof json.id, 'string');
    assert.equal(json.ownerId, String(ownerId));
    assert.equal(json.originalName, 'quarterly-report.pdf');
    assert.equal(json.mimeType, 'application/pdf');
    assert.equal(json.size, 2048);
    assert.equal(json.sha256, 'a'.repeat(64));
    assert.equal(json.storagePath, undefined);
    assert.equal(json._id, undefined);
    assert.equal(json.__v, undefined);

    const obj = doc.toObject();
    assert.equal(obj.storagePath, undefined);
  });

  it('marks storagePath as select: false and unique, and indexes ownerId', () => {
    const storagePath = Document.schema.path('storagePath');
    assert.equal(storagePath.options.select, false);
    assert.equal(storagePath.options.unique, true);

    const ownerPath = Document.schema.path('ownerId');
    assert.equal(ownerPath.options.index, true);
    assert.equal(Document.schema.options.timestamps, true);
  });

  it('rejects unsupported MIME types, invalid sha256, and out-of-range sizes', async () => {
    const ownerId = new mongoose.Types.ObjectId();
    const invalid = new Document({
      ownerId,
      originalName: 'payload.exe',
      storagePath: `${ownerId}/bad.exe`,
      mimeType: 'application/x-msdownload',
      size: MAX_FILE_SIZE_BYTES + 1,
      sha256: 'not-a-sha256',
    });

    await assert.rejects(
      () => invalid.validate(),
      (err) => {
        assert.ok(err.errors.mimeType);
        assert.ok(err.errors.size);
        assert.ok(err.errors.sha256);
        return true;
      }
    );
  });
});
