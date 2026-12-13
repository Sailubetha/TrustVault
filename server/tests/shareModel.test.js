const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { Share, SHARE_PERMISSIONS } = require('../src/models/Share');

describe('Share Mongoose model', () => {
  it('validates supported permissions and formats JSON/Object output safely', async () => {
    assert.deepEqual(SHARE_PERMISSIONS, ['view', 'download']);

    const documentId = new mongoose.Types.ObjectId();
    const ownerId = new mongoose.Types.ObjectId();
    const recipientId = new mongoose.Types.ObjectId();

    const share = new Share({
      documentId,
      ownerId,
      recipientId,
      permission: 'view',
    });

    await share.validate();

    const json = share.toJSON();
    assert.equal(typeof json.id, 'string');
    assert.equal(json.documentId, String(documentId));
    assert.equal(json.ownerId, String(ownerId));
    assert.equal(json.recipientId, String(recipientId));
    assert.equal(json.permission, 'view');
    assert.equal(json._id, undefined);
    assert.equal(json.__v, undefined);
  });

  it('defines a compound unique index on (documentId, recipientId) and rejects invalid permissions', async () => {
    const indexes = Share.schema.indexes();
    const uniquePair = indexes.find(
      ([fields, opts]) =>
        fields.documentId === 1 && fields.recipientId === 1 && opts?.unique === true
    );
    assert.ok(uniquePair);

    const invalid = new Share({
      documentId: new mongoose.Types.ObjectId(),
      ownerId: new mongoose.Types.ObjectId(),
      recipientId: new mongoose.Types.ObjectId(),
      permission: 'admin',
    });

    await assert.rejects(
      () => invalid.validate(),
      (err) => {
        assert.ok(err.errors.permission);
        return true;
      }
    );
  });
});
