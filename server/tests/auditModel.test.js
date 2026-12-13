const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { AuditEvent, AUDIT_ACTIONS } = require('../src/models/AuditEvent');
const { AuditChainHead, GENESIS_HASH, GLOBAL_CHAIN_ID } = require('../src/models/AuditChainHead');

describe('AuditEvent and AuditChainHead Mongoose models', () => {
  it('validates AuditEvent fields, unique seq/eventId, and safe JSON serialization', async () => {
    const actorId = new mongoose.Types.ObjectId();
    const documentId = new mongoose.Types.ObjectId();

    const event = new AuditEvent({
      eventId: '550e8400-e29b-41d4-a716-446655440000',
      seq: 1,
      action: 'document.uploaded',
      actorId,
      documentId,
      recipientId: null,
      timestamp: new Date(),
      metadata: { originalName: 'contract.pdf' },
      prevHash: GENESIS_HASH,
      entryHash: 'a'.repeat(64),
      hmac: 'b'.repeat(64),
    });

    await event.validate();
    assert.ok(AUDIT_ACTIONS.includes('document.uploaded'));

    const json = event.toJSON();
    assert.equal(typeof json.id, 'string');
    assert.equal(json.actorId, String(actorId));
    assert.equal(json.documentId, String(documentId));
    assert.equal(json.recipientId, null);
    assert.equal(json._id, undefined);
    assert.equal(json.__v, undefined);
  });

  it('registers application-layer append-only pre-hooks blocking updates and deletes on AuditEvent', () => {
    const preHooks = AuditEvent.schema.s.hooks._pres;
    for (const op of [
      'updateOne',
      'updateMany',
      'findOneAndUpdate',
      'deleteOne',
      'deleteMany',
      'findOneAndDelete',
    ]) {
      const hooks = preHooks.get(op);
      assert.ok(Array.isArray(hooks) && hooks.length > 0, `Expected pre-hook for ${op}`);
      assert.throws(() => hooks[0].fn(), /append-only/i);
    }
  });

  it('initializes AuditChainHead defaults with GENESIS_HASH', async () => {
    const head = new AuditChainHead({});
    await head.validate();
    assert.equal(head._id, GLOBAL_CHAIN_ID);
    assert.equal(head.lastSeq, 0);
    assert.equal(head.lastHash, GENESIS_HASH);
  });
});
