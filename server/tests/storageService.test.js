const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  buildStoragePath,
  createStorageService,
} = require('../src/services/storageService');
const { FakeSupabaseClient } = require('./helpers/inMemoryStores');

describe('Supabase Storage service (isolated fake client)', () => {
  it('generates server-side storage paths from ownerId and UUID without user filenames', () => {
    const path1 = buildStoragePath('65f1a2b3c4d5e6f7a8b9c0d1', 'application/pdf');
    const path2 = buildStoragePath('65f1a2b3c4d5e6f7a8b9c0d1', 'application/pdf');

    assert.match(
      path1,
      /^65f1a2b3c4d5e6f7a8b9c0d1\/[0-9a-f-]{36}\.pdf$/
    );
    assert.notEqual(path1, path2);
  });

  it('fails safely if configured bucket is missing or public', async () => {
    const missingBucketClient = new FakeSupabaseClient({ bucketMissing: true });
    const missingService = createStorageService({
      bucketName: 'trustvault-documents',
      client: missingBucketClient,
    });

    await assert.rejects(
      () => missingService.verifyPrivateBucket(),
      (err) => {
        assert.equal(err.statusCode, 503);
        assert.match(err.message, /could not be verified/i);
        return true;
      }
    );

    const publicBucketClient = new FakeSupabaseClient({ bucketPublic: true });
    const publicService = createStorageService({
      bucketName: 'trustvault-documents',
      client: publicBucketClient,
    });

    await assert.rejects(
      () =>
        publicService.uploadObject({
          ownerId: '65f1a2b3c4d5e6f7a8b9c0d1',
          buffer: Buffer.from('hello'),
          mimeType: 'text/plain',
        }),
      (err) => {
        assert.equal(err.statusCode, 503);
        assert.match(err.message, /must be private/i);
        return true;
      }
    );
    assert.equal(publicBucketClient.uploadCalls.length, 0);
  });

  it('uploads with upsert: false, downloads buffer, and deletes object', async () => {
    const fakeClient = new FakeSupabaseClient();
    const service = createStorageService({
      bucketName: 'trustvault-documents',
      client: fakeClient,
    });

    const payload = Buffer.from('private document payload', 'utf8');
    const { storagePath } = await service.uploadObject({
      ownerId: '65f1a2b3c4d5e6f7a8b9c0d1',
      buffer: payload,
      mimeType: 'text/plain',
    });

    assert.equal(fakeClient.uploadCalls.length, 1);
    assert.equal(fakeClient.uploadCalls[0].opts.upsert, false);
    assert.equal(fakeClient.uploadCalls[0].opts.contentType, 'text/plain');

    const downloaded = await service.downloadObject(storagePath);
    assert.equal(downloaded.equals(payload), true);

    await service.deleteObject(storagePath);
    assert.equal(fakeClient.objects.has(storagePath), false);
  });
});
