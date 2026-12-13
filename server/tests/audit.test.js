const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const mongoose = require('mongoose');
const request = require('supertest');
const { createApp } = require('../src/app');
const { GENESIS_HASH } = require('../src/models/AuditChainHead');
const { createAuditService } = require('../src/services/auditService');
const { createStorageService } = require('../src/services/storageService');
const {
  buildCanonicalEventPayload,
  computeEntryHash,
  verifyEventCrypto,
} = require('../src/utils/auditCrypto');
const {
  TestSessionStore,
  InMemoryUserRepository,
  InMemoryDocumentRepository,
  InMemoryShareRepository,
  InMemoryAuditRepository,
  FakeSupabaseClient,
  TEST_SESSION_SECRET,
  TEST_AUDIT_HMAC_SECRET,
} = require('./helpers/inMemoryStores');

const TWO_PAGE_PDF = Buffer.from(
  '%PDF-1.4\n' +
    '1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n' +
    '2 0 obj<</Type/Pages/Count 2/Kids[3 0 R 4 0 R]>>endobj\n' +
    '3 0 obj<</Type/Page/MediaBox[0 0 200 200]/Parent 2 0 R>>endobj\n' +
    '4 0 obj<</Type/Page/MediaBox[0 0 200 200]/Parent 2 0 R>>endobj\n' +
    'xref\n0 5\n' +
    '0000000000 65535 f \n' +
    '0000000009 00000 n \n' +
    '0000000056 00000 n \n' +
    '0000000118 00000 n \n' +
    '0000000181 00000 n \n' +
    'trailer<</Size 5/Root 1 0 R>>\nstartxref\n244\n%%EOF\n',
  'ascii'
);

const buildAuditContext = (overrides = {}) => {
  const sessionStore = new TestSessionStore();
  const userRepo = new InMemoryUserRepository();
  const documentRepo = new InMemoryDocumentRepository();
  const shareRepo = new InMemoryShareRepository();
  const auditRepo = new InMemoryAuditRepository();
  const fakeSupabase = new FakeSupabaseClient();
  const storageService = createStorageService({
    bucketName: 'trustvault-documents',
    client: fakeSupabase,
  });

  const auditService = createAuditService({
    auditRepo,
    documentRepo,
    hmacSecret: overrides.hmacSecret ?? TEST_AUDIT_HMAC_SECRET,
  });

  const app = createApp({
    clientUrl: 'http://localhost:5173',
    isProduction: false,
    sessionSecret: TEST_SESSION_SECRET,
    auditHmacSecret: overrides.hmacSecret ?? TEST_AUDIT_HMAC_SECRET,
    cookieSameSite: 'lax',
    sessionStore,
    userRepo,
    documentRepo,
    shareRepo,
    auditRepo,
    auditService,
    storageService,
    bcryptCost: 4,
    rateLimitConfig: {
      windowMs: 60_000,
      loginLimit: 100,
      registerLimit: 100,
      csrfLimit: 200,
    },
  });

  return {
    app,
    userRepo,
    documentRepo,
    shareRepo,
    auditRepo,
    auditService,
    fakeSupabase,
  };
};

const registerUser = async (app, { name, email, password }) => {
  const agent = request.agent(app);
  const csrfRes = await agent.get('/api/auth/csrf-token');
  assert.equal(csrfRes.status, 200);

  const regRes = await agent
    .post('/api/auth/register')
    .set('X-CSRF-Token', csrfRes.body.csrfToken)
    .send({ name, email, password });

  assert.equal(regRes.status, 201);
  return {
    agent,
    user: regRes.body.user,
    csrfToken: regRes.body.csrfToken,
  };
};

describe('Tamper-Evident Audit Logging (Phase 4)', () => {
  it('fails safely if AUDIT_HMAC_SECRET is missing', async () => {
    const auditRepo = new InMemoryAuditRepository();
    const documentRepo = new InMemoryDocumentRepository();
    const service = createAuditService({
      auditRepo,
      documentRepo,
      hmacSecret: '',
    });

    await assert.rejects(
      () => service.recordEvent({ action: 'auth.login', actorId: new mongoose.Types.ObjectId().toString() }),
      (err) => {
        assert.equal(err.statusCode, 500);
        assert.match(err.message, /AUDIT_HMAC_SECRET/);
        return true;
      }
    );
  });

  it('creates hash-chained events with valid SHA-256, HMAC, and genesis linkage', async () => {
    const { auditService, auditRepo } = buildAuditContext();
    const userId = new mongoose.Types.ObjectId().toString();
    const docId = new mongoose.Types.ObjectId().toString();

    const e1 = await auditService.recordEvent({
      action: 'auth.login',
      actorId: userId,
      metadata: { email: 'alice@example.com' },
    });
    const e2 = await auditService.recordEvent({
      action: 'document.uploaded',
      actorId: userId,
      documentId: docId,
      metadata: { originalName: 'file.pdf', size: 100 },
    });
    const e3 = await auditService.recordEvent({
      action: 'document.downloaded',
      actorId: userId,
      documentId: docId,
      metadata: { role: 'owner' },
    });

    assert.equal(e1.seq, 1);
    assert.equal(e1.prevHash, GENESIS_HASH);
    assert.equal(e2.seq, 2);
    assert.equal(e2.prevHash, e1.entryHash);
    assert.equal(e3.seq, 3);
    assert.equal(e3.prevHash, e2.entryHash);

    for (const ev of [e1, e2, e3]) {
      const check = verifyEventCrypto({ event: ev, hmacSecret: TEST_AUDIT_HMAC_SECRET });
      assert.equal(check.hashValid, true);
      assert.equal(check.hmacValid, true);
    }

    assert.equal(auditRepo.head.lastSeq, 3);
    assert.equal(auditRepo.head.lastHash, e3.entryHash);

    const verification = await auditService.verifyChain();
    assert.equal(verification.valid, true);
    assert.equal(verification.checkedEvents, 3);
    assert.equal(verification.headSeq, 3);
    assert.equal(verification.firstIssue, null);
  });

  it('handles concurrent audit appends and conflict retries safely without sequence forks', async () => {
    const { auditService, auditRepo } = buildAuditContext();
    const actorId = new mongoose.Types.ObjectId().toString();
    const docId = new mongoose.Types.ObjectId().toString();

    auditRepo.simulateConflictOnce = true;

    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        auditService.recordEvent({
          action: 'document.viewed',
          actorId,
          documentId: docId,
          metadata: { pageNumber: i + 1 },
        })
      )
    );

    const seqs = results.map((r) => r.seq);
    assert.deepEqual(
      seqs,
      Array.from({ length: 20 }, (_, i) => i + 1)
    );

    const verification = await auditService.verifyChain();
    assert.equal(verification.valid, true);
    assert.equal(verification.checkedEvents, 20);
    assert.equal(verification.headSeq, 20);
  });

  it('detects tampered payloads, invalid HMACs, missing events, altered prevHash, duplicate seq, and bad chain head', async () => {
    const seedEvents = async () => {
      const ctx = buildAuditContext();
      const actorId = new mongoose.Types.ObjectId().toString();
      const docId = new mongoose.Types.ObjectId().toString();
      await ctx.auditService.recordEvent({ action: 'auth.login', actorId });
      await ctx.auditService.recordEvent({ action: 'document.uploaded', actorId, documentId: docId });
      await ctx.auditService.recordEvent({ action: 'document.downloaded', actorId, documentId: docId });
      return ctx;
    };

    // 1. Tampered event payload -> HASH_MISMATCH
    {
      const { auditService, auditRepo } = await seedEvents();
      auditRepo.events[1].action = 'document.deleted';
      const v = await auditService.verifyChain();
      assert.equal(v.valid, false);
      assert.equal(v.firstIssue.type, 'HASH_MISMATCH');
      assert.equal(v.firstIssue.seq, 2);
    }

    // 2. Recomputed hash without HMAC secret (invalid HMAC) -> HMAC_MISMATCH
    {
      const { auditService, auditRepo } = await seedEvents();
      const target = auditRepo.events[1];
      target.action = 'document.deleted';
      const canonical = buildCanonicalEventPayload(target);
      target.entryHash = computeEntryHash(canonical);
      // Fix downstream prevHash/head hashes without valid HMAC secret to isolate HMAC check
      auditRepo.events[2].prevHash = target.entryHash;
      const v = await auditService.verifyChain();
      assert.equal(v.valid, false);
      assert.equal(v.firstIssue.type, 'HMAC_MISMATCH');
      assert.equal(v.firstIssue.seq, 2);
    }

    // 3. Missing middle event -> SEQUENCE_GAP
    {
      const { auditService, auditRepo } = await seedEvents();
      auditRepo.events.splice(1, 1);
      const v = await auditService.verifyChain();
      assert.equal(v.valid, false);
      assert.equal(v.firstIssue.type, 'SEQUENCE_GAP');
      assert.equal(v.firstIssue.seq, 2);
    }

    // 4. Altered prevHash -> PREV_HASH_MISMATCH
    {
      const { auditService, auditRepo } = await seedEvents();
      auditRepo.events[1].prevHash = 'f'.repeat(64);
      const v = await auditService.verifyChain();
      assert.equal(v.valid, false);
      assert.equal(v.firstIssue.type, 'PREV_HASH_MISMATCH');
      assert.equal(v.firstIssue.seq, 2);
    }

    // 5. Duplicate sequence number -> DUPLICATE_SEQUENCE
    {
      const { auditService, auditRepo } = await seedEvents();
      auditRepo.events.push({ ...auditRepo.events[1] });
      const v = await auditService.verifyChain();
      assert.equal(v.valid, false);
      assert.equal(v.firstIssue.type, 'DUPLICATE_SEQUENCE');
      assert.equal(v.firstIssue.seq, 2);
    }

    // 6. Incorrect chain head (e.g., tail deletion or tampered head) -> HEAD_MISMATCH
    {
      const { auditService, auditRepo } = await seedEvents();
      auditRepo.events.pop(); // Delete final event #3 while head still points to seq 3
      const v = await auditService.verifyChain();
      assert.equal(v.valid, false);
      assert.equal(v.firstIssue.type, 'HEAD_MISMATCH');
    }
  });

  it('never stores passwords, cookies, CSRF tokens, storage paths, or secrets in audit metadata', async () => {
    const { app, auditService, auditRepo } = buildAuditContext();
    const secretPassword = 'MySuperSecretPassword#2026';

    const actor = await registerUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: secretPassword,
    });

    await actor.agent
      .post('/api/documents')
      .set('X-CSRF-Token', actor.csrfToken)
      .attach('file', TWO_PAGE_PDF, { filename: 'secret.pdf', contentType: 'application/pdf' });

    await auditService.recordEvent({
      action: 'access.denied',
      actorId: actor.user.id,
      metadata: {
        reason: 'test_scrub',
        password: secretPassword,
        passwordHash: 'hash',
        cookie: 'tv.sid=secret',
        csrfToken: actor.csrfToken,
        sessionId: 'sess-123',
        storagePath: 'owner/uuid.pdf',
        supabaseSecretKey: 'sb_secret_xyz',
        hmac: 'abcd',
        safeField: 'allowed',
      },
    });

    const serializedAll = JSON.stringify(
      auditRepo.events.map((e) => ({
        action: e.action,
        metadata: e.metadata,
      }))
    );

    assert.equal(serializedAll.includes(secretPassword), false);
    assert.equal(serializedAll.includes(actor.csrfToken), false);
    assert.equal(serializedAll.includes('tv.sid'), false);
    assert.equal(serializedAll.includes('storagePath'), false);
    assert.equal(serializedAll.includes('supabaseSecretKey'), false);
    assert.equal(serializedAll.includes(TEST_AUDIT_HMAC_SECRET), false);
    assert.equal(serializedAll.includes(TEST_SESSION_SECRET), false);

    const scrubEvent = auditRepo.events.at(-1);
    assert.deepEqual(scrubEvent.metadata, {
      reason: 'test_scrub',
      safeField: 'allowed',
    });
  });

  it('records end-to-end auth, document, share, and denial events and enforces owner-only audit history, pagination, and integrity API', async () => {
    const { app, auditService, auditRepo } = buildAuditContext();

    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'OwnerPassword123!',
    });
    const bob = await registerUser(app, {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'BobPassword123!',
    });
    const stranger = await registerUser(app, {
      name: 'Stranger',
      email: 'stranger@example.com',
      password: 'StrangerPassword123!',
    });

    // Wrong-password login generates access.denied
    await request(app)
      .post('/api/auth/login')
      .set('X-CSRF-Token', (await request(app).get('/api/auth/csrf-token')).body.csrfToken)
      .send({ email: 'owner@example.com', password: 'WrongPassword!' });

    // Login
    const loginAgent = request.agent(app);
    const loginCsrf = await loginAgent.get('/api/auth/csrf-token');
    const loginRes = await loginAgent
      .post('/api/auth/login')
      .set('X-CSRF-Token', loginCsrf.body.csrfToken)
      .send({ email: 'owner@example.com', password: 'OwnerPassword123!' });
    assert.equal(loginRes.status, 200);
    const ownerCsrf = loginRes.body.csrfToken;

    // Upload
    const uploadRes = await loginAgent
      .post('/api/documents')
      .set('X-CSRF-Token', ownerCsrf)
      .attach('file', TWO_PAGE_PDF, { filename: 'board-pack.pdf', contentType: 'application/pdf' });
    assert.equal(uploadRes.status, 201);
    const docId = uploadRes.body.document.id;

    // Share (view), upgrade to download, downgrade to view, and revoke
    const shareRes = await loginAgent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', ownerCsrf)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(shareRes.status, 201);
    const shareId = shareRes.body.share.id;

    // Bob preview, view page 1, and denied download (view-only -> 403)
    assert.equal((await bob.agent.get(`/api/documents/${docId}/preview`)).status, 200);
    assert.equal((await bob.agent.get(`/api/documents/${docId}/preview/pages/1`)).status, 200);
    assert.equal((await bob.agent.get(`/api/documents/${docId}/download`)).status, 403);

    // Upgrade to download -> Bob downloads -> Revoke
    assert.equal(
      (
        await loginAgent
          .patch(`/api/documents/${docId}/shares/${shareId}`)
          .set('X-CSRF-Token', ownerCsrf)
          .send({ permission: 'download' })
      ).status,
      200
    );
    assert.equal((await bob.agent.get(`/api/documents/${docId}/download`)).status, 200);
    assert.equal(
      (
        await loginAgent
          .delete(`/api/documents/${docId}/shares/${shareId}`)
          .set('X-CSRF-Token', ownerCsrf)
      ).status,
      200
    );

    // Post-revocation denied access -> 404 + document.access_denied
    assert.equal((await bob.agent.get(`/api/documents/${docId}/preview`)).status, 404);

    // Unauthenticated & unauthorized audit access rejected
    assert.equal((await request(app).get(`/api/audit/documents/${docId}`)).status, 401);
    assert.equal((await bob.agent.get(`/api/audit/documents/${docId}`)).status, 404);
    assert.equal((await stranger.agent.get(`/api/audit/documents/${docId}/verify`)).status, 404);

    // Clients cannot forge or mutate audit entries via API
    assert.equal(
      (await loginAgent.post(`/api/audit/documents/${docId}`).set('X-CSRF-Token', ownerCsrf).send({ action: 'auth.login' })).status,
      404
    );

    // Owner deletes document and logs out
    assert.equal(
      (await loginAgent.delete(`/api/documents/${docId}`).set('X-CSRF-Token', ownerCsrf)).status,
      200
    );
    assert.equal(
      (await loginAgent.post('/api/auth/logout').set('X-CSRF-Token', ownerCsrf)).status,
      200
    );

    // Inspect recorded actions across global chain
    const recordedActions = auditRepo.events.map((e) => e.action);
    for (const expected of [
      'auth.registration',
      'auth.login',
      'auth.logout',
      'document.uploaded',
      'document.previewed',
      'document.viewed',
      'document.downloaded',
      'document.deleted',
      'share.created',
      'share.permission_updated',
      'share.revoked',
      'document.access_denied',
      'access.denied',
    ]) {
      assert.ok(recordedActions.includes(expected), `Expected action ${expected} to be recorded`);
    }

    // Re-register/login owner? No—query audit history BEFORE deletion or test pagination on a second doc!
    const doc2Res = await bob.agent
      .post('/api/documents')
      .set('X-CSRF-Token', bob.csrfToken)
      .attach('file', TWO_PAGE_PDF, { filename: 'bob-report.pdf', contentType: 'application/pdf' });
    assert.equal(doc2Res.status, 201);
    const doc2Id = doc2Res.body.document.id;
    assert.equal((await bob.agent.get(`/api/documents/${doc2Id}/preview`)).status, 200);
    assert.equal((await bob.agent.get(`/api/documents/${doc2Id}/preview/pages/1`)).status, 200);
    assert.equal((await bob.agent.get(`/api/documents/${doc2Id}/preview/pages/2`)).status, 200);
    assert.equal((await bob.agent.get(`/api/documents/${doc2Id}/download`)).status, 200);

    // Invalid pagination/ObjectId inputs rejected with 400
    assert.equal((await bob.agent.get('/api/audit/documents/invalid-id')).status, 400);
    assert.equal((await bob.agent.get(`/api/audit/documents/${doc2Id}?limit=0`)).status, 400);
    assert.equal((await bob.agent.get(`/api/audit/documents/${doc2Id}?limit=101`)).status, 400);
    assert.equal((await bob.agent.get(`/api/audit/documents/${doc2Id}?cursor=abc`)).status, 400);

    // Paginated chronological retrieval
    const page1 = await bob.agent.get(`/api/audit/documents/${doc2Id}?limit=2`);
    assert.equal(page1.status, 200);
    assert.equal(page1.body.events.length, 2);
    assert.equal(page1.body.pagination.hasMore, true);
    assert.equal(page1.body.pagination.totalCount, 5);
    assert.ok(page1.body.events[0].seq < page1.body.events[1].seq);

    const page2 = await bob.agent.get(
      `/api/audit/documents/${doc2Id}?limit=2&cursor=${page1.body.pagination.nextCursor}`
    );
    assert.equal(page2.status, 200);
    assert.equal(page2.body.events.length, 2);
    assert.ok(page2.body.events[0].seq > page1.body.events[1].seq);

    const page3 = await bob.agent.get(
      `/api/audit/documents/${doc2Id}?limit=2&cursor=${page2.body.pagination.nextCursor}`
    );
    assert.equal(page3.status, 200);
    assert.equal(page3.body.events.length, 1);
    assert.equal(page3.body.pagination.hasMore, false);
    assert.equal(page3.body.pagination.nextCursor, null);

    // Integrity verification endpoint returns valid=true and never exposes HMAC secret
    const verifyRes = await bob.agent.get(`/api/audit/documents/${doc2Id}/verify`);
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.body.verification.valid, true);
    assert.equal(verifyRes.body.verification.documentEventCount, 5);
    assert.equal(JSON.stringify(verifyRes.body).includes(TEST_AUDIT_HMAC_SECRET), false);

    // Direct chain verification also passes
    const globalVerify = await auditService.verifyChain();
    assert.equal(globalVerify.valid, true);
  });

  it('enforces fail-closed policy when audit persistence fails on mutations and accesses, while still denying unauthorized requests', async () => {
    const { app, documentRepo, shareRepo, auditRepo, fakeSupabase } = buildAuditContext();
    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'OwnerPassword123!',
    });
    const bob = await registerUser(app, {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'BobPassword123!',
    });

    // 1. Upload fails closed and rolls back metadata + storage blob
    auditRepo.failNextAppend = true;
    const failedUpload = await owner.agent
      .post('/api/documents')
      .set('X-CSRF-Token', owner.csrfToken)
      .attach('file', TWO_PAGE_PDF, { filename: 'fail.pdf', contentType: 'application/pdf' });
    assert.equal(failedUpload.status, 500);
    assert.equal(documentRepo.records.size, 0);
    assert.equal(fakeSupabase.objects.size, 0);

    // Successful upload for subsequent checks
    const okUpload = await owner.agent
      .post('/api/documents')
      .set('X-CSRF-Token', owner.csrfToken)
      .attach('file', TWO_PAGE_PDF, { filename: 'ok.pdf', contentType: 'application/pdf' });
    assert.equal(okUpload.status, 201);
    const docId = okUpload.body.document.id;

    // 2. Share create fails closed and rolls back Share record
    auditRepo.failNextAppend = true;
    const failedShare = await owner.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(failedShare.status, 500);
    assert.equal(shareRepo.records.size, 0);

    // Create valid share
    const okShare = await owner.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(okShare.status, 201);
    const shareId = okShare.body.share.id;

    // 3. Share permission update fails closed and preserves previous permission
    auditRepo.failNextAppend = true;
    const failedUpdate = await owner.agent
      .patch(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ permission: 'download' });
    assert.equal(failedUpdate.status, 500);
    assert.equal(shareRepo.records.get(shareId).permission, 'view');

    // 4. Share revoke fails closed and preserves Share record
    auditRepo.failNextAppend = true;
    const failedRevoke = await owner.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', owner.csrfToken);
    assert.equal(failedRevoke.status, 500);
    assert.equal(shareRepo.records.size, 1);

    // 5. Download & page view fail closed when audit fails (no document content sent)
    auditRepo.failNextAppend = true;
    const failedDownload = await owner.agent.get(`/api/documents/${docId}/download`);
    assert.equal(failedDownload.status, 500);

    auditRepo.failNextAppend = true;
    const failedView = await bob.agent.get(`/api/documents/${docId}/preview/pages/1`);
    assert.equal(failedView.status, 500);

    // 6. Denied access attempts STILL deny (403/404) even if audit persistence fails
    auditRepo.failNextAppend = true;
    const stillDenied = await bob.agent.get(`/api/documents/${docId}/download`);
    assert.equal(stillDenied.status, 403);
  });
});
