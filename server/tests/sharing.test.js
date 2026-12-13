const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const request = require('supertest');
const { createApp } = require('../src/app');
const { createStorageService } = require('../src/services/storageService');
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

// Real two-page PDF fixture so pdfjs-dist + @napi-rs/canvas render authentic PNG pages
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

const VALID_TXT = Buffer.from('Confidential contract summary (Phase 3)', 'utf8');
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const buildSharingContext = () => {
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

  const app = createApp({
    clientUrl: 'http://localhost:5173',
    isProduction: false,
    sessionSecret: TEST_SESSION_SECRET,
    auditHmacSecret: TEST_AUDIT_HMAC_SECRET,
    cookieSameSite: 'lax',
    sessionStore,
    userRepo,
    documentRepo,
    shareRepo,
    auditRepo,
    storageService,
    bcryptCost: 4,
    rateLimitConfig: {
      windowMs: 60_000,
      loginLimit: 100,
      registerLimit: 100,
      csrfLimit: 200,
    },
  });

  return { app, userRepo, documentRepo, shareRepo, fakeSupabase };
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

const uploadSampleDoc = async (actor, buffer, filename, contentType) => {
  const res = await actor.agent
    .post('/api/documents')
    .set('X-CSRF-Token', actor.csrfToken)
    .attach('file', buffer, { filename, contentType });
  assert.equal(res.status, 201);
  return res.body.document;
};

describe('Secure Document Sharing and Revocation (Phase 3)', () => {
  it('rejects unauthenticated sharing, preview, and shared-list requests with 401', async () => {
    const { app } = buildSharingContext();
    const docId = new mongoose.Types.ObjectId().toString();
    const shareId = new mongoose.Types.ObjectId().toString();

    assert.equal((await request(app).get('/api/documents/shared-with-me')).status, 401);
    assert.equal((await request(app).get(`/api/documents/${docId}/shares`)).status, 401);
    assert.equal((await request(app).post(`/api/documents/${docId}/shares`).send({})).status, 401);
    assert.equal(
      (await request(app).patch(`/api/documents/${docId}/shares/${shareId}`).send({})).status,
      401
    );
    assert.equal(
      (await request(app).delete(`/api/documents/${docId}/shares/${shareId}`)).status,
      401
    );
    assert.equal((await request(app).get(`/api/documents/${docId}/preview`)).status, 401);
    assert.equal((await request(app).get(`/api/documents/${docId}/preview/pages/1`)).status, 401);
  });

  it('rejects missing or invalid CSRF tokens on share creation, update, and revocation', async () => {
    const { app } = buildSharingContext();
    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'Password123!',
    });
    const bob = await registerUser(app, {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'Password123!',
    });

    const doc = await uploadSampleDoc(owner, VALID_TXT, 'notes.txt', 'text/plain');

    const noCsrfShare = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(noCsrfShare.status, 403);

    const badCsrfShare = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', 'invalid-csrf')
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(badCsrfShare.status, 403);

    const created = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(created.status, 201);
    const shareId = created.body.share.id;

    assert.equal(
      (
        await owner.agent
          .patch(`/api/documents/${doc.id}/shares/${shareId}`)
          .send({ permission: 'download' })
      ).status,
      403
    );

    assert.equal(
      (
        await owner.agent
          .delete(`/api/documents/${doc.id}/shares/${shareId}`)
          .set('X-CSRF-Token', 'wrong-token')
      ).status,
      403
    );
  });

  it('allows owner to share with registered user and rejects invalid permission, missing user, self-share, and duplicate share', async () => {
    const { app } = buildSharingContext();
    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'Password123!',
    });
    const recipient = await registerUser(app, {
      name: 'Recipient',
      email: 'recipient@example.com',
      password: 'Password123!',
    });

    const doc = await uploadSampleDoc(owner, VALID_TXT, 'policy.txt', 'text/plain');

    // Invalid permission
    const badPerm = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: recipient.user.email, permission: 'admin' });
    assert.equal(badPerm.status, 400);

    // Missing/unregistered recipient
    const missingUser = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: 'ghost@example.com', permission: 'view' });
    assert.equal(missingUser.status, 404);

    // Self-sharing
    const selfShare = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: '  OWNER@example.com ', permission: 'view' });
    assert.equal(selfShare.status, 400);

    // Valid share (client-supplied spoofed ownerId/recipientId are ignored)
    const okShare = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({
        email: '  RECIPIENT@example.com ',
        permission: 'view',
        ownerId: recipient.user.id,
        recipientId: owner.user.id,
      });
    assert.equal(okShare.status, 201);
    assert.equal(okShare.body.share.permission, 'view');
    assert.equal(okShare.body.share.recipient.email, 'recipient@example.com');
    assert.equal(okShare.body.share.documentId, doc.id);

    // Duplicate share rejected safely
    const dupShare = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: recipient.user.email, permission: 'download' });
    assert.equal(dupShare.status, 409);

    // Owner can list shares
    const listRes = await owner.agent.get(`/api/documents/${doc.id}/shares`);
    assert.equal(listRes.status, 200);
    assert.equal(listRes.body.shares.length, 1);
    assert.equal(listRes.body.shares[0].id, okShare.body.share.id);
  });

  it('prevents non-owners (including recipients and third parties) from viewing, creating, updating, or revoking shares without disclosing existence', async () => {
    const { app } = buildSharingContext();
    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'Password123!',
    });
    const recipient = await registerUser(app, {
      name: 'Recipient',
      email: 'recipient@example.com',
      password: 'Password123!',
    });
    const stranger = await registerUser(app, {
      name: 'Stranger',
      email: 'stranger@example.com',
      password: 'Password123!',
    });

    const doc = await uploadSampleDoc(owner, VALID_TXT, 'nda.txt', 'text/plain');
    const shareRes = await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: recipient.user.email, permission: 'download' });
    const shareId = shareRes.body.share.id;

    // Even a download recipient cannot list/create/modify/revoke shares
    assert.equal((await recipient.agent.get(`/api/documents/${doc.id}/shares`)).status, 404);
    assert.equal(
      (
        await recipient.agent
          .post(`/api/documents/${doc.id}/shares`)
          .set('X-CSRF-Token', recipient.csrfToken)
          .send({ email: stranger.user.email, permission: 'view' })
      ).status,
      404
    );
    assert.equal(
      (
        await recipient.agent
          .patch(`/api/documents/${doc.id}/shares/${shareId}`)
          .set('X-CSRF-Token', recipient.csrfToken)
          .send({ permission: 'view' })
      ).status,
      404
    );
    assert.equal(
      (
        await recipient.agent
          .delete(`/api/documents/${doc.id}/shares/${shareId}`)
          .set('X-CSRF-Token', recipient.csrfToken)
      ).status,
      404
    );

    // Unrelated stranger gets identical 404 body as nonexistent document (no existence leak)
    const missingId = new mongoose.Types.ObjectId().toString();
    const strangerPrivate = await stranger.agent.get(`/api/documents/${doc.id}`);
    const strangerMissing = await stranger.agent.get(`/api/documents/${missingId}`);
    assert.equal(strangerPrivate.status, 404);
    assert.equal(strangerMissing.status, 404);
    assert.deepEqual(strangerPrivate.body, strangerMissing.body);

    assert.equal((await stranger.agent.get(`/api/documents/${doc.id}/preview`)).status, 404);
    assert.equal((await stranger.agent.get(`/api/documents/${doc.id}/preview/pages/1`)).status, 404);
    assert.equal((await stranger.agent.get(`/api/documents/${doc.id}/download`)).status, 404);
    assert.equal(
      (
        await stranger.agent
          .post(`/api/documents/${doc.id}/shares`)
          .set('X-CSRF-Token', stranger.csrfToken)
          .send({ email: recipient.user.email, permission: 'view' })
      ).status,
      404
    );
  });

  it('enforces view vs download separation, serves server-rendered PDF PNG pages, and applies permission updates immediately', async () => {
    const { app } = buildSharingContext();
    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'Password123!',
    });
    const bob = await registerUser(app, {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'Password123!',
    });

    const pdfDoc = await uploadSampleDoc(owner, TWO_PAGE_PDF, 'deck.pdf', 'application/pdf');
    const txtDoc = await uploadSampleDoc(owner, VALID_TXT, 'memo.txt', 'text/plain');

    // Share PDF and TXT with Bob as view-only
    const pdfShareRes = await owner.agent
      .post(`/api/documents/${pdfDoc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(pdfShareRes.status, 201);
    const pdfShareId = pdfShareRes.body.share.id;

    const txtShareRes = await owner.agent
      .post(`/api/documents/${txtDoc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(txtShareRes.status, 201);

    // Recipient can list shared documents without exposing storagePath or storage URLs
    const sharedList = await bob.agent.get('/api/documents/shared-with-me');
    assert.equal(sharedList.status, 200);
    assert.equal(sharedList.body.documents.length, 2);
    for (const item of sharedList.body.documents) {
      assert.equal(item.permission, 'view');
      assert.equal(item.canDownload, false);
      assert.equal(item.document.storagePath, undefined);
      assert.equal(item.document.url, undefined);
      assert.equal(item.owner.email, 'owner@example.com');
    }

    // View-only recipient CANNOT download original PDF or TXT
    const bobDownloadPdf = await bob.agent.get(`/api/documents/${pdfDoc.id}/download`);
    assert.equal(bobDownloadPdf.status, 403);
    assert.equal((await bob.agent.get(`/api/documents/${txtDoc.id}/download`)).status, 403);

    // View-only recipient CAN view protected PDF preview descriptor and server-rendered PNG pages
    const pdfPreviewMeta = await bob.agent.get(`/api/documents/${pdfDoc.id}/preview`);
    assert.equal(pdfPreviewMeta.status, 200);
    assert.equal(pdfPreviewMeta.body.preview.mode, 'images');
    assert.equal(pdfPreviewMeta.body.preview.pageCount, 2);
    assert.equal(pdfPreviewMeta.body.preview.canDownload, false);

    const page1 = await bob.agent
      .get(`/api/documents/${pdfDoc.id}/preview/pages/1`)
      .buffer(true)
      .parse((res, cb) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => cb(null, Buffer.concat(chunks)));
      });
    assert.equal(page1.status, 200);
    assert.equal(page1.headers['content-type'], 'image/png');
    assert.equal(page1.headers['cache-control'], 'no-store');
    assert.equal(page1.headers['x-content-type-options'], 'nosniff');
    assert.equal(page1.body.subarray(0, 8).equals(PNG_MAGIC), true);
    assert.equal(page1.body.subarray(0, 5).toString('ascii') === '%PDF-', false);

    // View-only text preview returns safe JSON text content
    const txtPreview = await bob.agent.get(`/api/documents/${txtDoc.id}/preview`);
    assert.equal(txtPreview.status, 200);
    assert.equal(txtPreview.body.preview.mode, 'text');
    assert.equal(txtPreview.body.preview.content, VALID_TXT.toString('utf8'));

    // Owner updates PDF share to 'download' -> takes effect immediately on next request
    const upgradeRes = await owner.agent
      .patch(`/api/documents/${pdfDoc.id}/shares/${pdfShareId}`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ permission: 'download' });
    assert.equal(upgradeRes.status, 200);
    assert.equal(upgradeRes.body.share.permission, 'download');

    const bobDownloadNow = await bob.agent
      .get(`/api/documents/${pdfDoc.id}/download`)
      .buffer(true)
      .parse((res, cb) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => cb(null, Buffer.concat(chunks)));
      });
    assert.equal(bobDownloadNow.status, 200);
    assert.equal(bobDownloadNow.headers['content-type'], 'application/pdf');
    assert.match(bobDownloadNow.headers['content-disposition'], /^attachment; filename="deck\.pdf"/);
    assert.equal(bobDownloadNow.body.equals(TWO_PAGE_PDF), true);

    // Owner downgrades PDF share back to 'view' -> download immediately blocked again
    const downgradeRes = await owner.agent
      .patch(`/api/documents/${pdfDoc.id}/shares/${pdfShareId}`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ permission: 'view' });
    assert.equal(downgradeRes.status, 200);
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}/download`)).status, 403);
  });

  it('immediately revokes access across all endpoints and previously known IDs while owner retains access', async () => {
    const { app, shareRepo } = buildSharingContext();
    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'Password123!',
    });
    const bob = await registerUser(app, {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'Password123!',
    });

    const pdfDoc = await uploadSampleDoc(owner, TWO_PAGE_PDF, 'plan.pdf', 'application/pdf');
    const shareRes = await owner.agent
      .post(`/api/documents/${pdfDoc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'download' });
    const shareId = shareRes.body.share.id;

    // Bob accesses page 1 before revocation
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}/preview/pages/1`)).status, 200);
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}/download`)).status, 200);

    // Owner revokes Bob's share
    const revokeRes = await owner.agent
      .delete(`/api/documents/${pdfDoc.id}/shares/${shareId}`)
      .set('X-CSRF-Token', owner.csrfToken);
    assert.equal(revokeRes.status, 200);

    // Previously known document ID immediately returns 404 across every endpoint (including page 2!)
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}`)).status, 404);
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}/preview`)).status, 404);
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}/preview/pages/1`)).status, 404);
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}/preview/pages/2`)).status, 404);
    assert.equal((await bob.agent.get(`/api/documents/${pdfDoc.id}/download`)).status, 404);

    const bobSharedList = await bob.agent.get('/api/documents/shared-with-me');
    assert.equal(bobSharedList.status, 200);
    assert.equal(bobSharedList.body.documents.length, 0);

    // Owner still retains full access
    assert.equal((await owner.agent.get(`/api/documents/${pdfDoc.id}`)).status, 200);
    assert.equal((await owner.agent.get(`/api/documents/${pdfDoc.id}/preview/pages/2`)).status, 200);
    assert.equal((await owner.agent.get(`/api/documents/${pdfDoc.id}/download`)).status, 200);

    // Deleting the document also cleans up any shares
    await owner.agent
      .post(`/api/documents/${pdfDoc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'view' });
    assert.equal(shareRepo.records.size, 1);

    const delDoc = await owner.agent
      .delete(`/api/documents/${pdfDoc.id}`)
      .set('X-CSRF-Token', owner.csrfToken);
    assert.equal(delDoc.status, 200);
    assert.equal(shareRepo.records.size, 0);
  });

  it('fails closed on storage download errors and never calls storage for unauthorized users', async () => {
    const { app, fakeSupabase } = buildSharingContext();
    const owner = await registerUser(app, {
      name: 'Owner',
      email: 'owner@example.com',
      password: 'Password123!',
    });
    const bob = await registerUser(app, {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'Password123!',
    });
    const stranger = await registerUser(app, {
      name: 'Stranger',
      email: 'stranger@example.com',
      password: 'Password123!',
    });

    const doc = await uploadSampleDoc(owner, TWO_PAGE_PDF, 'audit.pdf', 'application/pdf');
    await owner.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set('X-CSRF-Token', owner.csrfToken)
      .send({ email: bob.user.email, permission: 'view' });

    fakeSupabase.failDownload = true;

    // Authorized preview fails cleanly with 502 and does not leak raw bytes/paths
    const failedPreview = await bob.agent.get(`/api/documents/${doc.id}/preview`);
    assert.equal(failedPreview.status, 502);
    assert.equal(failedPreview.body.success, false);

    // View-only download still gets 403 authorization denial before touching storage
    const blockedDownload = await bob.agent.get(`/api/documents/${doc.id}/download`);
    assert.equal(blockedDownload.status, 403);

    // Unauthorized stranger still gets 404 without exposing existence
    assert.equal((await stranger.agent.get(`/api/documents/${doc.id}/preview`)).status, 404);
    assert.equal((await stranger.agent.get(`/api/documents/${doc.id}/download`)).status, 404);
  });
});
