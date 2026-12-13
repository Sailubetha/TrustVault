const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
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

const VALID_PDF = Buffer.from(
  '%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n',
  'ascii'
);

const VALID_PNG = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  Buffer.from([0x00, 0x00, 0x00, 0x0d]),
  Buffer.from('IHDR', 'ascii'),
  Buffer.alloc(17, 0x01),
]);

const VALID_JPEG = Buffer.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0xff, 0xd9,
]);

const VALID_TXT = Buffer.from('TrustVault confidential text note — UTF-8 ✓\n', 'utf8');

const buildDocTestContext = (overrides = {}) => {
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
    maxFileSizeBytes: overrides.maxFileSizeBytes,
    rateLimitConfig: {
      windowMs: 60_000,
      loginLimit: 50,
      registerLimit: 50,
      csrfLimit: 100,
    },
  });

  return { app, sessionStore, userRepo, documentRepo, fakeSupabase, storageService };
};

const registerAuthenticatedUser = async (app, { name, email, password }) => {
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

describe('Private Document Uploads and Ownership Enforcement (Phase 2)', () => {
  it('1. rejects unauthenticated upload and document endpoints with 401', async () => {
    const { app } = buildDocTestContext();

    const uploadRes = await request(app)
      .post('/api/documents')
      .attach('file', VALID_PDF, { filename: 'secret.pdf', contentType: 'application/pdf' });
    assert.equal(uploadRes.status, 401);

    const listRes = await request(app).get('/api/documents');
    assert.equal(listRes.status, 401);

    const fakeId = new mongoose.Types.ObjectId().toString();
    const getRes = await request(app).get(`/api/documents/${fakeId}`);
    assert.equal(getRes.status, 401);

    const dlRes = await request(app).get(`/api/documents/${fakeId}/download`);
    assert.equal(dlRes.status, 401);

    const delRes = await request(app).delete(`/api/documents/${fakeId}`);
    assert.equal(delRes.status, 401);
  });

  it('2. rejects missing or invalid CSRF token on upload and delete with 403', async () => {
    const { app } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    const missingCsrfUpload = await agent
      .post('/api/documents')
      .attach('file', VALID_PDF, { filename: 'doc.pdf', contentType: 'application/pdf' });
    assert.equal(missingCsrfUpload.status, 403);

    const invalidCsrfUpload = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', 'bad-token')
      .attach('file', VALID_PDF, { filename: 'doc.pdf', contentType: 'application/pdf' });
    assert.equal(invalidCsrfUpload.status, 403);

    const validUpload = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PDF, { filename: 'doc.pdf', contentType: 'application/pdf' });
    assert.equal(validUpload.status, 201);

    const docId = validUpload.body.document.id;
    const missingCsrfDelete = await agent.delete(`/api/documents/${docId}`);
    assert.equal(missingCsrfDelete.status, 403);

    const invalidCsrfDelete = await agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', 'bad-token');
    assert.equal(invalidCsrfDelete.status, 403);
  });

  it('3. succeeds for valid PDF upload and omits storagePath/URLs from response', async () => {
    const { app, fakeSupabase, documentRepo } = buildDocTestContext();
    const { agent, user, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PDF, {
        filename: '../../etc/quarterly-report.pdf',
        contentType: 'application/pdf',
      });

    assert.equal(res.status, 201);
    assert.equal(res.body.success, true);

    const doc = res.body.document;
    assert.equal(doc.ownerId, user.id);
    assert.equal(doc.originalName, 'quarterly-report.pdf');
    assert.equal(doc.mimeType, 'application/pdf');
    assert.equal(doc.size, VALID_PDF.length);
    assert.equal(
      doc.sha256,
      crypto.createHash('sha256').update(VALID_PDF).digest('hex')
    );
    assert.equal(doc.storagePath, undefined);
    assert.equal(doc.url, undefined);

    const storedRecord = documentRepo.records.get(doc.id);
    assert.ok(storedRecord.storagePath.startsWith(`${user.id}/`));
    assert.equal(storedRecord.storagePath.includes('quarterly-report'), false);
    assert.equal(fakeSupabase.objects.has(storedRecord.storagePath), true);
  });

  it('4. succeeds for valid PNG, JPEG, and UTF-8 plain text uploads', async () => {
    const { app } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    const pngRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PNG, { filename: 'diagram.png', contentType: 'image/png' });
    assert.equal(pngRes.status, 201);
    assert.equal(pngRes.body.document.mimeType, 'image/png');

    const jpgRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_JPEG, { filename: 'photo.jpg', contentType: 'image/jpeg' });
    assert.equal(jpgRes.status, 201);
    assert.equal(jpgRes.body.document.mimeType, 'image/jpeg');

    const txtRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_TXT, { filename: 'notes.txt', contentType: 'text/plain' });
    assert.equal(txtRes.status, 201);
    assert.equal(txtRes.body.document.mimeType, 'text/plain');
  });

  it('5. rejects oversized files with 413 without creating storage or metadata', async () => {
    const { app, fakeSupabase, documentRepo } = buildDocTestContext({
      maxFileSizeBytes: 128,
    });
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    const oversizedTxt = Buffer.alloc(256, 'A');
    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', oversizedTxt, { filename: 'large.txt', contentType: 'text/plain' });

    assert.equal(res.status, 413);
    assert.equal(res.body.success, false);
    assert.equal(fakeSupabase.objects.size, 0);
    assert.equal(documentRepo.records.size, 0);
  });

  it('6. rejects unsupported MIME types and disallowed extensions', async () => {
    const { app, fakeSupabase, documentRepo } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    const htmlRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.from('<script>alert(1)</script>'), {
        filename: 'xss.html',
        contentType: 'text/html',
      });
    assert.equal(htmlRes.status, 400);

    const svgRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.from('<svg></svg>'), {
        filename: 'image.svg',
        contentType: 'image/svg+xml',
      });
    assert.equal(svgRes.status, 400);

    const exeRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.from('MZ\x90\x00'), {
        filename: 'payload.exe',
        contentType: 'application/x-msdownload',
      });
    assert.equal(exeRes.status, 400);

    assert.equal(fakeSupabase.objects.size, 0);
    assert.equal(documentRepo.records.size, 0);
  });

  it('7. rejects MIME spoofing and invalid file signatures', async () => {
    const { app, fakeSupabase, documentRepo } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    // Executable/text payload claiming to be PNG
    const spoofedPng = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.from('MZ-not-a-png-at-all'), {
        filename: 'fake.png',
        contentType: 'image/png',
      });
    assert.equal(spoofedPng.status, 400);

    // Valid PNG bytes uploaded with .jpg extension and image/jpeg MIME
    const crossFormatSpoof = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PNG, {
        filename: 'actually-png.jpg',
        contentType: 'image/jpeg',
      });
    assert.equal(crossFormatSpoof.status, 400);

    // Valid PDF bytes with mismatched image/png MIME header
    const mismatchedHeader = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PDF, {
        filename: 'doc.pdf',
        contentType: 'image/png',
      });
    assert.equal(mismatchedHeader.status, 400);

    assert.equal(fakeSupabase.objects.size, 0);
    assert.equal(documentRepo.records.size, 0);
  });

  it('8. rejects empty and malformed files including binary or invalid UTF-8 text', async () => {
    const { app } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    // 0-byte file
    const emptyRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.alloc(0), { filename: 'empty.txt', contentType: 'text/plain' });
    assert.equal(emptyRes.status, 400);

    // Truncated PDF without %%EOF
    const truncatedPdf = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.from('%PDF-1.7\n1 0 obj\n', 'ascii'), {
        filename: 'broken.pdf',
        contentType: 'application/pdf',
      });
    assert.equal(truncatedPdf.status, 400);

    // Binary NUL bytes disguised as .txt
    const binaryTxt = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.from([0x48, 0x65, 0x00, 0x6c, 0x6f]), {
        filename: 'binary.txt',
        contentType: 'text/plain',
      });
    assert.equal(binaryTxt.status, 400);

    // Invalid UTF-8 byte sequence in .txt
    const invalidUtf8 = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', Buffer.from([0xff, 0xfe, 0xfd]), {
        filename: 'badutf8.txt',
        contentType: 'text/plain',
      });
    assert.equal(invalidUtf8.status, 400);
  });

  it('9-12. enforces strict owner-only listing, metadata, download, and deletion (IDOR protection)', async () => {
    const { app, fakeSupabase } = buildDocTestContext();
    const alice = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });
    const bob = await registerAuthenticatedUser(app, {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'Password123!',
    });

    const aliceUpload = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', VALID_TXT, { filename: 'alice-secret.txt', contentType: 'text/plain' });
    assert.equal(aliceUpload.status, 201);
    const aliceDocId = aliceUpload.body.document.id;

    const bobUpload = await bob.agent
      .post('/api/documents')
      .set('X-CSRF-Token', bob.csrfToken)
      .attach('file', VALID_PDF, { filename: 'bob-note.pdf', contentType: 'application/pdf' });
    assert.equal(bobUpload.status, 201);
    const bobDocId = bobUpload.body.document.id;

    // 9. Owner lists only their own documents
    const aliceList = await alice.agent.get('/api/documents');
    assert.equal(aliceList.status, 200);
    assert.equal(aliceList.body.documents.length, 1);
    assert.equal(aliceList.body.documents[0].id, aliceDocId);
    assert.equal(aliceList.body.documents[0].storagePath, undefined);

    // 10. Non-owner cannot read metadata; response matches nonexistent ID (404)
    const bobReadsAlice = await bob.agent.get(`/api/documents/${aliceDocId}`);
    assert.equal(bobReadsAlice.status, 404);
    const nonexistentId = new mongoose.Types.ObjectId().toString();
    const bobReadsMissing = await bob.agent.get(`/api/documents/${nonexistentId}`);
    assert.equal(bobReadsMissing.status, 404);
    assert.deepEqual(bobReadsAlice.body, bobReadsMissing.body);

    // Invalid ObjectId -> 400
    const badIdRes = await bob.agent.get('/api/documents/not-an-object-id');
    assert.equal(badIdRes.status, 400);

    // 11. Non-owner cannot download; owner download streams safe headers & exact bytes
    const bobDownloadsAlice = await bob.agent.get(`/api/documents/${aliceDocId}/download`);
    assert.equal(bobDownloadsAlice.status, 404);

    const aliceDownload = await alice.agent.get(`/api/documents/${aliceDocId}/download`);
    assert.equal(aliceDownload.status, 200);
    assert.equal(aliceDownload.headers['content-type'], 'text/plain; charset=utf-8');
    assert.equal(aliceDownload.headers['x-content-type-options'], 'nosniff');
    assert.equal(aliceDownload.headers['cache-control'], 'no-store');
    assert.match(aliceDownload.headers['content-disposition'], /^attachment; filename="alice-secret\.txt"/);
    assert.equal(Buffer.from(aliceDownload.text, 'utf8').equals(VALID_TXT), true);

    // 12. Non-owner cannot delete another user's document
    const bobDeletesAlice = await bob.agent
      .delete(`/api/documents/${aliceDocId}`)
      .set('X-CSRF-Token', bob.csrfToken);
    assert.equal(bobDeletesAlice.status, 404);
    assert.equal(fakeSupabase.objects.size, 2);

    // Owner can delete their own document
    const bobDeletesOwn = await bob.agent
      .delete(`/api/documents/${bobDocId}`)
      .set('X-CSRF-Token', bob.csrfToken);
    assert.equal(bobDeletesOwn.status, 200);
    assert.equal(fakeSupabase.objects.size, 1);

    const bobAfterDelete = await bob.agent.get(`/api/documents/${bobDocId}`);
    assert.equal(bobAfterDelete.status, 404);
  });

  it('13. does not create metadata when Supabase storage upload fails', async () => {
    const { app, fakeSupabase, documentRepo } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    fakeSupabase.failUpload = true;

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PDF, { filename: 'doc.pdf', contentType: 'application/pdf' });

    assert.equal(res.status, 502);
    assert.equal(res.body.success, false);
    assert.equal(documentRepo.records.size, 0);
    assert.equal(fakeSupabase.objects.size, 0);
  });

  it('14. cleans up uploaded storage object if metadata creation fails', async () => {
    const { app, fakeSupabase, documentRepo } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    documentRepo.failNextCreate = true;

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PDF, { filename: 'doc.pdf', contentType: 'application/pdf' });

    assert.equal(res.status, 500);
    assert.equal(res.body.success, false);
    assert.equal(documentRepo.records.size, 0);
    assert.equal(fakeSupabase.objects.size, 0);
    assert.equal(fakeSupabase.removedPaths.length, 1);
  });

  it('15. handles storage deletion failure and metadata deletion failure safely', async () => {
    const { app, fakeSupabase, documentRepo } = buildDocTestContext();
    const { agent, csrfToken } = await registerAuthenticatedUser(app, {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    const uploadRes = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', VALID_PDF, { filename: 'doc.pdf', contentType: 'application/pdf' });
    assert.equal(uploadRes.status, 201);
    const docId = uploadRes.body.document.id;

    // Storage deletion fails -> metadata remains intact so user can retry safely
    fakeSupabase.failDelete = true;
    const failStorageDelete = await agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', csrfToken);
    assert.equal(failStorageDelete.status, 502);
    assert.equal(documentRepo.records.size, 1);
    assert.equal(fakeSupabase.objects.size, 1);

    // Storage deletion succeeds, DB deletion fails -> explicit 500 error (never silent 200)
    fakeSupabase.failDelete = false;
    documentRepo.failNextDelete = true;
    const failDbDelete = await agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', csrfToken);
    assert.equal(failDbDelete.status, 500);
    assert.equal(fakeSupabase.objects.size, 0);
    assert.equal(documentRepo.records.size, 1);
  });
});
