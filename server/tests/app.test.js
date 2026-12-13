const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createApp } = require('../src/app');
const {
  TestSessionStore,
  InMemoryUserRepository,
  InMemoryAuditRepository,
  TEST_SESSION_SECRET,
  TEST_AUDIT_HMAC_SECRET,
} = require('./helpers/inMemoryStores');

describe('Express app baseline (Phase 0 & Phase 1)', () => {
  const app = createApp({
    clientUrl: 'http://localhost:5173',
    isProduction: false,
    sessionSecret: TEST_SESSION_SECRET,
    auditHmacSecret: TEST_AUDIT_HMAC_SECRET,
    sessionStore: new TestSessionStore(),
    userRepo: new InMemoryUserRepository(),
    auditRepo: new InMemoryAuditRepository(),
  });

  it('GET /api/health returns 200 and security headers', async () => {
    const res = await request(app).get('/api/health');

    assert.equal(res.status, 200);
    assert.deepEqual(res.body, {
      success: true,
      message: 'TrustVault API is running',
    });
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-powered-by'], undefined);
  });

  it('returns 404 JSON for unknown routes', async () => {
    const res = await request(app).get('/api/does-not-exist');

    assert.equal(res.status, 404);
    assert.deepEqual(res.body, {
      success: false,
      message: 'Route not found',
    });
  });

  it('returns 400 JSON for malformed JSON payloads', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .set('Content-Type', 'application/json')
      .send('{"email":');

    assert.equal(res.status, 400);
    assert.deepEqual(res.body, {
      success: false,
      message: 'Invalid JSON payload',
    });
  });

  it('enforces configured CORS origin with credentials', async () => {
    const allowed = await request(app)
      .get('/api/health')
      .set('Origin', 'http://localhost:5173');

    assert.equal(allowed.headers['access-control-allow-origin'], 'http://localhost:5173');
    assert.equal(allowed.headers['access-control-allow-credentials'], 'true');

    const disallowed = await request(app)
      .get('/api/health')
      .set('Origin', 'https://evil.example');

    assert.equal(disallowed.headers['access-control-allow-origin'], undefined);

    const preflight = await request(app)
      .options('/api/auth/login')
      .set('Origin', 'http://localhost:5173')
      .set('Access-Control-Request-Method', 'POST')
      .set('Access-Control-Request-Headers', 'Content-Type, X-CSRF-Token');

    assert.equal(preflight.status, 204);
    assert.match(preflight.headers['access-control-allow-headers'] || '', /X-CSRF-Token/i);
  });
});
