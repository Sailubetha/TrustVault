const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');
const {
  startEphemeralServer,
  closeServer,
} = require('../scripts/verify-mongo-sessions');
const {
  TestSessionStore,
  InMemoryUserRepository,
  InMemoryAuditRepository,
  TEST_SESSION_SECRET,
  TEST_AUDIT_HMAC_SECRET,
} = require('./helpers/inMemoryStores');

describe('verify-mongo-sessions ephemeral server lifecycle', () => {
  it('waits for listening before returning a valid numeric port and closes cleanly', async () => {
    const app = createApp({
      clientUrl: 'http://localhost:5173',
      isProduction: false,
      sessionSecret: TEST_SESSION_SECRET,
      auditHmacSecret: TEST_AUDIT_HMAC_SECRET,
      sessionStore: new TestSessionStore(),
      userRepo: new InMemoryUserRepository(),
      auditRepo: new InMemoryAuditRepository(),
    });

    const { server, port } = await startEphemeralServer(app, '127.0.0.1');
    try {
      assert.equal(server.listening, true);
      assert.equal(typeof port, 'number');
      assert.ok(port > 0);
      assert.equal(server.address().port, port);
    } finally {
      await closeServer(server);
      assert.equal(server.listening, false);
    }

    // Safe to call closeServer on already-closed or null server
    await closeServer(server);
    await closeServer(null);
  });
});
