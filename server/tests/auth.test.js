const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcryptjs');
const request = require('supertest');
const { createApp } = require('../src/app');
const { SESSION_COOKIE_NAME } = require('../src/config/session');
const {
  TestSessionStore,
  InMemoryUserRepository,
  InMemoryAuditRepository,
  TEST_SESSION_SECRET,
  TEST_AUDIT_HMAC_SECRET,
} = require('./helpers/inMemoryStores');

const buildTestContext = (overrides = {}) => {
  const sessionStore = new TestSessionStore();
  const userRepo = new InMemoryUserRepository();
  const auditRepo = new InMemoryAuditRepository();

  const app = createApp({
    clientUrl: 'http://localhost:5173',
    isProduction: false,
    sessionSecret: TEST_SESSION_SECRET,
    auditHmacSecret: TEST_AUDIT_HMAC_SECRET,
    cookieSameSite: 'lax',
    sessionStore,
    userRepo,
    auditRepo,
    bcryptCost: 4, // Fast bcrypt cost for isolated tests; production defaults to 12.
    rateLimitConfig: {
      windowMs: 60_000,
      loginLimit: 20,
      registerLimit: 20,
      csrfLimit: 60,
    },
    ...overrides,
  });

  return { app, sessionStore, userRepo };
};

const extractCookieId = (setCookieHeaders) => {
  const list = Array.isArray(setCookieHeaders) ? setCookieHeaders : [setCookieHeaders];
  const match = list.find((c) => typeof c === 'string' && c.startsWith(`${SESSION_COOKIE_NAME}=`));
  if (!match) return null;
  return match.split(';')[0].split('=')[1];
};

const getPreAuthCsrf = async (agent) => {
  const res = await agent.get('/api/auth/csrf-token');
  assert.equal(res.status, 200);
  assert.equal(res.body.success, true);
  assert.equal(typeof res.body.csrfToken, 'string');
  assert.ok(res.body.csrfToken.length >= 32);
  return {
    csrfToken: res.body.csrfToken,
    cookieId: extractCookieId(res.headers['set-cookie']),
  };
};

describe('Authentication and Session Security (Phase 1 & 1.1)', () => {
  it('requires pre-authentication CSRF token for registration and login (missing, invalid, and session mismatch)', async () => {
    const { app } = buildTestContext();

    // 1. Missing CSRF token on register & login -> 403
    const regNoCsrf = await request(app).post('/api/auth/register').send({
      name: 'No Csrf',
      email: 'nocsrf@example.com',
      password: 'StrongPassword#2026',
    });
    assert.equal(regNoCsrf.status, 403);
    assert.match(regNoCsrf.body.message, /CSRF/i);

    const loginNoCsrf = await request(app).post('/api/auth/login').send({
      email: 'nocsrf@example.com',
      password: 'StrongPassword#2026',
    });
    assert.equal(loginNoCsrf.status, 403);
    assert.match(loginNoCsrf.body.message, /CSRF/i);

    // 2. Invalid CSRF token with valid pre-auth session -> 403
    const agentA = request.agent(app);
    const { csrfToken: tokenA } = await getPreAuthCsrf(agentA);

    const regBadCsrf = await agentA
      .post('/api/auth/register')
      .set('X-CSRF-Token', 'f'.repeat(tokenA.length))
      .send({
        name: 'Bad Csrf',
        email: 'badcsrf@example.com',
        password: 'StrongPassword#2026',
      });
    assert.equal(regBadCsrf.status, 403);

    // 3. Session-mismatched CSRF token (token from session B used with session A cookie) -> 403
    const agentB = request.agent(app);
    const { csrfToken: tokenB } = await getPreAuthCsrf(agentB);

    const regMismatch = await agentA
      .post('/api/auth/register')
      .set('X-CSRF-Token', tokenB)
      .send({
        name: 'Mismatch Csrf',
        email: 'mismatch@example.com',
        password: 'StrongPassword#2026',
      });
    assert.equal(regMismatch.status, 403);

    const loginMismatch = await agentA
      .post('/api/auth/login')
      .set('X-CSRF-Token', tokenB)
      .send({
        email: 'mismatch@example.com',
        password: 'StrongPassword#2026',
      });
    assert.equal(loginMismatch.status, 403);
  });

  it('rejects expired CSRF tokens and issues a fresh token on retry', async () => {
    const { app } = buildTestContext({
      csrfTtlMs: 30,
    });

    const agent = request.agent(app);
    const { csrfToken: expiredToken } = await getPreAuthCsrf(agent);

    await new Promise((resolve) => setTimeout(resolve, 60));

    const regExpired = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', expiredToken)
      .send({
        name: 'Expired Csrf',
        email: 'expired@example.com',
        password: 'StrongPassword#2026',
      });
    assert.equal(regExpired.status, 403);
    assert.match(regExpired.body.message, /CSRF/i);

    const { csrfToken: freshToken } = await getPreAuthCsrf(agent);
    assert.notEqual(freshToken, expiredToken);

    const regFresh = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', freshToken)
      .send({
        name: 'Fresh Csrf',
        email: 'fresh@example.com',
        password: 'StrongPassword#2026',
      });
    assert.equal(regFresh.status, 201);
  });

  it('registers a user with pre-auth CSRF, rotates token, regenerates session, and hashes password', async () => {
    const { app, userRepo } = buildTestContext();
    const plaintextPassword = 'StrongPassword#2026';
    const agent = request.agent(app);

    const { csrfToken: preAuthToken, cookieId: preAuthCookie } = await getPreAuthCsrf(agent);
    assert.ok(preAuthCookie);

    const res = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', preAuthToken)
      .send({
        name: '  Alice Security  ',
        email: '  Alice.Security@Example.COM ',
        password: plaintextPassword,
      });

    assert.equal(res.status, 201);
    assert.equal(res.body.success, true);
    assert.equal(res.body.user.name, 'Alice Security');
    assert.equal(res.body.user.email, 'alice.security@example.com');
    assert.equal(res.body.user.password, undefined);
    assert.equal(res.body.user.passwordHash, undefined);
    assert.equal(typeof res.body.csrfToken, 'string');
    assert.notEqual(res.body.csrfToken, preAuthToken);

    const setCookies = res.headers['set-cookie'] || [];
    const sessionCookie = setCookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
    assert.ok(sessionCookie);
    assert.match(sessionCookie, /HttpOnly/i);
    assert.match(sessionCookie, /SameSite=Lax/i);

    const postRegCookie = extractCookieId(setCookies);
    assert.ok(postRegCookie);
    assert.notEqual(postRegCookie, preAuthCookie);

    // Pre-auth CSRF token must no longer be accepted after rotation
    const staleLogout = await agent
      .post('/api/auth/logout')
      .set('X-CSRF-Token', preAuthToken);
    assert.equal(staleLogout.status, 403);

    const rawStored = userRepo.getRawRecordByEmail('alice.security@example.com');
    assert.ok(rawStored);
    assert.notEqual(rawStored.passwordHash, plaintextPassword);
    assert.match(rawStored.passwordHash, /^\$2[aby]\$/);
    assert.equal(await bcrypt.compare(plaintextPassword, rawStored.passwordHash), true);
  });

  it('rejects duplicate email registration regardless of case/whitespace', async () => {
    const { app } = buildTestContext();
    const agent1 = request.agent(app);
    const { csrfToken: token1 } = await getPreAuthCsrf(agent1);

    const first = await agent1
      .post('/api/auth/register')
      .set('X-CSRF-Token', token1)
      .send({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'Password123!',
      });
    assert.equal(first.status, 201);

    const agent2 = request.agent(app);
    const { csrfToken: token2 } = await getPreAuthCsrf(agent2);
    const duplicate = await agent2
      .post('/api/auth/register')
      .set('X-CSRF-Token', token2)
      .send({
        name: 'Alice Two',
        email: '  ALICE@example.com  ',
        password: 'AnotherPassword123!',
      });

    assert.equal(duplicate.status, 409);
    assert.equal(duplicate.body.success, false);
    assert.match(duplicate.body.message, /already exists/i);
  });

  it('logs in with pre-auth CSRF, regenerates session ID, rotates CSRF, and rejects wrong password', async () => {
    const { app } = buildTestContext();

    const regAgent = request.agent(app);
    const { csrfToken: regCsrf } = await getPreAuthCsrf(regAgent);
    await regAgent
      .post('/api/auth/register')
      .set('X-CSRF-Token', regCsrf)
      .send({
        name: 'Bob',
        email: 'bob@example.com',
        password: 'BobPassword123!',
      });

    const agent = request.agent(app);
    const { csrfToken: preLoginToken, cookieId: preLoginCookie } = await getPreAuthCsrf(agent);
    assert.ok(preLoginCookie);

    const badPass = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', preLoginToken)
      .send({
        email: 'bob@example.com',
        password: 'WrongPassword!',
      });
    assert.equal(badPass.status, 401);
    assert.deepEqual(badPass.body, {
      success: false,
      message: 'Invalid email or password',
    });

    const unknownEmail = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', preLoginToken)
      .send({
        email: 'nobody@example.com',
        password: 'WrongPassword!',
      });
    assert.equal(unknownEmail.status, 401);
    assert.deepEqual(unknownEmail.body, {
      success: false,
      message: 'Invalid email or password',
    });

    const loginRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', preLoginToken)
      .send({
        email: '  BOB@example.com ',
        password: 'BobPassword123!',
      });

    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.body.success, true);
    assert.equal(loginRes.body.user.email, 'bob@example.com');
    assert.equal(loginRes.body.user.passwordHash, undefined);
    assert.equal(typeof loginRes.body.csrfToken, 'string');
    assert.notEqual(loginRes.body.csrfToken, preLoginToken);

    // Session fixation protection: session cookie ID must change upon login
    const postLoginCookie = extractCookieId(loginRes.headers['set-cookie']);
    assert.ok(postLoginCookie);
    assert.notEqual(postLoginCookie, preLoginCookie);
  });

  it('persists session across authenticated requests and enforces /api/auth/me auth check', async () => {
    const { app } = buildTestContext();

    const unauthMe = await request(app).get('/api/auth/me');
    assert.equal(unauthMe.status, 401);
    assert.equal(unauthMe.body.success, false);

    const regAgent = request.agent(app);
    const { csrfToken: regToken } = await getPreAuthCsrf(regAgent);
    await regAgent
      .post('/api/auth/register')
      .set('X-CSRF-Token', regToken)
      .send({
        name: 'Carol',
        email: 'carol@example.com',
        password: 'CarolPassword123!',
      });

    const agent = request.agent(app);
    const { csrfToken: loginToken } = await getPreAuthCsrf(agent);
    const loginRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', loginToken)
      .send({
        email: 'carol@example.com',
        password: 'CarolPassword123!',
      });
    assert.equal(loginRes.status, 200);

    const meRes = await agent.get('/api/auth/me');
    assert.equal(meRes.status, 200);
    assert.equal(meRes.body.success, true);
    assert.equal(meRes.body.user.email, 'carol@example.com');
    assert.equal(meRes.body.user.passwordHash, undefined);
    assert.equal(meRes.body.csrfToken, loginRes.body.csrfToken);
  });

  it('rejects logout when CSRF token is missing or invalid, destroys session, and invalidates old tokens', async () => {
    const { app, sessionStore } = buildTestContext();
    const agent = request.agent(app);

    const { csrfToken: preAuthToken } = await getPreAuthCsrf(agent);
    const regRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', preAuthToken)
      .send({
        name: 'Dave',
        email: 'dave@example.com',
        password: 'DavePassword123!',
      });
    assert.equal(regRes.status, 201);
    const csrfToken = regRes.body.csrfToken;
    assert.equal(sessionStore.sessions.size, 1);

    // Missing CSRF token -> 403
    const missingCsrf = await agent.post('/api/auth/logout');
    assert.equal(missingCsrf.status, 403);
    assert.match(missingCsrf.body.message, /CSRF/i);

    // Invalid CSRF token -> 403
    const invalidCsrf = await agent
      .post('/api/auth/logout')
      .set('X-CSRF-Token', '0'.repeat(csrfToken.length));
    assert.equal(invalidCsrf.status, 403);
    assert.match(invalidCsrf.body.message, /CSRF/i);

    // Session must still be valid after rejected CSRF attempts
    const stillAuthed = await agent.get('/api/auth/me');
    assert.equal(stillAuthed.status, 200);

    // Valid CSRF token -> 200 and destroys session
    const logoutRes = await agent
      .post('/api/auth/logout')
      .set('X-CSRF-Token', csrfToken);
    assert.equal(logoutRes.status, 200);
    assert.equal(logoutRes.body.success, true);
    assert.equal(sessionStore.sessions.size, 0);

    // Subsequent authenticated request fails with 401
    const postLogoutMe = await agent.get('/api/auth/me');
    assert.equal(postLogoutMe.status, 401);

    // Old CSRF token cannot be reused on login after logout
    const postLogoutLogin = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({
        email: 'dave@example.com',
        password: 'DavePassword123!',
      });
    assert.equal(postLogoutLogin.status, 403);

    // Re-fetching pre-auth CSRF issues a brand-new rotated token
    const { csrfToken: newPreAuthToken } = await getPreAuthCsrf(agent);
    assert.notEqual(newPreAuthToken, csrfToken);
  });

  it('enforces rate limiting on registration, login, and csrf-token endpoints', async () => {
    const { app } = buildTestContext({
      rateLimitConfig: {
        windowMs: 60_000,
        loginLimit: 3,
        registerLimit: 2,
        csrfLimit: 6,
      },
    });

    const agent = request.agent(app);
    const { csrfToken } = await getPreAuthCsrf(agent);

    const r1 = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'User One',
        email: 'u1@example.com',
        password: 'Password123!',
      });
    assert.equal(r1.status, 201);

    const agent2 = request.agent(app);
    const { csrfToken: csrf2 } = await getPreAuthCsrf(agent2);
    const r2 = await agent2
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrf2)
      .send({
        name: 'User Two',
        email: 'u2@example.com',
        password: 'Password123!',
      });
    assert.equal(r2.status, 201);

    const agent3 = request.agent(app);
    const { csrfToken: csrf3 } = await getPreAuthCsrf(agent3);
    const r3 = await agent3
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrf3)
      .send({
        name: 'User Three',
        email: 'u3@example.com',
        password: 'Password123!',
      });
    assert.equal(r3.status, 429);
    assert.equal(r3.body.success, false);

    for (let i = 0; i < 3; i += 1) {
      const attempt = await agent3
        .post('/api/auth/login')
        .set('X-CSRF-Token', csrf3)
        .send({
          email: 'u1@example.com',
          password: 'WrongPassword!',
        });
      assert.equal(attempt.status, 401);
    }

    const throttledLogin = await agent3
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrf3)
      .send({
        email: 'u1@example.com',
        password: 'Password123!',
      });
    assert.equal(throttledLogin.status, 429);
    assert.equal(throttledLogin.body.success, false);

    // Exhaust remaining csrfLimit (3 already used out of 6)
    await request(app).get('/api/auth/csrf-token');
    await request(app).get('/api/auth/csrf-token');
    await request(app).get('/api/auth/csrf-token');
    const throttledCsrf = await request(app).get('/api/auth/csrf-token');
    assert.equal(throttledCsrf.status, 429);
  });

  it('sets Secure cookie attribute and respects trust proxy IPs in production (Render)', async () => {
    const { app } = buildTestContext({
      clientUrl: 'https://trustvault.example.com',
      isProduction: true,
      cookieSameSite: 'none',
      rateLimitConfig: {
        windowMs: 60_000,
        loginLimit: 1,
        registerLimit: 5,
        csrfLimit: 20,
      },
    });

    const extractCookiePair = (setCookieHeaders) => {
      const list = Array.isArray(setCookieHeaders) ? setCookieHeaders : [setCookieHeaders];
      const match = list.find((c) => typeof c === 'string' && c.startsWith(`${SESSION_COOKIE_NAME}=`));
      return match ? match.split(';')[0] : null;
    };

    // Simulate browser -> HTTPS Render proxy -> HTTP Express (Supertest plain HTTP won't auto-send Secure cookies)
    const csrfRes = await request(app)
      .get('/api/auth/csrf-token')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-For', '203.0.113.10');
    assert.equal(csrfRes.status, 200);
    const preCookie = extractCookiePair(csrfRes.headers['set-cookie']);
    assert.ok(preCookie);

    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-For', '203.0.113.10')
      .set('Cookie', preCookie)
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .send({
        name: 'Prod User',
        email: 'prod@example.com',
        password: 'ProdPassword123!',
      });

    assert.equal(res.status, 201);
    const setCookies = res.headers['set-cookie'] || [];
    const sessionCookie = setCookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
    assert.ok(sessionCookie);
    assert.match(sessionCookie, /Secure/i);
    assert.match(sessionCookie, /HttpOnly/i);
    assert.match(sessionCookie, /SameSite=None/i);

    const authCookie = extractCookiePair(setCookies);
    assert.ok(authCookie);

    // Verify trust proxy distinguishes client IPs on login rate limiter
    const ip1Login = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-For', '203.0.113.10')
      .set('Cookie', authCookie)
      .set('X-CSRF-Token', res.body.csrfToken)
      .send({ email: 'prod@example.com', password: 'wrong' });
    assert.equal(ip1Login.status, 401);

    const ip1Second = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-For', '203.0.113.10')
      .set('Cookie', authCookie)
      .set('X-CSRF-Token', res.body.csrfToken)
      .send({ email: 'prod@example.com', password: 'wrong' });
    assert.equal(ip1Second.status, 429);

    const ip2Csrf = await request(app)
      .get('/api/auth/csrf-token')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-For', '198.51.100.25');
    assert.equal(ip2Csrf.status, 200);
    const ip2Cookie = extractCookiePair(ip2Csrf.headers['set-cookie']);

    const ip2First = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-For', '198.51.100.25')
      .set('Cookie', ip2Cookie)
      .set('X-CSRF-Token', ip2Csrf.body.csrfToken)
      .send({ email: 'prod@example.com', password: 'wrong' });
    assert.equal(ip2First.status, 401);
  });
});
