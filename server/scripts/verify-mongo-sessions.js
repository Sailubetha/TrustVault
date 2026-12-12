const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const session = require('express-session');
const { MongoStore } = require('connect-mongo');
const mongoose = require('mongoose');
const { loadEnv, validateEnv } = require('../src/config/env');
const { connectDB, disconnectDB } = require('../src/config/db');
const { DEFAULT_SESSION_TTL_SECONDS, SESSION_COOKIE_NAME } = require('../src/config/session');
const { createApp } = require('../src/app');
const { User } = require('../src/models/User');

const startEphemeralServer = (app, host = '127.0.0.1') =>
  new Promise((resolve, reject) => {
    const server = http.createServer(app);

    const onError = (err) => {
      server.removeListener('listening', onListening);
      reject(err);
    };

    const onListening = () => {
      server.removeListener('error', onError);
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close(() => reject(new Error('Failed to obtain numeric ephemeral port')));
        return;
      }
      resolve({ server, port: address.port });
    };

    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(0, host);
  });

const closeServer = (server) =>
  new Promise((resolve) => {
    if (!server || !server.listening) {
      resolve();
      return;
    }
    server.close(() => resolve());
  });

const requestJson = ({ port, method, path, body, cookieHeader, csrfToken }) =>
  new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const headers = {};
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    if (cookieHeader) {
      headers.Cookie = cookieHeader;
    }
    if (csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method,
        headers,
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => {
          raw += chunk;
        });
        res.on('end', () => {
          let parsed = null;
          try {
            parsed = raw ? JSON.parse(raw) : null;
          } catch {
            parsed = null;
          }
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: parsed,
          });
        });
      }
    );

    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });

const extractSessionCookiePair = (setCookieHeaders) => {
  const list = Array.isArray(setCookieHeaders) ? setCookieHeaders : [setCookieHeaders];
  const match = list.find(
    (entry) => typeof entry === 'string' && entry.startsWith(`${SESSION_COOKIE_NAME}=`)
  );
  return match ? match.split(';')[0] : null;
};

const run = async () => {
  loadEnv();
  const config = validateEnv(process.env, {
    requireDatabase: true,
    requireClientUrl: true,
    requireSessionSecret: true,
  });

  await connectDB(config.mongoUri);

  let store = null;
  let server = null;
  let createdUserId = null;

  try {
    const dbName = mongoose.connection.name;
    assert.ok(dbName, 'Connected MongoDB database name must be non-empty');

    const app = createApp({
      clientUrl: config.clientUrl,
      isProduction: false, // Loopback HTTP verification without TLS terminator
      sessionSecret: config.sessionSecret,
      cookieSameSite: 'lax',
      dbName,
    });

    store = app.locals.sessionStore;
    assert.ok(store instanceof MongoStore, 'Expected runtime session store to be MongoStore');
    assert.equal(store instanceof session.MemoryStore, false, 'MemoryStore must never be used');

    const sessionsCollection = await store.collectionP;
    assert.equal(sessionsCollection.dbName, dbName);

    const indexes = await sessionsCollection.indexes();
    const ttlIndex = indexes.find(
      (idx) => idx.key && idx.key.expires === 1 && idx.expireAfterSeconds === 0
    );
    assert.ok(ttlIndex, 'Expected MongoDB native TTL index { expires: 1 } with expireAfterSeconds: 0');

    const started = await startEphemeralServer(app, '127.0.0.1');
    server = started.server;
    const { port } = started;

    const syntheticEmail = `verify-session-${crypto.randomBytes(6).toString('hex')}@trustvault.local`;
    const syntheticPassword = crypto.randomBytes(16).toString('hex');

    const baselineCount = await sessionsCollection.countDocuments();

    // 1. Pre-auth CSRF token + session cookie
    const csrfRes = await requestJson({
      port,
      method: 'GET',
      path: '/api/auth/csrf-token',
    });
    assert.equal(csrfRes.status, 200);
    const preAuthCookie = extractSessionCookiePair(csrfRes.headers['set-cookie']);
    assert.ok(preAuthCookie, 'Expected pre-auth session cookie');

    // 2. Register synthetic user using pre-auth CSRF token
    const regRes = await requestJson({
      port,
      method: 'POST',
      path: '/api/auth/register',
      cookieHeader: preAuthCookie,
      csrfToken: csrfRes.body?.csrfToken,
      body: {
        name: 'Session Verifier',
        email: syntheticEmail,
        password: syntheticPassword,
      },
    });
    assert.equal(regRes.status, 201);
    createdUserId = regRes.body?.user?.id;
    assert.ok(createdUserId, 'Expected created synthetic user ID');

    const authCookie = extractSessionCookiePair(regRes.headers['set-cookie']);
    assert.ok(authCookie, 'Expected regenerated authenticated session cookie');
    assert.notEqual(authCookie, preAuthCookie, 'Session cookie must regenerate upon registration');

    const afterRegisterCount = await sessionsCollection.countDocuments();
    assert.ok(
      afterRegisterCount >= baselineCount + 1,
      'Expected persisted session document in MongoDB sessions collection'
    );

    // Check TTL horizon without logging session IDs or contents
    const latestSession = await sessionsCollection
      .find({}, { projection: { _id: 0, expires: 1 } })
      .sort({ expires: -1 })
      .limit(1)
      .next();
    assert.ok(latestSession?.expires instanceof Date, 'Expected expires Date on persisted session');
    const ttlRemainingSec = Math.round((latestSession.expires.getTime() - Date.now()) / 1000);
    assert.ok(
      ttlRemainingSec > DEFAULT_SESSION_TTL_SECONDS - 120 &&
        ttlRemainingSec <= DEFAULT_SESSION_TTL_SECONDS + 120,
      'Expected session TTL to match 24h configuration'
    );

    // 3. Logout and confirm session removal
    const logoutRes = await requestJson({
      port,
      method: 'POST',
      path: '/api/auth/logout',
      cookieHeader: authCookie,
      csrfToken: regRes.body?.csrfToken,
    });
    assert.equal(logoutRes.status, 200);

    const postLogoutMe = await requestJson({
      port,
      method: 'GET',
      path: '/api/auth/me',
      cookieHeader: authCookie,
    });
    assert.equal(postLogoutMe.status, 401);

    const afterLogoutCount = await sessionsCollection.countDocuments();
    assert.ok(
      afterLogoutCount <= afterRegisterCount - 1,
      'Expected session document to be removed from MongoDB on logout'
    );

    console.log('MongoStore verification passed:');
    console.log('- Store type: MongoStore (MemoryStore disabled)');
    console.log(`- Database: ${dbName}, Collection: ${sessionsCollection.collectionName}`);
    console.log('- Native TTL index present: expires=1, expireAfterSeconds=0');
    console.log(`- Configured TTL: ${DEFAULT_SESSION_TTL_SECONDS}s (verified ~${ttlRemainingSec}s remaining)`);
    console.log('- Session persisted on register and removed on logout: OK');
  } finally {
    if (createdUserId) {
      await User.deleteOne({ _id: createdUserId }).catch(() => {});
    }
    await closeServer(server);
    if (store) {
      await store.close().catch(() => {});
    }
    await disconnectDB();
  }
};

if (require.main === module) {
  run().catch(async (error) => {
    console.error('MongoStore verification failed:', error.message);
    await disconnectDB().catch(() => {});
    process.exit(1);
  });
}

module.exports = {
  startEphemeralServer,
  closeServer,
};
