const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const session = require('express-session');
const { MongoStore } = require('connect-mongo');
const { SERVER_ENV_PATH, loadEnv, validateEnv } = require('../src/config/env');
const { connectDB, formatSafeDbErrorMessage } = require('../src/config/db');
const {
  DEFAULT_SESSION_TTL_SECONDS,
  createMongoSessionStore,
  createSessionMiddleware,
} = require('../src/config/session');

const VALID_TEST_SECRET = '9f3c7e2a1b4d8f6c0e5a2b7d9c4f1a8e3b6d0c5f2a9e7b4d1c8f3a6e0b5d2c9a';

describe('Environment, Session, and DB configuration', () => {
  it('resolves SERVER_ENV_PATH to server/.env regardless of cwd', () => {
    const expected = path.resolve(__dirname, '../.env');
    assert.equal(SERVER_ENV_PATH, expected);
  });

  it('loadEnv loads variables from an explicit env file path', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustvault-env-'));
    const tmpEnvPath = path.join(tmpDir, '.env');
    const key = 'TRUSTVAULT_TEST_ENV_KEY';
    const prev = process.env[key];

    try {
      delete process.env[key];
      fs.writeFileSync(tmpEnvPath, `${key}=loaded-from-file\n`, 'utf8');
      loadEnv({ path: tmpEnvPath, quiet: true });
      assert.equal(process.env[key], 'loaded-from-file');
    } finally {
      if (prev === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = prev;
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('validateEnv accepts valid configuration', () => {
    const config = validateEnv({
      NODE_ENV: 'production',
      PORT: '5050',
      CLIENT_URL: 'https://trustvault.example.com',
      MONGODB_URI: 'mongodb+srv://user:pass@cluster.example.mongodb.net/trustvault',
      SESSION_SECRET: VALID_TEST_SECRET,
      COOKIE_SAME_SITE: 'none',
    });

    assert.equal(config.nodeEnv, 'production');
    assert.equal(config.isProduction, true);
    assert.equal(config.port, 5050);
    assert.equal(config.clientUrl, 'https://trustvault.example.com');
    assert.equal(config.cookieSameSite, 'none');
    assert.equal(config.supabaseBucket, 'trustvault-documents');
  });

  it('validateEnv validates Supabase configuration without leaking SUPABASE_SECRET_KEY', () => {
    const fakeSecretKey = 'sb_secret_super_sensitive_value_123456';

    const valid = validateEnv(
      {
        NODE_ENV: 'development',
        CLIENT_URL: 'http://localhost:5173',
        MONGODB_URI: 'mongodb://localhost:27017/trustvault',
        SESSION_SECRET: VALID_TEST_SECRET,
        SUPABASE_URL: 'https://projref.supabase.co',
        SUPABASE_SECRET_KEY: fakeSecretKey,
      },
      { requireSupabase: true }
    );
    assert.equal(valid.supabaseUrl, 'https://projref.supabase.co');
    assert.equal(valid.supabaseSecretKey, fakeSecretKey);
    assert.equal(valid.supabaseBucket, 'trustvault-documents');

    assert.throws(
      () =>
        validateEnv(
          {
            NODE_ENV: 'development',
            CLIENT_URL: 'http://localhost:5173',
            MONGODB_URI: 'mongodb://localhost:27017/trustvault',
            SESSION_SECRET: VALID_TEST_SECRET,
            SUPABASE_URL: 'ftp://invalid-url',
            SUPABASE_SECRET_KEY: 'short',
            SUPABASE_BUCKET: 'INVALID/BUCKET',
          },
          { requireSupabase: true }
        ),
      (err) => {
        assert.match(err.message, /SUPABASE_URL/);
        assert.match(err.message, /SUPABASE_SECRET_KEY/);
        assert.match(err.message, /SUPABASE_BUCKET/);
        assert.equal(err.message.includes('short'), false);
        assert.equal(err.message.includes('ftp://invalid-url'), false);
        return true;
      }
    );
  });

  it('validateEnv requires strong AUDIT_HMAC_SECRET distinct from SESSION_SECRET without leaking it', () => {
    const auditSecret = 'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff';

    const valid = validateEnv(
      {
        NODE_ENV: 'production',
        CLIENT_URL: 'https://trustvault.example.com',
        MONGODB_URI: 'mongodb+srv://user:pass@cluster.example.mongodb.net/trustvault',
        SESSION_SECRET: VALID_TEST_SECRET,
        AUDIT_HMAC_SECRET: auditSecret,
      },
      { requireAuditHmacSecret: true }
    );
    assert.equal(valid.auditHmacSecret, auditSecret);

    assert.throws(
      () =>
        validateEnv(
          {
            NODE_ENV: 'production',
            CLIENT_URL: 'https://trustvault.example.com',
            MONGODB_URI: 'mongodb+srv://user:pass@cluster.example.mongodb.net/trustvault',
            SESSION_SECRET: VALID_TEST_SECRET,
            AUDIT_HMAC_SECRET: VALID_TEST_SECRET,
          },
          { requireAuditHmacSecret: true }
        ),
      (err) => {
        assert.match(err.message, /separate from SESSION_SECRET/);
        assert.equal(err.message.includes(VALID_TEST_SECRET), false);
        return true;
      }
    );

    assert.throws(
      () =>
        validateEnv(
          {
            NODE_ENV: 'production',
            CLIENT_URL: 'https://trustvault.example.com',
            MONGODB_URI: 'mongodb+srv://user:pass@cluster.example.mongodb.net/trustvault',
            SESSION_SECRET: VALID_TEST_SECRET,
          },
          { requireAuditHmacSecret: true }
        ),
      (err) => {
        assert.match(err.message, /AUDIT_HMAC_SECRET is required/);
        return true;
      }
    );
  });

  it('validateEnv rejects invalid values and weak SESSION_SECRET without leaking secrets', () => {
    const secretLikeBadUri = 'http://user:SuperSecretPass123!@cluster.example.com/db';
    const weakSecret = 'short-weak-secret-123';

    assert.throws(
      () =>
        validateEnv({
          NODE_ENV: 'staging',
          PORT: '99999',
          CLIENT_URL: 'not-a-url',
          MONGODB_URI: secretLikeBadUri,
          SESSION_SECRET: weakSecret,
          COOKIE_SAME_SITE: 'invalid',
        }),
      (err) => {
        assert.equal(err.code, 'ENV_VALIDATION_ERROR');
        assert.match(err.message, /NODE_ENV/);
        assert.match(err.message, /PORT/);
        assert.match(err.message, /CLIENT_URL/);
        assert.match(err.message, /MONGODB_URI/);
        assert.match(err.message, /SESSION_SECRET/);
        assert.match(err.message, /COOKIE_SAME_SITE/);
        assert.equal(err.message.includes('SuperSecretPass123!'), false);
        assert.equal(err.message.includes(secretLikeBadUri), false);
        assert.equal(err.message.includes(weakSecret), false);
        return true;
      }
    );
  });

  it('validateEnv rejects missing SESSION_SECRET and COOKIE_SAME_SITE=none outside production', () => {
    assert.throws(
      () =>
        validateEnv({
          NODE_ENV: 'development',
          CLIENT_URL: 'http://localhost:5173',
          MONGODB_URI: 'mongodb://localhost:27017/trustvault',
          COOKIE_SAME_SITE: 'none',
        }),
      (err) => {
        assert.match(err.message, /SESSION_SECRET is required/);
        assert.match(err.message, /COOKIE_SAME_SITE=none requires NODE_ENV=production/);
        return true;
      }
    );
  });

  it('session configuration refuses to use express-session default MemoryStore', () => {
    assert.throws(
      () => createMongoSessionStore({}),
      /MemoryStore is disabled/
    );

    assert.throws(
      () =>
        createSessionMiddleware({
          sessionSecret: VALID_TEST_SECRET,
          isProduction: false,
        }),
      /MemoryStore is disabled/
    );
  });

  it('MongoStore configures target database, sessions collection, and native TTL index', async () => {
    let capturedDbName = null;
    let capturedCollectionName = null;
    let capturedIndexSpec = null;
    let capturedIndexOptions = null;

    const mockMongoClient = {
      db(name) {
        capturedDbName = name;
        return {
          collection(colName) {
            capturedCollectionName = colName;
            return {
              async createIndex(spec, opts) {
                capturedIndexSpec = spec;
                capturedIndexOptions = opts;
                return 'expires_1';
              },
            };
          },
        };
      },
      async close() {},
    };

    const { store } = createSessionMiddleware({
      sessionSecret: VALID_TEST_SECRET,
      isProduction: false,
      mongoClient: mockMongoClient,
      dbName: 'trustvault',
    });

    assert.ok(store instanceof MongoStore);
    assert.equal(store instanceof session.MemoryStore, false);
    assert.equal(store.options.ttl, DEFAULT_SESSION_TTL_SECONDS);
    assert.equal(store.options.autoRemove, 'native');

    await store.collectionP;
    assert.equal(capturedDbName, 'trustvault');
    assert.equal(capturedCollectionName, 'sessions');
    assert.deepEqual(capturedIndexSpec, { expires: 1 });
    assert.equal(capturedIndexOptions.expireAfterSeconds, 0);
  });

  it('connectDB rejects missing or invalid URIs cleanly without leaking credentials', async () => {
    await assert.rejects(
      () => connectDB(''),
      (err) => {
        assert.equal(err.code, 'DB_CONFIG_ERROR');
        return true;
      }
    );

    const invalidUri = 'postgres://user:SecretToken99@localhost:5432/db';
    await assert.rejects(
      () => connectDB(invalidUri),
      (err) => {
        assert.equal(err.code, 'DB_CONFIG_ERROR');
        assert.equal(err.message.includes('SecretToken99'), false);
        return true;
      }
    );
  });

  it('formatSafeDbErrorMessage maps auth and network errors safely', () => {
    const authMsg = formatSafeDbErrorMessage(
      new Error('MongoServerError: bad auth : authentication failed')
    );
    assert.match(authMsg, /authentication failed/i);
    assert.match(authMsg, /URL-encoded/i);

    const netMsg = formatSafeDbErrorMessage(
      new Error('querySrv ENOTFOUND _mongodb._tcp.cluster0.mongodb.net')
    );
    assert.match(netMsg, /Unable to reach MongoDB server/i);
    assert.equal(netMsg.includes('cluster0.mongodb.net'), false);
  });
});
