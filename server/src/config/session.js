const session = require('express-session');
const { MongoStore } = require('connect-mongo');
const mongoose = require('mongoose');

const SESSION_COOKIE_NAME = 'tv.sid';
const DEFAULT_SESSION_TTL_SECONDS = 60 * 60 * 24; // 24 hours
const DEFAULT_SESSION_COLLECTION = 'sessions';

const createMongoSessionStore = (options = {}) => {
  const {
    mongoClient,
    mongoUrl,
    dbName,
    ttlSeconds = DEFAULT_SESSION_TTL_SECONDS,
    collectionName = DEFAULT_SESSION_COLLECTION,
  } = options;

  const activeClient =
    mongoClient ||
    (mongoose.connection?.readyState === 1 ? mongoose.connection.getClient() : null);

  if (!activeClient && !mongoUrl) {
    throw new Error(
      'MongoDB session store requires an active MongoClient or mongoUrl; MemoryStore is disabled.'
    );
  }

  const resolvedDbName =
    dbName ||
    (activeClient && mongoose.connection?.readyState === 1 ? mongoose.connection.name : undefined);

  return MongoStore.create({
    ...(activeClient ? { client: activeClient } : { mongoUrl }),
    ...(resolvedDbName ? { dbName: resolvedDbName } : {}),
    collectionName,
    ttl: ttlSeconds,
    touchAfter: 3600,
    autoRemove: 'native',
  });
};

const createSessionMiddleware = (options = {}) => {
  const {
    sessionSecret,
    isProduction = false,
    cookieSameSite = 'lax',
    store,
    mongoClient,
    mongoUrl,
    dbName,
    ttlSeconds = DEFAULT_SESSION_TTL_SECONDS,
  } = options;

  if (!sessionSecret || typeof sessionSecret !== 'string') {
    throw new Error('SESSION_SECRET is required to initialize session middleware.');
  }

  if (cookieSameSite === 'none' && !isProduction) {
    throw new Error('COOKIE_SAME_SITE=none requires production HTTPS (secure cookies).');
  }

  // Never fall back to express-session's default in-memory MemoryStore.
  const resolvedStore =
    store ||
    createMongoSessionStore({
      mongoClient,
      mongoUrl,
      dbName,
      ttlSeconds,
    });

  const middleware = session({
    name: SESSION_COOKIE_NAME,
    secret: sessionSecret,
    store: resolvedStore,
    resave: false,
    saveUninitialized: false,
    proxy: Boolean(isProduction),
    cookie: {
      httpOnly: true,
      secure: Boolean(isProduction),
      sameSite: cookieSameSite,
      maxAge: ttlSeconds * 1000,
      path: '/',
    },
  });

  return { middleware, store: resolvedStore };
};

module.exports = {
  SESSION_COOKIE_NAME,
  DEFAULT_SESSION_TTL_SECONDS,
  DEFAULT_SESSION_COLLECTION,
  createMongoSessionStore,
  createSessionMiddleware,
};
