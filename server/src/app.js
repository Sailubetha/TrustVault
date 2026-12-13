const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const { createSessionMiddleware } = require('./config/session');
const { createAuditService } = require('./services/auditService');
const { createAuthRouter } = require('./routes/authRoutes');
const { createDocumentRouter } = require('./routes/documentRoutes');
const { createAuditRouter } = require('./routes/auditRoutes');

/**
 * Creates and configures the Express application without binding a port
 * or initiating database connections, enabling isolated Supertest testing.
 */
const createApp = (config = {}) => {
  const {
    clientUrl,
    isProduction = false,
    sessionSecret,
    cookieSameSite = 'lax',
    sessionStore,
    mongoClient,
    mongoUrl,
    dbName,
    userRepo,
    documentRepo,
    shareRepo,
    auditRepo,
    auditHmacSecret,
    auditService,
    storageService,
    previewService,
    documentService,
    shareService,
    maxFileSizeBytes,
    bcryptCost,
    csrfTtlMs,
    rateLimitConfig,
  } = config;

  const app = express();

  app.disable('x-powered-by');
  if (isProduction) {
    app.set('trust proxy', 1);
  }

  app.use(helmet());

  if (clientUrl) {
    const allowedOrigins = Array.isArray(clientUrl)
      ? clientUrl
      : String(clientUrl)
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean);

    app.use(
      cors({
        origin: (requestOrigin, callback) => {
          if (!requestOrigin || allowedOrigins.includes(requestOrigin)) {
            return callback(null, true);
          }
          return callback(null, false);
        },
        credentials: true,
        methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'X-CSRF-Token'],
      })
    );
  }

  app.use(express.json({ limit: '1mb' }));

  const { middleware: sessionMiddleware, store: resolvedStore } = createSessionMiddleware({
    sessionSecret,
    isProduction,
    cookieSameSite,
    store: sessionStore,
    mongoClient,
    mongoUrl,
    dbName,
  });

  app.locals.sessionStore = resolvedStore;
  app.use(sessionMiddleware);

  const resolvedAuditService =
    auditService ||
    createAuditService({
      auditRepo,
      documentRepo,
      hmacSecret: auditHmacSecret || process.env.AUDIT_HMAC_SECRET,
    });

  app.get('/api/health', (req, res) => {
    res.status(200).json({
      success: true,
      message: 'TrustVault API is running',
    });
  });

  app.use(
    '/api/auth',
    createAuthRouter({
      userRepo,
      auditService: resolvedAuditService,
      bcryptCost,
      isProduction,
      cookieSameSite,
      csrfTtlMs,
      rateLimitConfig,
    })
  );

  app.use(
    '/api/documents',
    createDocumentRouter({
      userRepo,
      documentRepo,
      shareRepo,
      storageService,
      previewService,
      documentService,
      shareService,
      auditService: resolvedAuditService,
      maxFileSizeBytes,
    })
  );

  app.use(
    '/api/audit',
    createAuditRouter({
      userRepo,
      auditRepo,
      documentRepo,
      auditHmacSecret,
      auditService: resolvedAuditService,
    })
  );

  app.use((req, res) => {
    res.status(404).json({
      success: false,
      message: 'Route not found',
    });
  });

  // Express 5 error handler: never leak stack traces or internal secrets
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({
        success: false,
        message: 'Invalid JSON payload',
      });
    }

    const rawStatus = err?.statusCode ?? err?.status;
    const statusCode = Number.isInteger(rawStatus) && rawStatus >= 400 ? rawStatus : 500;

    const message = statusCode < 500 && err?.message
      ? err.message
      : 'Internal server error';

    if (statusCode >= 500) {
      console.error('Unhandled request error:', err?.message || 'Unknown error');
    }

    return res.status(statusCode).json({
      success: false,
      message,
    });
  });

  return app;
};

module.exports = { createApp };
