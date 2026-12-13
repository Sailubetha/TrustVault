const { loadEnv, validateEnv } = require('./config/env');
const { connectDB, disconnectDB } = require('./config/db');
const { createStorageService } = require('./services/storageService');
const { createApp } = require('./app');

const startServer = async () => {
  loadEnv();

  let config;
  try {
    config = validateEnv(process.env, {
      requireDatabase: true,
      requireClientUrl: true,
      requireSessionSecret: true,
      requireSupabase: true,
      requireAuditHmacSecret: true,
    });
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }

  try {
    await connectDB(config.mongoUri);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }

  const storageService = createStorageService({
    supabaseUrl: config.supabaseUrl,
    supabaseSecretKey: config.supabaseSecretKey,
    bucketName: config.supabaseBucket,
  });

  try {
    await storageService.verifyPrivateBucket();
    console.log(`Supabase private storage verified (bucket: ${storageService.bucketName})`);
  } catch (error) {
    console.error(error.message);
    await disconnectDB().catch(() => {});
    process.exit(1);
  }

  const app = createApp({
    clientUrl: config.clientUrl,
    isProduction: config.isProduction,
    sessionSecret: config.sessionSecret,
    cookieSameSite: config.cookieSameSite,
    auditHmacSecret: config.auditHmacSecret,
    storageService,
  });

  const server = app.listen(config.port, () => {
    console.log(`TrustVault API running on port ${config.port} (${config.nodeEnv})`);
  });

  const shutdown = async (signal) => {
    console.log(`${signal} received, shutting down gracefully`);
    server.close(async () => {
      try {
        await disconnectDB();
      } finally {
        process.exit(0);
      }
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  return server;
};

if (require.main === module) {
  startServer();
}

module.exports = { startServer };
