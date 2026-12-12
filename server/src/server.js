const { loadEnv, validateEnv } = require('./config/env');
const { connectDB, disconnectDB } = require('./config/db');
const { createApp } = require('./app');

const startServer = async () => {
  loadEnv();

  let config;
  try {
    config = validateEnv(process.env, {
      requireDatabase: true,
      requireClientUrl: true,
      requireSessionSecret: true,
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

  const app = createApp({
    clientUrl: config.clientUrl,
    isProduction: config.isProduction,
    sessionSecret: config.sessionSecret,
    cookieSameSite: config.cookieSameSite,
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
