const mongoose = require('mongoose');
const { isValidMongoUri } = require('./env');

/**
 * Classifies MongoDB connection errors into safe diagnostic messages
 * without exposing connection strings or credentials.
 */
const formatSafeDbErrorMessage = (error) => {
  const raw = typeof error?.message === 'string' ? error.message : 'Unknown database error';
  const normalized = raw.toLowerCase();

  if (normalized.includes('bad auth') || normalized.includes('authentication failed')) {
    return (
      'MongoDB authentication failed. Verify the Atlas Database Access username/password, ' +
      'ensure special characters in the password are URL-encoded, and check authSource.'
    );
  }

  if (
    normalized.includes('querysrv') ||
    normalized.includes('enotfound') ||
    normalized.includes('server selection timed out') ||
    normalized.includes('econnrefused')
  ) {
    return (
      'Unable to reach MongoDB server. Verify the cluster hostname, network connectivity, ' +
      'and MongoDB Atlas IP Access List settings.'
    );
  }

  return 'MongoDB connection failed. Verify MONGODB_URI format and cluster availability.';
};

const connectDB = async (mongoUri = process.env.MONGODB_URI) => {
  if (!mongoUri || typeof mongoUri !== 'string' || !mongoUri.trim()) {
    const err = new Error('MONGODB_URI is not configured.');
    err.code = 'DB_CONFIG_ERROR';
    throw err;
  }

  const trimmedUri = mongoUri.trim();
  if (!isValidMongoUri(trimmedUri)) {
    const err = new Error(
      'MONGODB_URI format is invalid. Expected mongodb:// or mongodb+srv:// without whitespace.'
    );
    err.code = 'DB_CONFIG_ERROR';
    throw err;
  }

  try {
    await mongoose.connect(trimmedUri, {
      serverSelectionTimeoutMS: 5000,
    });

    console.log('MongoDB connected successfully');
    console.log(`Database: ${mongoose.connection.name}`);
    return mongoose.connection;
  } catch (error) {
    const safeMessage = formatSafeDbErrorMessage(error);
    const wrapped = new Error(safeMessage);
    wrapped.code = 'DB_CONNECTION_ERROR';
    wrapped.cause = error;
    throw wrapped;
  }
};

const disconnectDB = async () => {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
};

module.exports = {
  connectDB,
  disconnectDB,
  formatSafeDbErrorMessage,
};
