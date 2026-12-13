const mongoose = require('mongoose');
const { User } = require('../models/User');

const toPublicUser = (userDoc) => {
  if (!userDoc) return null;
  if (typeof userDoc.toJSON === 'function') {
    return userDoc.toJSON();
  }
  return {
    id: String(userDoc._id || userDoc.id),
    name: userDoc.name,
    email: userDoc.email,
    createdAt: userDoc.createdAt,
    updatedAt: userDoc.updatedAt,
  };
};

const userRepository = {
  async create({ name, email, passwordHash }) {
    try {
      const user = await User.create({ name, email, passwordHash });
      return toPublicUser(user);
    } catch (error) {
      if (error?.code === 11000) {
        const conflict = new Error('An account with that email already exists');
        conflict.statusCode = 409;
        conflict.code = 'DUPLICATE_EMAIL';
        throw conflict;
      }
      if (error?.name === 'ValidationError') {
        const validation = new Error('Invalid user input');
        validation.statusCode = 400;
        validation.code = 'VALIDATION_ERROR';
        throw validation;
      }
      throw error;
    }
  },

  async findByEmail(email) {
    const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
    if (!normalized) return null;

    const userDoc = await User.findOne({ email: normalized });
    return toPublicUser(userDoc);
  },

  async findByEmailWithPasswordHash(email) {
    const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
    if (!normalized) return null;

    const userDoc = await User.findOne({ email: normalized }).select('+passwordHash');
    if (!userDoc) return null;

    return {
      user: toPublicUser(userDoc),
      passwordHash: userDoc.passwordHash,
    };
  },

  async findById(id) {
    if (!mongoose.isValidObjectId(id)) {
      return null;
    }
    const userDoc = await User.findById(id);
    return toPublicUser(userDoc);
  },
};

module.exports = userRepository;
