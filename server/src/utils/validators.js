const { EMAIL_REGEX } = require('../models/User');

const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_BYTES = 72;

const validateRegisterInput = (body) => {
  const payload = body && typeof body === 'object' ? body : {};
  const errors = [];

  const name = typeof payload.name === 'string' ? payload.name.trim() : '';
  if (name.length < 2 || name.length > 80) {
    errors.push('Name must be between 2 and 80 characters.');
  }

  const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email)) {
    errors.push('Please provide a valid email address.');
  }

  const password = typeof payload.password === 'string' ? payload.password : '';
  const passwordBytes = Buffer.byteLength(password, 'utf8');
  if (password.length < MIN_PASSWORD_LENGTH) {
    errors.push(`Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`);
  } else if (passwordBytes > MAX_PASSWORD_BYTES) {
    errors.push(`Password cannot exceed ${MAX_PASSWORD_BYTES} bytes.`);
  }

  if (errors.length > 0) {
    const err = new Error(errors[0]);
    err.statusCode = 400;
    err.details = errors;
    throw err;
  }

  return { name, email, password };
};

const validateLoginInput = (body) => {
  const payload = body && typeof body === 'object' ? body : {};

  const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
  const password = typeof payload.password === 'string' ? payload.password : '';

  if (!email || !EMAIL_REGEX.test(email) || !password) {
    const err = new Error('Email and password are required.');
    err.statusCode = 400;
    throw err;
  }

  return { email, password };
};

module.exports = {
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_BYTES,
  validateRegisterInput,
  validateLoginInput,
};
