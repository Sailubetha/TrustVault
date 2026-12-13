const crypto = require('crypto');
const path = require('path');
const { ALLOWED_MIME_TYPES, MAX_FILE_SIZE_BYTES } = require('../models/Document');

const EXTENSION_TO_MIME = {
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.txt': 'text/plain',
};

const ALLOWED_MIME_SET = new Set(ALLOWED_MIME_TYPES);
const PDF_HEADER_REGEX = /^%PDF-[12]\.\d/;
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const IHDR_CHUNK = Buffer.from('IHDR', 'ascii');
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: true });

const validationError = (message, statusCode = 400) => {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
};

/**
 * Strips directory components, control chars, and traversal patterns from a filename.
 */
const sanitizeFilename = (rawName, fallbackExt = '') => {
  if (typeof rawName !== 'string') {
    return `document${fallbackExt}`;
  }

  // Normalize Windows and POSIX separators before taking basename
  const normalized = rawName.replace(/\\/g, '/').replace(/\0/g, '');
  let base = path.posix.basename(normalized);

  // Strip ASCII control characters and reserved filesystem characters
  base = Array.from(base)
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 0x20 && code !== 0x7f && !'<>:"/\\|?*'.includes(ch);
    })
    .join('')
    .replace(/\.\.+/g, '.')
    .replace(/\s+/g, ' ')
    .trim();

  // Prevent hidden dotfiles or empty basenames
  base = base.replace(/^\.+/, '');

  if (!base || base === '.' || base === '..') {
    return `document${fallbackExt}`;
  }

  if (base.length > 255) {
    const ext = path.posix.extname(base).slice(0, 16);
    const stem = base.slice(0, 255 - ext.length);
    return `${stem || 'document'}${ext}`;
  }

  return base;
};

const isValidPdf = (buffer) => {
  if (buffer.length < 16) return false;
  const header = buffer.subarray(0, 16).toString('ascii');
  if (!PDF_HEADER_REGEX.test(header)) return false;

  const tailStart = Math.max(0, buffer.length - 1024);
  const tail = buffer.subarray(tailStart).toString('latin1');
  return tail.includes('%%EOF');
};

const isValidPng = (buffer) => {
  if (buffer.length < 24) return false;
  if (!buffer.subarray(0, 8).equals(PNG_SIGNATURE)) return false;
  return buffer.subarray(12, 16).equals(IHDR_CHUNK);
};

const isValidJpeg = (buffer) => {
  if (buffer.length < 4) return false;
  const startsWithSoi =
    buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  const endsWithEoi =
    buffer[buffer.length - 2] === 0xff && buffer[buffer.length - 1] === 0xd9;
  return startsWithSoi && endsWithEoi;
};

const startsWithKnownBinarySignature = (buffer) => {
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) return true; // PE/EXE (MZ)
  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer.subarray(1, 4).toString('ascii') === 'ELF') {
    return true;
  }
  if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04) {
    return true; // ZIP
  }
  if (buffer.length >= 8 && buffer.subarray(0, 8).equals(PNG_SIGNATURE)) return true;
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return true;
  if (buffer.length >= 5 && buffer.subarray(0, 5).toString('ascii') === '%PDF-') return true;
  return false;
};

const isValidUtf8PlainText = (buffer) => {
  if (buffer.length === 0) return false;
  if (startsWithKnownBinarySignature(buffer)) return false;

  for (let i = 0; i < buffer.length; i += 1) {
    const byte = buffer[i];
    if (byte === 0x00) return false; // NUL byte indicates binary
    const isAllowedControl = byte === 0x09 || byte === 0x0a || byte === 0x0d; // \t \n \r
    if ((byte < 0x20 && !isAllowedControl) || byte === 0x7f) {
      return false;
    }
  }

  try {
    TEXT_DECODER.decode(buffer);
    return true;
  } catch {
    return false;
  }
};

const VERIFIERS = {
  'application/pdf': isValidPdf,
  'image/png': isValidPng,
  'image/jpeg': isValidJpeg,
  'text/plain': isValidUtf8PlainText,
};

/**
 * Validates multipart file upload against size limits, extension allowlist,
 * client MIME sanity check, and strict server-side signature/content verification.
 */
const inspectAndValidateFile = (file) => {
  if (!file || !Buffer.isBuffer(file.buffer)) {
    throw validationError('A file upload in field "file" is required.', 400);
  }

  if (file.buffer.length === 0) {
    throw validationError('Uploaded file cannot be empty.', 400);
  }

  if (file.buffer.length > MAX_FILE_SIZE_BYTES) {
    throw validationError('Uploaded file exceeds the 10 MB maximum size limit.', 413);
  }

  const sanitizedName = sanitizeFilename(file.originalname);
  const ext = path.posix.extname(sanitizedName).toLowerCase();
  const expectedMimeFromExt = EXTENSION_TO_MIME[ext];

  if (!expectedMimeFromExt) {
    throw validationError(
      'Unsupported file extension. Allowed formats: PDF, PNG, JPEG, and TXT.',
      400
    );
  }

  const clientMime =
    typeof file.mimetype === 'string' ? file.mimetype.split(';')[0].trim().toLowerCase() : '';

  if (clientMime && clientMime !== 'application/octet-stream' && !ALLOWED_MIME_SET.has(clientMime)) {
    throw validationError(
      'Unsupported file MIME type. Allowed formats: PDF, PNG, JPEG, and TXT.',
      400
    );
  }

  if (clientMime && clientMime !== 'application/octet-stream' && clientMime !== expectedMimeFromExt) {
    throw validationError('File MIME type does not match its file extension.', 400);
  }

  const verifier = VERIFIERS[expectedMimeFromExt];
  if (!verifier || !verifier(file.buffer)) {
    throw validationError(
      'File signature or content is invalid or does not match the declared format.',
      400
    );
  }

  const sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');

  return {
    originalName: sanitizedName,
    mimeType: expectedMimeFromExt,
    size: file.buffer.length,
    sha256,
    buffer: file.buffer,
  };
};

module.exports = {
  EXTENSION_TO_MIME,
  sanitizeFilename,
  isValidPdf,
  isValidPng,
  isValidJpeg,
  isValidUtf8PlainText,
  inspectAndValidateFile,
};
