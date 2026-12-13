const crypto = require('crypto');

const SENSITIVE_KEY_PATTERNS = [
  'password',
  'passwordhash',
  'session',
  'sessionid',
  'sid',
  'cookie',
  'cookies',
  'csrftoken',
  'secret',
  'hmac',
  'token',
  'buffer',
  'storagepath',
  'authorization',
  'supabase',
];

const isSensitiveKey = (key) => {
  const lower = String(key).toLowerCase();
  return SENSITIVE_KEY_PATTERNS.some((pattern) => lower.includes(pattern));
};

const sanitizeMetadataValue = (value, depth = 0) => {
  if (value === null || value === undefined) return null;
  if (depth > 4) return '[truncated]';

  if (value instanceof Date) {
    return value.toISOString();
  }

  if (typeof value === 'string') {
    return value.length > 500 ? `${value.slice(0, 497)}...` : value;
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return Number.isFinite(value) || typeof value === 'boolean' ? value : null;
  }

  if (Array.isArray(value)) {
    return value.slice(0, 25).map((item) => sanitizeMetadataValue(item, depth + 1));
  }

  if (typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value)) {
      if (isSensitiveKey(key)) continue;
      const v = value[key];
      if (v === undefined) continue;
      out[key] = sanitizeMetadataValue(v, depth + 1);
    }
    return out;
  }

  return String(value);
};

const sanitizeMetadata = (metadata) => {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    return {};
  }
  return sanitizeMetadataValue(metadata, 0);
};

const canonicalizeValue = (value) => {
  if (value === null || typeof value === 'number' || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }

  if (value instanceof Date) {
    return JSON.stringify(value.toISOString());
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalizeValue(item))).join(',')}]`;
  }

  if (typeof value === 'object') {
    if (typeof value.toHexString === 'function') {
      return JSON.stringify(value.toHexString());
    }
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeValue(value[k])}`);
    return `{${entries.join(',')}}`;
  }

  return JSON.stringify(String(value));
};

const buildCanonicalEventPayload = ({
  eventId,
  seq,
  action,
  actorId,
  documentId,
  recipientId,
  timestamp,
  metadata,
  prevHash,
}) => {
  const isoTimestamp =
    timestamp instanceof Date ? timestamp.toISOString() : new Date(timestamp).toISOString();

  return canonicalizeValue({
    eventId: String(eventId),
    seq: Number(seq),
    action: String(action),
    actorId: actorId ? String(actorId) : null,
    documentId: documentId ? String(documentId) : null,
    recipientId: recipientId ? String(recipientId) : null,
    timestamp: isoTimestamp,
    metadata: metadata || {},
    prevHash: String(prevHash),
  });
};

const computeEntryHash = (canonicalPayload) =>
  crypto.createHash('sha256').update(canonicalPayload, 'utf8').digest('hex');

const computeEventHmac = ({ canonicalPayload, entryHash, hmacSecret }) =>
  crypto
    .createHmac('sha256', hmacSecret)
    .update(`${canonicalPayload}|${entryHash}`, 'utf8')
    .digest('hex');

const timingSafeHexEqual = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
};

const verifyEventCrypto = ({ event, hmacSecret }) => {
  const canonicalPayload = buildCanonicalEventPayload({
    eventId: event.eventId,
    seq: event.seq,
    action: event.action,
    actorId: event.actorId,
    documentId: event.documentId,
    recipientId: event.recipientId,
    timestamp: event.timestamp,
    metadata: event.metadata,
    prevHash: event.prevHash,
  });

  const expectedEntryHash = computeEntryHash(canonicalPayload);
  const hashValid = timingSafeHexEqual(expectedEntryHash, event.entryHash);

  const expectedHmac = computeEventHmac({
    canonicalPayload,
    entryHash: event.entryHash,
    hmacSecret,
  });
  const hmacValid = timingSafeHexEqual(expectedHmac, event.hmac);

  return {
    hashValid,
    hmacValid,
    expectedEntryHash,
  };
};

module.exports = {
  sanitizeMetadata,
  canonicalizeValue,
  buildCanonicalEventPayload,
  computeEntryHash,
  computeEventHmac,
  timingSafeHexEqual,
  verifyEventCrypto,
};
