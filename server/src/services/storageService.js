const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');
const { DEFAULT_SUPABASE_BUCKET } = require('../config/env');

const MIME_TO_SAFE_EXT = {
  'application/pdf': 'pdf',
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'text/plain': 'txt',
};

const SAFE_OWNER_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;

const storageError = (message, statusCode = 502) => {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = 'STORAGE_ERROR';
  return err;
};

const createSupabaseClient = ({ supabaseUrl, supabaseSecretKey }) => {
  if (!supabaseUrl || !supabaseSecretKey) {
    throw storageError('Supabase Storage configuration is missing.', 500);
  }

  return createClient(supabaseUrl, supabaseSecretKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
};

const buildStoragePath = (ownerId, mimeType) => {
  const owner = typeof ownerId === 'string' ? ownerId.trim() : '';
  if (!SAFE_OWNER_ID_REGEX.test(owner)) {
    throw storageError('Invalid owner identifier for storage path generation.', 400);
  }

  const ext = MIME_TO_SAFE_EXT[mimeType];
  if (!ext) {
    throw storageError('Unsupported MIME type for storage path generation.', 400);
  }

  const objectId = crypto.randomUUID();
  return `${owner}/${objectId}.${ext}`;
};

const toBuffer = async (data) => {
  if (!data) {
    throw storageError('Storage object payload is empty.', 502);
  }
  if (Buffer.isBuffer(data)) {
    return data;
  }
  if (typeof data.arrayBuffer === 'function') {
    const ab = await data.arrayBuffer();
    return Buffer.from(ab);
  }
  if (data instanceof Uint8Array || data instanceof ArrayBuffer) {
    return Buffer.from(data);
  }
  throw storageError('Unsupported storage payload type.', 502);
};

const createStorageService = (options = {}) => {
  const {
    supabaseUrl = process.env.SUPABASE_URL,
    supabaseSecretKey = process.env.SUPABASE_SECRET_KEY,
    bucketName = process.env.SUPABASE_BUCKET || DEFAULT_SUPABASE_BUCKET,
    client: injectedClient,
  } = options;

  let clientInstance = injectedClient || null;

  const getClient = () => {
    if (!clientInstance) {
      clientInstance = createSupabaseClient({ supabaseUrl, supabaseSecretKey });
    }
    return clientInstance;
  };

  const verifyPrivateBucket = async () => {
    const client = getClient();
    const { data, error } = await client.storage.getBucket(bucketName);

    if (error || !data) {
      throw storageError('Configured storage bucket could not be verified.', 503);
    }

    if (data.public !== false) {
      throw storageError('Configured storage bucket must be private.', 503);
    }

    return data;
  };

  const uploadObject = async ({ ownerId, buffer, mimeType }) => {
    if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
      throw storageError('Cannot upload an empty buffer.', 400);
    }

    await verifyPrivateBucket();

    const storagePath = buildStoragePath(ownerId, mimeType);
    const client = getClient();

    const { error } = await client.storage
      .from(bucketName)
      .upload(storagePath, buffer, {
        contentType: mimeType,
        upsert: false,
      });

    if (error) {
      throw storageError('Failed to upload document to private storage.', 502);
    }

    return { storagePath };
  };

  const downloadObject = async (storagePath) => {
    if (!storagePath || typeof storagePath !== 'string') {
      throw storageError('Invalid storage path.', 400);
    }

    await verifyPrivateBucket();

    const client = getClient();
    const { data, error } = await client.storage.from(bucketName).download(storagePath);

    if (error || !data) {
      throw storageError('Failed to retrieve document from private storage.', 502);
    }

    return toBuffer(data);
  };

  const deleteObject = async (storagePath) => {
    if (!storagePath || typeof storagePath !== 'string') {
      throw storageError('Invalid storage path.', 400);
    }

    await verifyPrivateBucket();

    const client = getClient();
    const { error } = await client.storage.from(bucketName).remove([storagePath]);

    if (error) {
      throw storageError('Failed to remove document from private storage.', 502);
    }
  };

  return {
    bucketName,
    verifyPrivateBucket,
    uploadObject,
    downloadObject,
    deleteObject,
  };
};

module.exports = {
  MIME_TO_SAFE_EXT,
  createSupabaseClient,
  buildStoragePath,
  createStorageService,
};
