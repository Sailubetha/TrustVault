const multer = require('multer');
const { MAX_FILE_SIZE_BYTES } = require('../models/Document');

const createUploadMiddleware = (options = {}) => {
  const { maxFileSizeBytes = MAX_FILE_SIZE_BYTES } = options;

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: maxFileSizeBytes,
      files: 1,
      fields: 10,
    },
  }).single('file');

  return (req, res, next) => {
    upload(req, res, (err) => {
      if (!err) {
        return next();
      }

      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          const sizeErr = new Error('Uploaded file exceeds the 10 MB maximum size limit.');
          sizeErr.statusCode = 413;
          return next(sizeErr);
        }

        if (err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_UNEXPECTED_FILE') {
          const fieldErr = new Error('Only a single file in field "file" is allowed.');
          fieldErr.statusCode = 400;
          return next(fieldErr);
        }

        const uploadErr = new Error('Invalid multipart file upload.');
        uploadErr.statusCode = 400;
        return next(uploadErr);
      }

      const genericErr = new Error('Invalid multipart file upload.');
      genericErr.statusCode = 400;
      return next(genericErr);
    });
  };
};

module.exports = { createUploadMiddleware };
