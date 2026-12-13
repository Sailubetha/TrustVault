import { useRef, useState } from 'react';
import { uploadDocument } from '../api/documentsApi';
import { ApiError } from '../api/http';
import { useAuth } from '../hooks/useAuth';
import {
  ALLOWED_UPLOAD_EXTENSIONS,
  ALLOWED_UPLOAD_MIME_TYPES,
  MAX_UPLOAD_SIZE_BYTES,
  formatFileSize,
} from '../utils/formatters';

const validateSelectedFile = (file) => {
  if (!file) {
    return 'Please choose a file to upload.';
  }
  if (file.size === 0) {
    return 'Selected file is empty. Empty files cannot be uploaded.';
  }
  if (file.size > MAX_UPLOAD_SIZE_BYTES) {
    return 'Selected file exceeds the 10 MB maximum size limit.';
  }

  const lowerName = String(file.name || '').toLowerCase();
  const hasAllowedExt = ALLOWED_UPLOAD_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  if (!hasAllowedExt) {
    return 'Unsupported file extension. Allowed formats: PDF, PNG, JPEG, and TXT.';
  }

  if (
    file.type &&
    file.type !== 'application/octet-stream' &&
    !ALLOWED_UPLOAD_MIME_TYPES.includes(file.type)
  ) {
    return 'Unsupported file type. Allowed formats: PDF, PNG, JPEG, and TXT.';
  }

  return '';
};

export function UploadDocumentCard({ onUploadSuccess, disabled = false }) {
  const { csrfToken, retryInit } = useAuth();
  const fileInputRef = useRef(null);

  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState('');

  const resetSelection = () => {
    setSelectedFile(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleFileChange = (event) => {
    setUploadError('');
    const file = event.target.files?.[0] || null;
    if (!file) {
      setSelectedFile(null);
      return;
    }

    const validationError = validateSelectedFile(file);
    if (validationError) {
      setUploadError(validationError);
      resetSelection();
      return;
    }

    setSelectedFile(file);
  };

  const handleUpload = async (event) => {
    event.preventDefault();
    setUploadError('');

    const validationError = validateSelectedFile(selectedFile);
    if (validationError) {
      setUploadError(validationError);
      return;
    }

    if (!csrfToken) {
      setUploadError('Security token missing. Refreshing session...');
      await retryInit();
      return;
    }

    setUploading(true);
    try {
      const result = await uploadDocument({
        file: selectedFile,
        csrfToken,
      });
      resetSelection();
      if (onUploadSuccess) {
        await onUploadSuccess(result?.document);
      }
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await retryInit();
        return;
      }
      setUploadError(error?.message || 'Document upload failed.');
    } finally {
      setUploading(false);
    }
  };

  const isBusy = uploading || disabled;

  return (
    <section className="upload-card" aria-labelledby="upload-heading">
      <div className="upload-card-header">
        <div>
          <h2 id="upload-heading">Upload private document</h2>
          <p className="upload-subtitle">
            Accepted formats: PDF, PNG, JPEG, and UTF-8 TXT up to 10 MB. Stored privately on the
            server.
          </p>
        </div>
      </div>

      {uploadError && (
        <div className="alert-error" role="alert" aria-live="polite">
          <span>{uploadError}</span>
        </div>
      )}

      <form className="upload-form" onSubmit={handleUpload}>
        <div className="upload-controls">
          <label className="file-picker-label" htmlFor="vault-file-input">
            <input
              ref={fileInputRef}
              id="vault-file-input"
              name="file"
              type="file"
              className="file-picker-input"
              accept=".pdf,.png,.jpg,.jpeg,.txt,application/pdf,image/png,image/jpeg,text/plain"
              onChange={handleFileChange}
              disabled={isBusy}
            />
            <span className="file-picker-button">Choose file</span>
            <span className="file-picker-text">
              {selectedFile
                ? `${selectedFile.name} (${formatFileSize(selectedFile.size)})`
                : 'No file selected'}
            </span>
          </label>

          <div className="upload-actions">
            {selectedFile && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setUploadError('');
                  resetSelection();
                }}
                disabled={isBusy}
              >
                Clear
              </button>
            )}
            <button
              type="submit"
              className="btn-primary upload-submit-btn"
              disabled={isBusy || !selectedFile}
            >
              {uploading ? 'Uploading...' : 'Upload document'}
            </button>
          </div>
        </div>
      </form>
    </section>
  );
}
