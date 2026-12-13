import { useCallback, useEffect, useRef, useState } from 'react';
import {
  downloadDocumentBlob,
  getDocumentPreview,
  getDocumentPreviewPage,
} from '../api/documentsApi';
import { ApiError } from '../api/http';
import { useAuth } from '../hooks/useAuth';
import { formatFileSize, formatFileType } from '../utils/formatters';

export function DocumentPreviewModal({ documentTarget, onClose }) {
  const { retryInit } = useAuth();

  const [preview, setPreview] = useState(null);
  const [loadingMeta, setLoadingMeta] = useState(true);
  const [metaError, setMetaError] = useState('');
  const [metaReloadNonce, setMetaReloadNonce] = useState(0);

  const [currentPage, setCurrentPage] = useState(1);
  const [loadingPage, setLoadingPage] = useState(false);
  const [pageError, setPageError] = useState('');
  const [pageImageUrl, setPageImageUrl] = useState(null);
  const [pageReloadNonce, setPageReloadNonce] = useState(0);

  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState('');

  const activeObjectUrlRef = useRef(null);

  const revokeActiveObjectUrl = useCallback(() => {
    if (activeObjectUrlRef.current) {
      URL.revokeObjectURL(activeObjectUrlRef.current);
      activeObjectUrlRef.current = null;
    }
  }, []);

  useEffect(() => {
    const handleKeyDown = (event) => {
      if (event.key === 'Escape' && !downloading) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [downloading, onClose]);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    getDocumentPreview({
      documentId: documentTarget.id,
      signal: controller.signal,
    })
      .then((data) => {
        if (!active) return;
        const previewData = data?.preview || null;
        setPreview(previewData);
        setMetaError('');
        setCurrentPage(1);
        if (previewData?.mode === 'images' && previewData?.pageCount > 0) {
          setLoadingPage(true);
        }
        setLoadingMeta(false);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        if (err instanceof ApiError && err.status === 401) {
          retryInit();
          return;
        }
        setPreview(null);
        setMetaError(err?.message || 'Unable to load document preview.');
        setLoadingMeta(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [documentTarget.id, metaReloadNonce, retryInit]);

  useEffect(() => {
    if (!preview || preview.mode !== 'images' || !preview.pageCount || preview.pageCount < 1) {
      return undefined;
    }

    let active = true;
    const controller = new AbortController();

    getDocumentPreviewPage({
      documentId: preview.documentId,
      pageNumber: currentPage,
      signal: controller.signal,
    })
      .then(({ blob }) => {
        if (!active) return;
        const nextUrl = URL.createObjectURL(blob);
        revokeActiveObjectUrl();
        activeObjectUrlRef.current = nextUrl;
        setPageImageUrl(nextUrl);
        setPageError('');
        setLoadingPage(false);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        if (err instanceof ApiError && err.status === 401) {
          retryInit();
          return;
        }
        revokeActiveObjectUrl();
        setPageImageUrl(null);
        setPageError(err?.message || 'Unable to load preview page.');
        setLoadingPage(false);
      });

    return () => {
      active = false;
      controller.abort();
      revokeActiveObjectUrl();
    };
  }, [preview, currentPage, pageReloadNonce, revokeActiveObjectUrl, retryInit]);

  const handleRetryMetadata = () => {
    setMetaError('');
    setLoadingMeta(true);
    setMetaReloadNonce((n) => n + 1);
  };

  const handleGoToPage = (nextPage) => {
    if (!preview || nextPage < 1 || nextPage > preview.pageCount || nextPage === currentPage) {
      return;
    }
    setPageError('');
    setLoadingPage(true);
    setCurrentPage(nextPage);
  };

  const handleRetryPage = () => {
    setPageError('');
    setLoadingPage(true);
    setPageReloadNonce((n) => n + 1);
  };

  const handleDownload = async () => {
    if (!preview?.canDownload || downloading) return;

    setDownloading(true);
    setDownloadError('');

    try {
      const { blob } = await downloadDocumentBlob({ documentId: preview.documentId });
      const downloadUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = downloadUrl;
      anchor.download = preview.originalName || documentTarget.originalName || 'document';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(downloadUrl), 1000);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await retryInit();
        return;
      }
      setDownloadError(err?.message || 'Unable to download original document.');
    } finally {
      setDownloading(false);
    }
  };

  const displayName = preview?.originalName || documentTarget.originalName || 'Document';
  const displayMime = preview?.mimeType || documentTarget.mimeType;

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={() => {
        if (!downloading) onClose();
      }}
    >
      <div
        className="preview-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="preview-dialog-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="preview-header">
          <div className="preview-title-block">
            <h2 id="preview-dialog-title">{displayName}</h2>
            <div className="preview-meta-row">
              <span className="type-badge">{formatFileType(displayMime)}</span>
              {typeof documentTarget.size === 'number' && (
                <span className="preview-meta-text">{formatFileSize(documentTarget.size)}</span>
              )}
              {preview?.permission && (
                <span
                  className={`permission-badge ${
                    preview.canDownload ? 'perm-download' : 'perm-view'
                  }`}
                >
                  {preview.permission === 'owner'
                    ? 'Owner access'
                    : preview.canDownload
                      ? 'Can download'
                      : 'View only'}
                </span>
              )}
            </div>
          </div>

          <div className="preview-header-actions">
            {preview?.canDownload === true && (
              <button
                type="button"
                className="btn-primary preview-download-btn"
                onClick={handleDownload}
                disabled={downloading || loadingMeta}
              >
                {downloading ? 'Downloading...' : 'Download original'}
              </button>
            )}
            <button
              type="button"
              className="btn-secondary"
              onClick={onClose}
              disabled={downloading}
            >
              Close
            </button>
          </div>
        </header>

        {downloadError && (
          <div className="alert-error preview-alert" role="alert" aria-live="polite">
            <span>{downloadError}</span>
          </div>
        )}

        <div className="preview-body">
          {loadingMeta ? (
            <div className="empty-state preview-state" aria-busy="true">
              <div className="spinner" aria-hidden="true" />
              <p>Loading protected preview...</p>
            </div>
          ) : metaError ? (
            <div className="alert-error preview-alert" role="alert" aria-live="polite">
              <span>{metaError}</span>
              <button
                type="button"
                className="alert-retry-btn"
                onClick={handleRetryMetadata}
              >
                Retry
              </button>
            </div>
          ) : !preview ? (
            <div className="empty-state preview-state">
              <h3>Preview unavailable</h3>
              <p>No preview data was returned for this document.</p>
            </div>
          ) : preview.mode === 'text' ? (
            preview.content && preview.content.length > 0 ? (
              <div className="preview-text-wrap">
                <pre className="preview-text-content">{preview.content}</pre>
              </div>
            ) : (
              <div className="empty-state preview-state">
                <h3>Empty text document</h3>
                <p>This plain text file contains no characters.</p>
              </div>
            )
          ) : preview.mode === 'images' ? (
            preview.pageCount < 1 ? (
              <div className="empty-state preview-state">
                <h3>No pages to display</h3>
                <p>This document has no renderable pages.</p>
              </div>
            ) : (
              <div className="preview-pages-stage">
                {preview.pageCount > 1 && (
                  <nav className="preview-pager" aria-label="Document page navigation">
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => handleGoToPage(currentPage - 1)}
                      disabled={loadingPage || currentPage <= 1}
                    >
                      Previous
                    </button>
                    <span className="preview-page-indicator">
                      Page {currentPage} of {preview.pageCount}
                    </span>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => handleGoToPage(currentPage + 1)}
                      disabled={loadingPage || currentPage >= preview.pageCount}
                    >
                      Next
                    </button>
                  </nav>
                )}

                <div className="preview-canvas-frame">
                  {loadingPage ? (
                    <div className="empty-state preview-state" aria-busy="true">
                      <div className="spinner" aria-hidden="true" />
                      <p>Rendering page {currentPage}...</p>
                    </div>
                  ) : pageError ? (
                    <div className="alert-error preview-alert" role="alert" aria-live="polite">
                      <span>{pageError}</span>
                      <button
                        type="button"
                        className="alert-retry-btn"
                        onClick={handleRetryPage}
                      >
                        Retry page
                      </button>
                    </div>
                  ) : pageImageUrl ? (
                    <img
                      src={pageImageUrl}
                      alt={`${displayName} — page ${currentPage} of ${preview.pageCount}`}
                      className="preview-page-image"
                    />
                  ) : (
                    <div className="empty-state preview-state">
                      <p>No preview image available.</p>
                    </div>
                  )}
                </div>
              </div>
            )
          ) : (
            <div className="empty-state preview-state">
              <h3>Unsupported preview mode</h3>
              <p>This preview format is not supported by the viewer.</p>
            </div>
          )}
        </div>

        <footer className="preview-footer">
          {preview?.canDownload === false ? (
            <span>
              View-only permission: original file download is disabled by server authorization.
            </span>
          ) : (
            <span>Protected preview served through authenticated TrustVault endpoints.</span>
          )}
        </footer>
      </div>
    </div>
  );
}
