import { useCallback, useEffect, useState } from 'react';
import {
  createDocumentShare,
  listDocumentShares,
  revokeDocumentShare,
  updateDocumentShare,
} from '../api/documentsApi';
import { ApiError } from '../api/http';
import { useAuth } from '../hooks/useAuth';
import { formatDate } from '../utils/formatters';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SUPPORTED_PERMISSIONS = ['view', 'download'];

export function ShareDocumentModal({ documentTarget, onSharesChanged, onClose }) {
  const { csrfToken, retryInit } = useAuth();

  const [shares, setShares] = useState([]);
  const [loading, setLoading] = useState(true);
  const [reloadNonce, setReloadNonce] = useState(0);

  const [email, setEmail] = useState('');
  const [permission, setPermission] = useState('view');
  const [submitting, setSubmitting] = useState(false);
  const [busyShareId, setBusyShareId] = useState(null);
  const [pendingRevokeId, setPendingRevokeId] = useState(null);

  const [errorMessage, setErrorMessage] = useState('');
  const [successMessage, setSuccessMessage] = useState('');

  const isBusy = submitting || Boolean(busyShareId);

  useEffect(() => {
    const handleKeyDown = (event) => {
      if (event.key === 'Escape' && !isBusy) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isBusy, onClose]);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    listDocumentShares({
      documentId: documentTarget.id,
      signal: controller.signal,
    })
      .then((data) => {
        if (!active) return;
        setShares(Array.isArray(data?.shares) ? data.shares : []);
        setErrorMessage('');
        setLoading(false);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        if (err instanceof ApiError && err.status === 401) {
          retryInit();
          return;
        }
        setErrorMessage(err?.message || 'Unable to load shares for this document.');
        setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [documentTarget.id, reloadNonce, retryInit]);

  const reloadShares = useCallback(async () => {
    const data = await listDocumentShares({ documentId: documentTarget.id });
    setShares(Array.isArray(data?.shares) ? data.shares : []);
    if (onSharesChanged) {
      await onSharesChanged();
    }
  }, [documentTarget.id, onSharesChanged]);

  const handleRetryLoad = () => {
    setErrorMessage('');
    setLoading(true);
    setReloadNonce((n) => n + 1);
  };

  const handleCreateShare = async (event) => {
    event.preventDefault();
    setErrorMessage('');
    setSuccessMessage('');

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !EMAIL_PATTERN.test(trimmedEmail)) {
      setErrorMessage('Please enter a valid recipient email address.');
      return;
    }

    if (!SUPPORTED_PERMISSIONS.includes(permission)) {
      setErrorMessage('Permission must be either view or download.');
      return;
    }

    if (!csrfToken) {
      setErrorMessage('Security token missing. Refreshing session...');
      await retryInit();
      return;
    }

    setSubmitting(true);
    try {
      const res = await createDocumentShare({
        documentId: documentTarget.id,
        email: trimmedEmail,
        permission,
        csrfToken,
      });

      const recipientEmail = res?.share?.recipient?.email || trimmedEmail;
      setEmail('');
      setPermission('view');
      setSuccessMessage(`Shared with ${recipientEmail} (${permission}).`);
      await reloadShares();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await retryInit();
        return;
      }
      setErrorMessage(err?.message || 'Unable to share document.');
    } finally {
      setSubmitting(false);
    }
  };

  const handlePermissionChange = async (share, nextPermission) => {
    if (!SUPPORTED_PERMISSIONS.includes(nextPermission) || nextPermission === share.permission) {
      return;
    }

    if (!csrfToken) {
      setErrorMessage('Security token missing. Refreshing session...');
      await retryInit();
      return;
    }

    setErrorMessage('');
    setSuccessMessage('');
    setBusyShareId(share.id);

    try {
      await updateDocumentShare({
        documentId: documentTarget.id,
        shareId: share.id,
        permission: nextPermission,
        csrfToken,
      });
      const label = share.recipient?.email || share.recipient?.name || 'recipient';
      setSuccessMessage(`Updated permission for ${label} to ${nextPermission}.`);
      await reloadShares();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await retryInit();
        return;
      }
      setErrorMessage(err?.message || 'Unable to update sharing permission.');
    } finally {
      setBusyShareId(null);
    }
  };

  const handleConfirmRevoke = async (share) => {
    if (!csrfToken) {
      setErrorMessage('Security token missing. Refreshing session...');
      setPendingRevokeId(null);
      await retryInit();
      return;
    }

    setErrorMessage('');
    setSuccessMessage('');
    setBusyShareId(share.id);

    try {
      await revokeDocumentShare({
        documentId: documentTarget.id,
        shareId: share.id,
        csrfToken,
      });
      setPendingRevokeId(null);
      const label = share.recipient?.email || share.recipient?.name || 'recipient';
      setSuccessMessage(`Revoked access for ${label}.`);
      await reloadShares();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setPendingRevokeId(null);
        await retryInit();
        return;
      }
      setPendingRevokeId(null);
      setErrorMessage(err?.message || 'Unable to revoke share.');
    } finally {
      setBusyShareId(null);
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={() => {
        if (!isBusy) onClose();
      }}
    >
      <div
        className="share-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="share-dialog-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="preview-header">
          <div className="preview-title-block">
            <h2 id="share-dialog-title">Manage sharing</h2>
            <p className="share-doc-subtitle">{documentTarget.originalName}</p>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={onClose}
            disabled={isBusy}
          >
            Close
          </button>
        </header>

        <div className="share-modal-body">
          {successMessage && (
            <div className="alert-success" role="status" aria-live="polite">
              <span>{successMessage}</span>
              <button
                type="button"
                className="alert-dismiss-btn"
                onClick={() => setSuccessMessage('')}
                aria-label="Dismiss status message"
              >
                Dismiss
              </button>
            </div>
          )}

          {errorMessage && (
            <div className="alert-error" role="alert" aria-live="polite">
              <span>{errorMessage}</span>
              {loading === false && shares.length === 0 && (
                <button
                  type="button"
                  className="alert-retry-btn"
                  onClick={handleRetryLoad}
                  disabled={isBusy}
                >
                  Retry
                </button>
              )}
            </div>
          )}

          <form className="share-add-form" onSubmit={handleCreateShare} noValidate>
            <div className="share-form-grid">
              <div className="field-group">
                <label htmlFor="share-recipient-email">Recipient email</label>
                <input
                  id="share-recipient-email"
                  name="email"
                  type="email"
                  placeholder="colleague@company.com"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (errorMessage) setErrorMessage('');
                  }}
                  disabled={isBusy}
                  required
                />
              </div>

              <div className="field-group">
                <label htmlFor="share-permission-select">Permission</label>
                <select
                  id="share-permission-select"
                  name="permission"
                  className="select-input"
                  value={permission}
                  onChange={(e) => setPermission(e.target.value)}
                  disabled={isBusy}
                >
                  <option value="view">View only</option>
                  <option value="download">Download</option>
                </select>
              </div>

              <div className="share-submit-wrap">
                <button
                  type="submit"
                  className="btn-primary share-submit-btn"
                  disabled={isBusy}
                >
                  {submitting ? 'Sharing...' : 'Share'}
                </button>
              </div>
            </div>
          </form>

          <section className="share-list-section" aria-labelledby="active-shares-heading">
            <h3 id="active-shares-heading">Active shares ({shares.length})</h3>

            {loading ? (
              <div className="empty-state" aria-busy="true">
                <div className="spinner" aria-hidden="true" />
                <p>Loading sharing permissions...</p>
              </div>
            ) : shares.length === 0 ? (
              <div className="empty-state">
                <p>This document is private and not shared with any other users.</p>
              </div>
            ) : (
              <ul className="share-list">
                {shares.map((share) => {
                  const rowBusy = busyShareId === share.id;
                  const confirmingRevoke = pendingRevokeId === share.id;
                  const recipientName = share.recipient?.name || 'Registered user';
                  const recipientEmail = share.recipient?.email || share.recipient?.id || '';

                  return (
                    <li key={share.id} className="share-row">
                      <div className="share-recipient-info">
                        <span className="share-recipient-name">{recipientName}</span>
                        <span className="share-recipient-email">{recipientEmail}</span>
                        <span className="share-timestamps">
                          Shared {formatDate(share.createdAt)}
                          {share.updatedAt && share.updatedAt !== share.createdAt
                            ? ` • Updated ${formatDate(share.updatedAt)}`
                            : ''}
                        </span>
                      </div>

                      <div className="share-row-controls">
                        <label
                          className="sr-only"
                          htmlFor={`perm-select-${share.id}`}
                        >
                          Permission for {recipientEmail || recipientName}
                        </label>
                        <select
                          id={`perm-select-${share.id}`}
                          className="select-input select-compact"
                          value={share.permission}
                          onChange={(e) => handlePermissionChange(share, e.target.value)}
                          disabled={isBusy}
                        >
                          <option value="view">View only</option>
                          <option value="download">Download</option>
                        </select>

                        {confirmingRevoke ? (
                          <div className="revoke-confirm-group">
                            <button
                              type="button"
                              className="btn-danger btn-row"
                              onClick={() => handleConfirmRevoke(share)}
                              disabled={isBusy}
                            >
                              {rowBusy ? 'Revoking...' : 'Confirm revoke'}
                            </button>
                            <button
                              type="button"
                              className="btn-secondary btn-row"
                              onClick={() => setPendingRevokeId(null)}
                              disabled={isBusy}
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            className="btn-danger-outline"
                            onClick={() => {
                              setErrorMessage('');
                              setSuccessMessage('');
                              setPendingRevokeId(share.id);
                            }}
                            disabled={isBusy}
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
