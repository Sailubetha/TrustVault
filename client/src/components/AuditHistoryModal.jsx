import { useEffect, useState } from 'react';
import {
  getDocumentAuditHistory,
  verifyDocumentAuditIntegrity,
} from '../api/auditApi';
import { ApiError } from '../api/http';
import { useAuth } from '../hooks/useAuth';
import { formatDate } from '../utils/formatters';

const PAGE_SIZE = 25;

const formatMetadataEntries = (metadata) => {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    return [];
  }
  return Object.entries(metadata).map(([key, value]) => ({
    key,
    value:
      value === null || value === undefined
        ? '—'
        : typeof value === 'object'
          ? JSON.stringify(value)
          : String(value),
  }));
};

export function AuditHistoryModal({ documentTarget, onClose }) {
  const { retryInit } = useAuth();

  const [events, setEvents] = useState([]);
  const [pagination, setPagination] = useState({
    limit: PAGE_SIZE,
    cursor: 0,
    nextCursor: null,
    hasMore: false,
    totalCount: 0,
  });
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [reloadNonce, setReloadNonce] = useState(0);

  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState(null);
  const [verifyError, setVerifyError] = useState('');

  const isBusy = loadingMore || verifying;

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

    getDocumentAuditHistory({
      documentId: documentTarget.id,
      limit: PAGE_SIZE,
      cursor: 0,
      signal: controller.signal,
    })
      .then((data) => {
        if (!active) return;
        setEvents(Array.isArray(data?.events) ? data.events : []);
        setPagination(
          data?.pagination || {
            limit: PAGE_SIZE,
            cursor: 0,
            nextCursor: null,
            hasMore: false,
            totalCount: 0,
          }
        );
        setErrorMessage('');
        setLoading(false);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        if (err instanceof ApiError && err.status === 401) {
          retryInit();
          return;
        }
        setEvents([]);
        setErrorMessage(err?.message || 'Unable to load audit history.');
        setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [documentTarget.id, reloadNonce, retryInit]);

  const handleRefresh = () => {
    setErrorMessage('');
    setLoading(true);
    setReloadNonce((n) => n + 1);
  };

  const handleLoadMore = async () => {
    if (!pagination.hasMore || pagination.nextCursor === null || loadingMore) {
      return;
    }

    setLoadingMore(true);
    setErrorMessage('');

    try {
      const data = await getDocumentAuditHistory({
        documentId: documentTarget.id,
        limit: PAGE_SIZE,
        cursor: pagination.nextCursor,
      });

      const nextEvents = Array.isArray(data?.events) ? data.events : [];
      setEvents((prev) => [...prev, ...nextEvents]);
      if (data?.pagination) {
        setPagination(data.pagination);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await retryInit();
        return;
      }
      setErrorMessage(err?.message || 'Unable to load additional audit events.');
    } finally {
      setLoadingMore(false);
    }
  };

  const handleVerifyIntegrity = async () => {
    if (verifying) return;
    setVerifying(true);
    setVerifyError('');

    try {
      const data = await verifyDocumentAuditIntegrity({
        documentId: documentTarget.id,
      });
      setVerification(data?.verification || null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await retryInit();
        return;
      }
      setVerification(null);
      setVerifyError(err?.message || 'Integrity verification request failed.');
    } finally {
      setVerifying(false);
    }
  };

  const renderVerificationStatus = () => {
    if (verifyError) {
      return (
        <div className="verify-panel verify-unavailable" role="alert" aria-live="polite">
          <div className="verify-panel-header">
            <span className="verify-badge verify-badge-unavailable">
              Verification unavailable
            </span>
          </div>
          <p className="verify-detail-text">{verifyError}</p>
        </div>
      );
    }

    if (!verification) {
      return (
        <div className="verify-panel verify-neutral" aria-live="polite">
          <div className="verify-panel-header">
            <span className="verify-badge verify-badge-neutral">Not verified yet</span>
          </div>
          <p className="verify-detail-text">
            Run integrity verification to validate the server-side SHA-256 hash chain and HMAC
            signatures for this audit trail.
          </p>
        </div>
      );
    }

    if (verification.valid === true) {
      return (
        <div className="verify-panel verify-valid" role="status" aria-live="polite">
          <div className="verify-panel-header">
            <span className="verify-badge verify-badge-valid">Integrity verified</span>
          </div>
          <dl className="verify-stats">
            <div>
              <dt>Chain events checked</dt>
              <dd>{verification.checkedEvents}</dd>
            </div>
            <div>
              <dt>Document events</dt>
              <dd>{verification.documentEventCount}</dd>
            </div>
            <div>
              <dt>Chain head seq</dt>
              <dd>{verification.headSeq ?? '—'}</dd>
            </div>
          </dl>
        </div>
      );
    }

    return (
      <div className="verify-panel verify-failed" role="alert" aria-live="polite">
        <div className="verify-panel-header">
          <span className="verify-badge verify-badge-failed">
            Integrity verification failed
          </span>
        </div>
        <dl className="verify-stats">
          <div>
            <dt>Chain events checked</dt>
            <dd>{verification.checkedEvents}</dd>
          </div>
          <div>
            <dt>Document events</dt>
            <dd>{verification.documentEventCount}</dd>
          </div>
          <div>
            <dt>Chain head seq</dt>
            <dd>{verification.headSeq ?? '—'}</dd>
          </div>
        </dl>
        {verification.firstIssue && (
          <p className="verify-issue-detail">
            First detected issue: <strong>{verification.firstIssue.type}</strong>
            {verification.firstIssue.seq !== undefined &&
            verification.firstIssue.seq !== null
              ? ` at seq ${verification.firstIssue.seq}`
              : ''}
            {verification.firstIssue.reason ? ` — ${verification.firstIssue.reason}` : ''}
          </p>
        )}
      </div>
    );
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
        className="audit-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="audit-dialog-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="preview-header">
          <div className="preview-title-block">
            <h2 id="audit-dialog-title">Audit history &amp; integrity</h2>
            <p className="share-doc-subtitle">{documentTarget.originalName}</p>
          </div>
          <div className="preview-header-actions">
            <button
              type="button"
              className="btn-primary preview-download-btn"
              onClick={handleVerifyIntegrity}
              disabled={verifying || loading}
            >
              {verifying ? 'Verifying...' : 'Verify Integrity'}
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={handleRefresh}
              disabled={loading || isBusy}
            >
              Refresh
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={onClose}
              disabled={isBusy}
            >
              Close
            </button>
          </div>
        </header>

        <div className="audit-modal-body">
          {renderVerificationStatus()}

          {errorMessage && (
            <div className="alert-error" role="alert" aria-live="polite">
              <span>{errorMessage}</span>
              <button
                type="button"
                className="alert-retry-btn"
                onClick={handleRefresh}
                disabled={loading || isBusy}
              >
                Retry
              </button>
            </div>
          )}

          <section className="audit-events-section" aria-labelledby="audit-events-heading">
            <div className="audit-events-header">
              <h3 id="audit-events-heading">Recorded events</h3>
              {!loading && (
                <span className="audit-count-label">
                  Showing {events.length} of {pagination.totalCount}
                </span>
              )}
            </div>

            {loading ? (
              <div className="empty-state" aria-busy="true">
                <div className="spinner" aria-hidden="true" />
                <p>Loading audit trail...</p>
              </div>
            ) : events.length === 0 ? (
              <div className="empty-state">
                <p>No audit events recorded for this document yet.</p>
              </div>
            ) : (
              <ol className="audit-event-list">
                {events.map((ev) => {
                  const metaEntries = formatMetadataEntries(ev.metadata);
                  return (
                    <li key={ev.eventId || ev.id || ev.seq} className="audit-event-card">
                      <div className="audit-event-top">
                        <div className="audit-event-title">
                          <span className="audit-seq-pill">#{ev.seq}</span>
                          <code className="audit-action-code">{ev.action}</code>
                        </div>
                        <time className="audit-timestamp" dateTime={ev.timestamp}>
                          {formatDate(ev.timestamp)}
                        </time>
                      </div>

                      <dl className="audit-event-fields">
                        <div>
                          <dt>Actor ID</dt>
                          <dd>{ev.actorId || 'Unauthenticated / System'}</dd>
                        </div>
                        {ev.recipientId && (
                          <div>
                            <dt>Recipient ID</dt>
                            <dd>{ev.recipientId}</dd>
                          </div>
                        )}
                      </dl>

                      {metaEntries.length > 0 && (
                        <div className="audit-meta-tags">
                          {metaEntries.map((entry) => (
                            <span key={entry.key} className="audit-meta-tag">
                              <strong>{entry.key}:</strong> {entry.value}
                            </span>
                          ))}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ol>
            )}

            {!loading && pagination.hasMore && pagination.nextCursor !== null && (
              <div className="audit-load-more">
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={handleLoadMore}
                  disabled={loadingMore || verifying}
                >
                  {loadingMore ? 'Loading more...' : 'Load older / next events'}
                </button>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
