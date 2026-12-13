import { useCallback, useEffect, useState } from 'react';
import {
  deleteDocument,
  listMyDocuments,
  listSharedDocuments,
} from '../api/documentsApi';
import { ApiError } from '../api/http';
import { useAuth } from '../hooks/useAuth';
import { formatDate, formatFileSize, formatFileType } from '../utils/formatters';
import { AuditHistoryModal } from './AuditHistoryModal';
import { DocumentPreviewModal } from './DocumentPreviewModal';
import { ShareDocumentModal } from './ShareDocumentModal';
import { UploadDocumentCard } from './UploadDocumentCard';

export function DocumentDashboard() {
  const { csrfToken, retryInit } = useAuth();

  const [activeTab, setActiveTab] = useState('mine'); // 'mine' | 'shared'
  const [myDocuments, setMyDocuments] = useState([]);
  const [sharedDocuments, setSharedDocuments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [successMessage, setSuccessMessage] = useState('');
  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [previewTarget, setPreviewTarget] = useState(null);
  const [shareTarget, setShareTarget] = useState(null);
  const [auditTarget, setAuditTarget] = useState(null);
  const [auditOpenNonce, setAuditOpenNonce] = useState(0);

  const fetchAllLists = useCallback(async () => {
    const [ownedRes, sharedRes] = await Promise.all([
      listMyDocuments(),
      listSharedDocuments(),
    ]);
    return {
      owned: Array.isArray(ownedRes?.documents) ? ownedRes.documents : [],
      shared: Array.isArray(sharedRes?.documents) ? sharedRes.documents : [],
    };
  }, []);

  useEffect(() => {
    let active = true;

    fetchAllLists()
      .then(({ owned, shared }) => {
        if (!active) return;
        setMyDocuments(owned);
        setSharedDocuments(shared);
        setErrorMessage('');
      })
      .catch((error) => {
        if (!active) return;
        if (error instanceof ApiError && error.status === 401) {
          retryInit();
          return;
        }
        setErrorMessage(error?.message || 'Unable to load documents.');
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [fetchAllLists, retryInit]);

  const refreshDocuments = useCallback(async () => {
    setRefreshing(true);
    setErrorMessage('');
    try {
      const { owned, shared } = await fetchAllLists();
      setMyDocuments(owned);
      setSharedDocuments(shared);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await retryInit();
        return;
      }
      setErrorMessage(error?.message || 'Unable to refresh document lists.');
    } finally {
      setRefreshing(false);
    }
  }, [fetchAllLists, retryInit]);

  const handleUploadSuccess = async (uploadedDoc) => {
    setActiveTab('mine');
    setSuccessMessage(
      uploadedDoc?.originalName
        ? `Uploaded "${uploadedDoc.originalName}" securely.`
        : 'Document uploaded securely.'
    );
    await refreshDocuments();
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
    if (!csrfToken) {
      setErrorMessage('Security token missing. Refreshing session...');
      setPendingDelete(null);
      await retryInit();
      return;
    }

    setDeleting(true);
    setErrorMessage('');
    setSuccessMessage('');

    try {
      await deleteDocument({
        documentId: pendingDelete.id,
        csrfToken,
      });
      const deletedName = pendingDelete.originalName;
      setPendingDelete(null);
      setSuccessMessage(`Deleted "${deletedName}".`);
      await refreshDocuments();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setPendingDelete(null);
        await retryInit();
        return;
      }
      setErrorMessage(error?.message || 'Failed to delete document.');
      setPendingDelete(null);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="dashboard-stack">
      <UploadDocumentCard
        onUploadSuccess={handleUploadSuccess}
        disabled={deleting}
      />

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
          <button
            type="button"
            className="alert-retry-btn"
            onClick={refreshDocuments}
            disabled={refreshing || loading}
          >
            Retry
          </button>
        </div>
      )}

      <section className="documents-card" aria-label="Document lists">
        <div className="documents-toolbar">
          <div className="vault-tabs" role="tablist" aria-label="Document views">
            <button
              type="button"
              role="tab"
              id="tab-my-documents"
              aria-selected={activeTab === 'mine'}
              aria-controls="panel-documents"
              className={`vault-tab ${activeTab === 'mine' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('mine')}
            >
              My Documents
              <span className="count-pill">{myDocuments.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              id="tab-shared-documents"
              aria-selected={activeTab === 'shared'}
              aria-controls="panel-documents"
              className={`vault-tab ${activeTab === 'shared' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('shared')}
            >
              Shared With Me
              <span className="count-pill">{sharedDocuments.length}</span>
            </button>
          </div>

          <button
            type="button"
            className="btn-secondary"
            onClick={refreshDocuments}
            disabled={loading || refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>

        <div
          id="panel-documents"
          role="tabpanel"
          aria-labelledby={
            activeTab === 'mine' ? 'tab-my-documents' : 'tab-shared-documents'
          }
        >
          {loading ? (
            <div className="empty-state" aria-busy="true">
              <div className="spinner" aria-hidden="true" />
              <p>Loading your private vault...</p>
            </div>
          ) : activeTab === 'mine' ? (
            myDocuments.length === 0 ? (
              <div className="empty-state">
                <h3>No private documents yet</h3>
                <p>Upload a PDF, PNG, JPEG, or plain text file above to store it privately.</p>
              </div>
            ) : (
              <div className="document-table-wrap">
                <table className="document-table">
                  <thead>
                    <tr>
                      <th scope="col">Filename</th>
                      <th scope="col">Type</th>
                      <th scope="col">Size</th>
                      <th scope="col">Uploaded</th>
                      <th scope="col" className="col-actions">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {myDocuments.map((doc) => (
                      <tr key={doc.id}>
                        <td className="doc-name-cell">
                          <span className="doc-name">{doc.originalName}</span>
                        </td>
                        <td>
                          <span className="type-badge">{formatFileType(doc.mimeType)}</span>
                        </td>
                        <td className="doc-meta-cell">{formatFileSize(doc.size)}</td>
                        <td className="doc-meta-cell">{formatDate(doc.createdAt)}</td>
                        <td className="col-actions">
                          <div className="row-actions">
                            <button
                              type="button"
                              className="btn-secondary btn-row"
                              onClick={() => {
                                setErrorMessage('');
                                setPreviewTarget({
                                  id: doc.id,
                                  originalName: doc.originalName,
                                  mimeType: doc.mimeType,
                                  size: doc.size,
                                });
                              }}
                              disabled={deleting}
                            >
                              Preview
                            </button>
                            <button
                              type="button"
                              className="btn-secondary btn-row"
                              onClick={() => {
                                setErrorMessage('');
                                setShareTarget({
                                  id: doc.id,
                                  originalName: doc.originalName,
                                });
                              }}
                              disabled={deleting}
                            >
                              Manage sharing
                            </button>
                            <button
                              type="button"
                              className="btn-secondary btn-row"
                              onClick={() => {
                                setErrorMessage('');
                                setAuditOpenNonce((n) => n + 1);
                                setAuditTarget({
                                  id: doc.id,
                                  originalName: doc.originalName,
                                });
                              }}
                              disabled={deleting}
                            >
                              Audit history
                            </button>
                            <button
                              type="button"
                              className="btn-danger-outline"
                              onClick={() => {
                                setErrorMessage('');
                                setSuccessMessage('');
                                setPendingDelete(doc);
                              }}
                              disabled={deleting}
                            >
                              Delete
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : sharedDocuments.length === 0 ? (
            <div className="empty-state">
              <h3>No shared documents</h3>
              <p>Documents that other TrustVault users share with you will appear here.</p>
            </div>
          ) : (
            <div className="document-table-wrap">
              <table className="document-table">
                <thead>
                  <tr>
                    <th scope="col">Filename</th>
                    <th scope="col">Type</th>
                    <th scope="col">Size</th>
                    <th scope="col">Shared by</th>
                    <th scope="col">Shared on</th>
                    <th scope="col">Permission</th>
                    <th scope="col" className="col-actions">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {sharedDocuments.map((item) => {
                    const doc = item.document || {};
                    const ownerLabel =
                      item.owner?.name || item.owner?.email || 'Owner';
                    return (
                      <tr key={item.shareId || doc.id}>
                        <td className="doc-name-cell">
                          <span className="doc-name">{doc.originalName || 'Document'}</span>
                        </td>
                        <td>
                          <span className="type-badge">{formatFileType(doc.mimeType)}</span>
                        </td>
                        <td className="doc-meta-cell">{formatFileSize(doc.size)}</td>
                        <td className="doc-meta-cell">
                          <span className="owner-name">{ownerLabel}</span>
                          {item.owner?.email && item.owner?.name && (
                            <span className="owner-email">{item.owner.email}</span>
                          )}
                        </td>
                        <td className="doc-meta-cell">
                          {formatDate(item.sharedAt || doc.createdAt)}
                        </td>
                        <td>
                          <span
                            className={`permission-badge ${
                              item.permission === 'download'
                                ? 'perm-download'
                                : 'perm-view'
                            }`}
                          >
                            {item.permission === 'download' ? 'Can download' : 'View only'}
                          </span>
                        </td>
                        <td className="col-actions">
                          <button
                            type="button"
                            className="btn-secondary btn-row"
                            onClick={() => {
                              setErrorMessage('');
                              setPreviewTarget({
                                id: doc.id,
                                originalName: doc.originalName,
                                mimeType: doc.mimeType,
                                size: doc.size,
                              });
                            }}
                            disabled={!doc.id}
                          >
                            Preview
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {pendingDelete && (
        <div
          className="modal-backdrop"
          role="presentation"
          onClick={() => {
            if (!deleting) setPendingDelete(null);
          }}
        >
          <div
            className="modal-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-dialog-title"
            onClick={(e) => e.stopPropagation()}
          >
            <h2 id="delete-dialog-title">Delete document?</h2>
            <p className="modal-body-text">
              This will permanently delete <strong>{pendingDelete.originalName}</strong> from
              private storage and revoke access for all shared recipients.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setPendingDelete(null)}
                disabled={deleting}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={handleConfirmDelete}
                disabled={deleting}
              >
                {deleting ? 'Deleting...' : 'Delete permanently'}
              </button>
            </div>
          </div>
        </div>
      )}
      {previewTarget && (
        <DocumentPreviewModal
          key={previewTarget.id}
          documentTarget={previewTarget}
          onClose={() => setPreviewTarget(null)}
        />
      )}

      {shareTarget && (
        <ShareDocumentModal
          key={shareTarget.id}
          documentTarget={shareTarget}
          onSharesChanged={refreshDocuments}
          onClose={() => setShareTarget(null)}
        />
      )}

      {auditTarget && (
        <AuditHistoryModal
          key={`${auditTarget.id}-${auditOpenNonce}`}
          documentTarget={auditTarget}
          onClose={() => setAuditTarget(null)}
        />
      )}
    </div>
  );
}
