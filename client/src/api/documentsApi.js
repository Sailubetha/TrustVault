import { apiBlobRequest, apiRequest } from './http';

export const listMyDocuments = () =>
  apiRequest('/documents/', { method: 'GET' });

export const listSharedDocuments = () =>
  apiRequest('/documents/shared-with-me', { method: 'GET' });

export const uploadDocument = ({ file, csrfToken }) => {
  const formData = new FormData();
  formData.append('file', file);

  return apiRequest('/documents/', {
    method: 'POST',
    csrfToken,
    body: formData,
  });
};

export const deleteDocument = ({ documentId, csrfToken }) =>
  apiRequest(`/documents/${encodeURIComponent(documentId)}`, {
    method: 'DELETE',
    csrfToken,
  });

export const getDocumentPreview = ({ documentId, signal }) =>
  apiRequest(`/documents/${encodeURIComponent(documentId)}/preview`, {
    method: 'GET',
    signal,
  });

export const getDocumentPreviewPage = ({ documentId, pageNumber, signal }) =>
  apiBlobRequest(
    `/documents/${encodeURIComponent(documentId)}/preview/pages/${encodeURIComponent(pageNumber)}`,
    {
      method: 'GET',
      accept: 'image/png, image/jpeg, application/json',
      signal,
    }
  );

export const downloadDocumentBlob = ({ documentId, signal }) =>
  apiBlobRequest(`/documents/${encodeURIComponent(documentId)}/download`, {
    method: 'GET',
    signal,
  });

export const listDocumentShares = ({ documentId, signal }) =>
  apiRequest(`/documents/${encodeURIComponent(documentId)}/shares`, {
    method: 'GET',
    signal,
  });

export const createDocumentShare = ({ documentId, email, permission, csrfToken }) =>
  apiRequest(`/documents/${encodeURIComponent(documentId)}/shares`, {
    method: 'POST',
    csrfToken,
    body: { email, permission },
  });

export const updateDocumentShare = ({ documentId, shareId, permission, csrfToken }) =>
  apiRequest(
    `/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(shareId)}`,
    {
      method: 'PATCH',
      csrfToken,
      body: { permission },
    }
  );

export const revokeDocumentShare = ({ documentId, shareId, csrfToken }) =>
  apiRequest(
    `/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(shareId)}`,
    {
      method: 'DELETE',
      csrfToken,
    }
  );
