import { apiRequest } from './http';

export const getDocumentAuditHistory = ({
  documentId,
  limit = 25,
  cursor = 0,
  signal,
}) => {
  const params = new URLSearchParams({
    limit: String(limit),
    cursor: String(cursor),
  });

  return apiRequest(
    `/audit/documents/${encodeURIComponent(documentId)}?${params.toString()}`,
    {
      method: 'GET',
      signal,
    }
  );
};

export const verifyDocumentAuditIntegrity = ({ documentId, signal }) =>
  apiRequest(`/audit/documents/${encodeURIComponent(documentId)}/verify`, {
    method: 'GET',
    signal,
  });
