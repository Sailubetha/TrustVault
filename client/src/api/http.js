const rawBaseUrl = import.meta.env.VITE_API_BASE_URL || '/api';
const API_BASE_URL = rawBaseUrl.endsWith('/') ? rawBaseUrl.slice(0, -1) : rawBaseUrl;

export class ApiError extends Error {
  constructor(message, status, data = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

const performFetch = async (path, options = {}) => {
  const {
    method = 'GET',
    body,
    csrfToken,
    signal,
    accept = 'application/json',
    headers: customHeaders = {},
  } = options;

  const isFormData = typeof FormData !== 'undefined' && body instanceof FormData;

  const headers = {
    Accept: accept,
    ...customHeaders,
  };

  if (body !== undefined && !isFormData) {
    headers['Content-Type'] = 'application/json';
  }

  if (csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  let response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      credentials: 'include',
      headers,
      signal,
      body: body === undefined ? undefined : isFormData ? body : JSON.stringify(body),
    });
  } catch (err) {
    if (err?.name === 'AbortError') {
      throw err;
    }
    throw new ApiError(
      'Unable to reach the TrustVault server. Please check your connection and try again.',
      0
    );
  }

  return response;
};

const parseJsonError = async (response) => {
  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  }

  const message =
    (data && typeof data.message === 'string' && data.message) ||
    `Request failed with status ${response.status}`;

  throw new ApiError(message, response.status, data);
};

export const apiRequest = async (path, options = {}) => {
  const response = await performFetch(path, options);

  if (!response.ok) {
    await parseJsonError(response);
  }

  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return response.json();
  }

  return null;
};

export const apiBlobRequest = async (path, options = {}) => {
  const response = await performFetch(path, {
    ...options,
    accept: options.accept || '*/*',
  });

  if (!response.ok) {
    await parseJsonError(response);
  }

  const blob = await response.blob();
  return {
    blob,
    contentType: response.headers.get('content-type') || blob.type || '',
  };
};
