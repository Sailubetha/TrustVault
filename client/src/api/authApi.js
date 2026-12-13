import { apiRequest } from './http';

export const fetchCurrentUser = () => apiRequest('/auth/me', { method: 'GET' });

export const fetchCsrfToken = () => apiRequest('/auth/csrf-token', { method: 'GET' });

export const registerUser = ({ name, email, password, csrfToken }) =>
  apiRequest('/auth/register', {
    method: 'POST',
    csrfToken,
    body: { name, email, password },
  });

export const loginUser = ({ email, password, csrfToken }) =>
  apiRequest('/auth/login', {
    method: 'POST',
    csrfToken,
    body: { email, password },
  });

export const logoutUser = ({ csrfToken }) =>
  apiRequest('/auth/logout', {
    method: 'POST',
    csrfToken,
  });
