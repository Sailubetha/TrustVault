import { useCallback, useEffect, useState } from 'react';
import {
  fetchCsrfToken,
  fetchCurrentUser,
  loginUser,
  logoutUser,
  registerUser,
} from '../api/authApi';
import { ApiError } from '../api/http';
import { AuthContext } from './AuthContextObject';

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  // Security: CSRF token is held strictly in React state (never localStorage/sessionStorage).
  const [csrfToken, setCsrfToken] = useState(null);
  const [initializing, setInitializing] = useState(true);
  const [authError, setAuthError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const clearError = useCallback(() => {
    setAuthError('');
  }, []);

  const ensurePreAuthCsrfToken = useCallback(async () => {
    const data = await fetchCsrfToken();
    const token = data?.csrfToken || null;
    setCsrfToken(token);
    return token;
  }, []);

  const loadSessionState = useCallback(async () => {
    try {
      const meData = await fetchCurrentUser();
      return {
        user: meData?.user || null,
        csrfToken: meData?.csrfToken || null,
        error: '',
      };
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        try {
          const csrfData = await fetchCsrfToken();
          return {
            user: null,
            csrfToken: csrfData?.csrfToken || null,
            error: '',
          };
        } catch (csrfErr) {
          return {
            user: null,
            csrfToken: null,
            error: csrfErr?.message || 'Unable to initialize CSRF protection.',
          };
        }
      }

      return {
        user: null,
        csrfToken: null,
        error: error?.message || 'Unable to verify authentication session.',
      };
    }
  }, []);

  useEffect(() => {
    let active = true;

    loadSessionState().then((result) => {
      if (!active) return;
      setUser(result.user);
      setCsrfToken(result.csrfToken);
      setAuthError(result.error);
      setInitializing(false);
    });

    return () => {
      active = false;
    };
  }, [loadSessionState]);

  const retryInit = useCallback(async () => {
    setInitializing(true);
    setAuthError('');
    const result = await loadSessionState();
    setUser(result.user);
    setCsrfToken(result.csrfToken);
    setAuthError(result.error);
    setInitializing(false);
  }, [loadSessionState]);

  const executeWithCsrfRetry = useCallback(
    async (actionFn) => {
      let activeToken = csrfToken;
      if (!activeToken) {
        activeToken = await ensurePreAuthCsrfToken();
      }

      try {
        return await actionFn(activeToken);
      } catch (error) {
        if (error instanceof ApiError && error.status === 403) {
          const freshToken = await ensurePreAuthCsrfToken();
          return actionFn(freshToken);
        }
        throw error;
      }
    },
    [csrfToken, ensurePreAuthCsrfToken]
  );

  const login = useCallback(
    async ({ email, password }) => {
      setSubmitting(true);
      setAuthError('');

      try {
        const data = await executeWithCsrfRetry((token) =>
          loginUser({ email, password, csrfToken: token })
        );
        setUser(data.user);
        setCsrfToken(data.csrfToken || null);
        return data.user;
      } catch (error) {
        const message = error?.message || 'Unable to sign in.';
        setAuthError(message);
        throw error;
      } finally {
        setSubmitting(false);
      }
    },
    [executeWithCsrfRetry]
  );

  const register = useCallback(
    async ({ name, email, password }) => {
      setSubmitting(true);
      setAuthError('');

      try {
        const data = await executeWithCsrfRetry((token) =>
          registerUser({ name, email, password, csrfToken: token })
        );
        setUser(data.user);
        setCsrfToken(data.csrfToken || null);
        return data.user;
      } catch (error) {
        const message = error?.message || 'Unable to create account.';
        setAuthError(message);
        throw error;
      } finally {
        setSubmitting(false);
      }
    },
    [executeWithCsrfRetry]
  );

  const logout = useCallback(async () => {
    setSubmitting(true);
    setAuthError('');

    try {
      if (csrfToken) {
        await logoutUser({ csrfToken });
      }
    } catch (error) {
      // If session already expired (401/403), proceed with local sign-out & token refresh
      if (!(error instanceof ApiError && (error.status === 401 || error.status === 403))) {
        setAuthError(error?.message || 'Unable to log out cleanly.');
        setSubmitting(false);
        return;
      }
    }

    setUser(null);
    setCsrfToken(null);

    try {
      await ensurePreAuthCsrfToken();
    } catch {
      // Pre-auth token will be fetched on next submit if server is temporarily unreachable
    } finally {
      setSubmitting(false);
    }
  }, [csrfToken, ensurePreAuthCsrfToken]);

  const value = {
    user,
    csrfToken,
    initializing,
    submitting,
    authError,
    clearError,
    retryInit,
    login,
    register,
    logout,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
