import { useState } from 'react';
import { useAuth } from '../hooks/useAuth';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const getUtf8ByteLength = (str) => new TextEncoder().encode(str).length;

export function AuthPage() {
  const { login, register, submitting, authError, clearError, csrfToken, retryInit } = useAuth();

  const [mode, setMode] = useState('login'); // 'login' | 'register'
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [clientError, setClientError] = useState('');

  const isRegister = mode === 'register';
  const displayedError = clientError || authError;

  const switchMode = (nextMode) => {
    if (nextMode === mode) return;
    setMode(nextMode);
    setPassword('');
    setShowPassword(false);
    setClientError('');
    clearError();
  };

  const validateForm = () => {
    const trimmedEmail = email.trim();

    if (isRegister) {
      const trimmedName = name.trim();
      if (trimmedName.length < 2 || trimmedName.length > 80) {
        return 'Name must be between 2 and 80 characters.';
      }
    }

    if (!trimmedEmail || !EMAIL_PATTERN.test(trimmedEmail)) {
      return 'Please provide a valid email address.';
    }

    if (!password) {
      return 'Password is required.';
    }

    if (isRegister) {
      if (password.length < 8) {
        return 'Password must be at least 8 characters long.';
      }
      if (getUtf8ByteLength(password) > 72) {
        return 'Password cannot exceed 72 bytes.';
      }
    }

    return '';
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setClientError('');
    clearError();

    const validationMessage = validateForm();
    if (validationMessage) {
      setClientError(validationMessage);
      return;
    }

    try {
      if (isRegister) {
        await register({
          name: name.trim(),
          email: email.trim(),
          password,
        });
      } else {
        await login({
          email: email.trim(),
          password,
        });
      }
      setPassword('');
    } catch {
      // Error state is managed in AuthContext and displayed in the alert banner.
    }
  };

  return (
    <div className="auth-layout">
      <aside className="auth-brand-panel" aria-label="TrustVault security overview">
        <div className="brand-mark">
          <svg
            className="brand-icon"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            <rect x="9" y="10" width="6" height="5" rx="1" />
            <path d="M10.5 10V8.5a1.5 1.5 0 0 1 3 0V10" />
          </svg>
          <span className="brand-name">TrustVault</span>
        </div>

        <h1 className="brand-headline">Private document sharing built on server-enforced trust.</h1>
        <p className="brand-summary">
          Every document starts private, access is revalidated on each request, and all sharing
          activity is protected by a tamper-evident audit chain.
        </p>

        <ul className="security-highlights">
          <li>
            <strong>Private by default</strong>
            <span>Encrypted server sessions with HTTP-only cookies and CSRF protection.</span>
          </li>
          <li>
            <strong>Granular permissions</strong>
            <span>Separate view-only previews and original downloads with instant revocation.</span>
          </li>
          <li>
            <strong>Tamper-evident audit trail</strong>
            <span>HMAC-chained server logs for uploads, views, downloads, and denials.</span>
          </li>
        </ul>
      </aside>

      <main className="auth-form-panel">
        <div className="auth-card">
          <div className="auth-tabs" role="tablist" aria-label="Authentication mode">
            <button
              type="button"
              role="tab"
              id="tab-login"
              aria-selected={!isRegister}
              aria-controls="auth-form"
              className={`auth-tab ${!isRegister ? 'is-active' : ''}`}
              onClick={() => switchMode('login')}
              disabled={submitting}
            >
              Sign in
            </button>
            <button
              type="button"
              role="tab"
              id="tab-register"
              aria-selected={isRegister}
              aria-controls="auth-form"
              className={`auth-tab ${isRegister ? 'is-active' : ''}`}
              onClick={() => switchMode('register')}
              disabled={submitting}
            >
              Create account
            </button>
          </div>

          <div className="auth-card-header">
            <h2>{isRegister ? 'Create your TrustVault account' : 'Sign in to TrustVault'}</h2>
            <p className="auth-subtitle">
              {isRegister
                ? 'Register with your name, email, and a strong password (8–72 characters).'
                : 'Enter your credentials to access your secure document vault.'}
            </p>
          </div>

          {displayedError && (
            <div className="alert-error" role="alert" aria-live="polite">
              <span>{displayedError}</span>
              {!csrfToken && !clientError && (
                <button
                  type="button"
                  className="alert-retry-btn"
                  onClick={retryInit}
                  disabled={submitting}
                >
                  Retry connection
                </button>
              )}
            </div>
          )}

          <form
            id="auth-form"
            className="auth-form"
            onSubmit={handleSubmit}
            noValidate
            aria-labelledby={isRegister ? 'tab-register' : 'tab-login'}
          >
            {isRegister && (
              <div className="field-group">
                <label htmlFor="auth-name">Full name</label>
                <input
                  id="auth-name"
                  name="name"
                  type="text"
                  autoComplete="name"
                  placeholder="Jane Doe"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value);
                    if (clientError) setClientError('');
                  }}
                  disabled={submitting}
                  required
                  minLength={2}
                  maxLength={80}
                />
              </div>
            )}

            <div className="field-group">
              <label htmlFor="auth-email">Email address</label>
              <input
                id="auth-email"
                name="email"
                type="email"
                autoComplete="email"
                placeholder="you@company.com"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (clientError) setClientError('');
                }}
                disabled={submitting}
                required
              />
            </div>

            <div className="field-group">
              <div className="label-row">
                <label htmlFor="auth-password">Password</label>
                {isRegister && <span className="field-hint">8–72 bytes</span>}
              </div>
              <div className="password-input-wrap">
                <input
                  id="auth-password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={isRegister ? 'new-password' : 'current-password'}
                  placeholder={isRegister ? 'Minimum 8 characters' : 'Enter your password'}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (clientError) setClientError('');
                  }}
                  disabled={submitting}
                  required
                />
                <button
                  type="button"
                  className="toggle-password-btn"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  disabled={submitting}
                >
                  {showPassword ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>

            <button type="submit" className="btn-primary" disabled={submitting}>
              {submitting
                ? isRegister
                  ? 'Creating account...'
                  : 'Signing in...'
                : isRegister
                  ? 'Create account'
                  : 'Sign in'}
            </button>
          </form>

          <div className="auth-card-footer">
            <span>
              {isRegister ? 'Already have an account?' : 'Need a TrustVault account?'}
            </span>{' '}
            <button
              type="button"
              className="link-btn"
              onClick={() => switchMode(isRegister ? 'login' : 'register')}
              disabled={submitting}
            >
              {isRegister ? 'Sign in' : 'Create one'}
            </button>
          </div>
        </div>
      </main>
    </div>
  );
}
