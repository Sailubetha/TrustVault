import { useAuth } from '../hooks/useAuth';
import { DocumentDashboard } from './DocumentDashboard';

export function AuthenticatedShell() {
  const { user, csrfToken, logout, submitting, authError } = useAuth();

  return (
    <div className="vault-shell">
      <header className="vault-header">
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

        <div className="header-actions">
          <div className="user-pill">
            <span className="user-pill-name">{user?.name}</span>
            <span className="user-pill-email">{user?.email}</span>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={logout}
            disabled={submitting}
          >
            {submitting ? 'Signing out...' : 'Sign out'}
          </button>
        </div>
      </header>

      <main className="vault-main">
        {authError && (
          <div className="alert-error" role="alert" aria-live="polite">
            <span>{authError}</span>
          </div>
        )}

        <section className="vault-intro-strip" aria-label="Vault session status">
          <div>
            <h1>Private Document Vault</h1>
            <p className="session-description">
              Manage your private files and inspect documents shared with you. All uploads,
              listings, and deletions are authorized on the server.
            </p>
          </div>
          <div className="session-chips">
            <span className="status-badge">HTTP-Only Session</span>
            <span className="status-badge">
              {csrfToken ? 'In-Memory CSRF Active' : 'CSRF Refreshing'}
            </span>
          </div>
        </section>

        <DocumentDashboard />
      </main>
    </div>
  );
}
