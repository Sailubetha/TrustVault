import { AuthProvider } from './context/AuthContext';
import { useAuth } from './hooks/useAuth';
import { AuthPage } from './components/AuthPage';
import { AuthenticatedShell } from './components/AuthenticatedShell';
import './App.css';

function AppContent() {
  const { user, initializing } = useAuth();

  if (initializing) {
    return (
      <main className="loading-screen" aria-busy="true" aria-live="polite">
        <div className="loading-card">
          <div className="spinner" aria-hidden="true" />
          <p>Verifying secure session...</p>
        </div>
      </main>
    );
  }

  return user ? <AuthenticatedShell /> : <AuthPage />;
}

export default function App() {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
}
