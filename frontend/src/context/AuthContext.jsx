// Holds the signed-in user for the whole app.
// status: 'loading' | 'needs-setup' | 'signed-out' | 'signed-in' | 'offline'
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, ApiError, SESSION_EXPIRED_EVENT } from '../api/client.js';

const AuthContext = createContext(null);
const RANK = { viewer: 0, analyst: 1, admin: 2 };

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [status, setStatus] = useState('loading');
  const [setupAllowedHere, setSetupAllowedHere] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const { user } = await api('/auth/me');
      setUser(user);
      setStatus('signed-in');
    } catch (err) {
      setUser(null);
      if (err instanceof ApiError && err.status === 0) return setStatus('offline');
      try {
        const { needsSetup, setupAllowedHere } = await api('/auth/setup-status');
        setSetupAllowedHere(setupAllowedHere !== false);
        setStatus(needsSetup ? 'needs-setup' : 'signed-out');
      } catch {
        setStatus('offline');
      }
    }
  }, []);

  useEffect(() => {
    refresh();
    const onExpired = () => {
      setUser(null);
      setStatus('signed-out');
    };
    window.addEventListener(SESSION_EXPIRED_EVENT, onExpired);
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, onExpired);
  }, [refresh]);

  const login = useCallback(async (email, password) => {
    const { user } = await api('/auth/login', { method: 'POST', body: { email, password } });
    setUser(user);
    setStatus('signed-in');
  }, []);

  const setup = useCallback(async (payload) => {
    const { user } = await api('/auth/setup', { method: 'POST', body: payload });
    setUser(user);
    setStatus('signed-in');
  }, []);

  const logout = useCallback(async () => {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    setUser(null);
    setStatus('signed-out');
  }, []);

  // hasRole('analyst') is true for analysts and admins.
  const hasRole = useCallback((min) => !!user && RANK[user.role] >= RANK[min], [user]);

  const value = useMemo(
    () => ({ user, status, setupAllowedHere, login, setup, logout, refresh, hasRole }),
    [user, status, setupAllowedHere, login, setup, logout, refresh, hasRole],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}
