// Live system health: loads once over REST, then follows Socket.IO pushes.
import { useEffect, useState } from 'react';
import { api } from '../api/client.js';
import { useSocketEvent } from '../socket/SocketContext.jsx';

export function useSystemHealth() {
  const [health, setHealth] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    const ctrl = new AbortController();
    api('/health', { signal: ctrl.signal })
      .then(setHealth)
      .catch((err) => err.name !== 'AbortError' && setError(err.message));
    return () => ctrl.abort();
  }, []);

  useSocketEvent('system:health', (h) => {
    setHealth(h);
    setError(null);
  });

  const service = (name) => health?.services.find((s) => s.name === name);
  return { health, error, service };
}
