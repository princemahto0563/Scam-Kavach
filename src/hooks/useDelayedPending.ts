import { useEffect, useState } from 'react';

/**
 * Returns true once `isPending` has stayed true continuously for `delayMs`.
 * Keeps fast local responses flicker-free while showing cold-start guidance during Render wakeups.
 */
export function useDelayedPending(isPending: boolean, delayMs = 2000): boolean {
  const [delayedKey, setDelayedKey] = useState('');
  const activeKey = isPending ? 'pending' : '';

  useEffect(() => {
    if (!activeKey) return undefined;
    const timer = window.setTimeout(() => {
      setDelayedKey(activeKey);
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [activeKey, delayMs]);

  return Boolean(activeKey) && delayedKey === activeKey;
}
