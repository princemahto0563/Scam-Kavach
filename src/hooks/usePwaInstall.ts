import { useSyncExternalStore } from 'react';

interface BeforeInstallPromptEvent extends Event {
  readonly platforms: string[];
  readonly userChoice: Promise<{
    outcome: 'accepted' | 'dismissed';
    platform: string;
  }>;
  prompt: () => Promise<void>;
}

export type InstallOutcome = 'idle' | 'accepted' | 'dismissed';

export interface PwaStatusSnapshot {
  isOffline: boolean;
  canPromptInstall: boolean;
  isInstalled: boolean;
  installOutcome: InstallOutcome;
}

const SERVER_SNAPSHOT: PwaStatusSnapshot = {
  isOffline: false,
  canPromptInstall: false,
  isInstalled: false,
  installOutcome: 'idle',
};

let deferredPrompt: BeforeInstallPromptEvent | null = null;
let initialized = false;
const listeners = new Set<() => void>();

let currentSnapshot: PwaStatusSnapshot = SERVER_SNAPSHOT;

function detectStandaloneMode(): boolean {
  if (typeof window === 'undefined') return false;
  const standaloneMatch =
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(display-mode: standalone)').matches;
  const iosStandalone = Boolean(
    (window.navigator as Navigator & { standalone?: boolean }).standalone
  );
  return standaloneMatch || iosStandalone;
}

function readOfflineState(): boolean {
  if (typeof navigator === 'undefined') return false;
  return navigator.onLine === false;
}

function recomputeSnapshot(nextOutcome?: InstallOutcome): void {
  const isOffline = readOfflineState();
  const isInstalled =
    detectStandaloneMode() || (nextOutcome ?? currentSnapshot.installOutcome) === 'accepted';
  const canPromptInstall = deferredPrompt !== null && !isInstalled;
  const installOutcome = nextOutcome ?? currentSnapshot.installOutcome;

  if (
    currentSnapshot.isOffline === isOffline &&
    currentSnapshot.canPromptInstall === canPromptInstall &&
    currentSnapshot.isInstalled === isInstalled &&
    currentSnapshot.installOutcome === installOutcome
  ) {
    return;
  }

  currentSnapshot = {
    isOffline,
    canPromptInstall,
    isInstalled,
    installOutcome,
  };

  for (const listener of listeners) {
    listener();
  }
}

function ensureInitialized(): void {
  if (initialized || typeof window === 'undefined') return;
  initialized = true;

  currentSnapshot = {
    isOffline: readOfflineState(),
    canPromptInstall: false,
    isInstalled: detectStandaloneMode(),
    installOutcome: 'idle',
  };

  window.addEventListener('online', () => recomputeSnapshot());
  window.addEventListener('offline', () => recomputeSnapshot());

  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    deferredPrompt = event as BeforeInstallPromptEvent;
    recomputeSnapshot('idle');
  });

  window.addEventListener('appinstalled', () => {
    deferredPrompt = null;
    recomputeSnapshot('accepted');
  });
}

function subscribe(listener: () => void): () => void {
  ensureInitialized();
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): PwaStatusSnapshot {
  ensureInitialized();
  return currentSnapshot;
}

function getServerSnapshot(): PwaStatusSnapshot {
  return SERVER_SNAPSHOT;
}

export async function triggerPwaInstallPrompt(): Promise<InstallOutcome> {
  if (!deferredPrompt) {
    return currentSnapshot.installOutcome;
  }
  const promptEvent = deferredPrompt;
  deferredPrompt = null;
  try {
    await promptEvent.prompt();
    const choice = await promptEvent.userChoice;
    recomputeSnapshot(choice.outcome);
    return choice.outcome;
  } catch {
    recomputeSnapshot('dismissed');
    return 'dismissed';
  }
}

export function usePwaInstall(): PwaStatusSnapshot & {
  promptInstall: () => Promise<InstallOutcome>;
} {
  const snapshot = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  return {
    ...snapshot,
    promptInstall: triggerPwaInstallPrompt,
  };
}
