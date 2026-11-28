import { useCallback, useEffect, useRef, useState } from 'react';
import { sampleMessages } from '../data/sampleMessages.ts';
import { analyzeInputSync } from '../services/analyzerService.ts';
import {
  ApiClientError,
  clearBackendHistory,
  fetchHistoryFromBackend,
} from '../services/apiClient.ts';
import {
  applyRecordedScanToHistory,
  getServerHistoryDeleteRestrictedMessage,
  isStaleHistoryRequest,
  loadHistoryPersistencePref,
  reconcileAuthoritativeBackendHistory,
  resolveClearHistoryScope,
  sanitizeScanResultForHistoryPersistence,
  saveHistoryPersistencePref,
  transitionHistoryOnBackendFailure,
  transitionHistoryOnSharedHistoryDisabled,
  type HistorySourceState,
} from '../utils/historyState.ts';
import type { Language, RiskLevel, ScanResult } from '../types/scan.ts';

export type { HistorySourceState };

export const HISTORY_STORAGE_KEY = 'scam_kavach_scan_history_v1';
const LEGACY_HISTORY_KEYS = ['jaanch_scan_history_v2', 'jaanch_scan_history_v1'];

export function isSharedServerHistoryDisabledError(err: unknown): boolean {
  return err instanceof ApiClientError && err.status === 403;
}

export function buildSeedDemoHistory(): ScanResult[] {
  const now = Date.now();
  const demoIds = ['sbi-kyc', 'upi-refund', 'parcel-held'];
  const seeded = demoIds.map((sampleId, index) => {
    const sample = sampleMessages.find((s) => s.id === sampleId) ?? sampleMessages[0];
    const result = analyzeInputSync(
      { input: sample.text, language: 'en', sampleId: sample.id },
      true
    );
    return {
      ...result,
      id: `demo-${sample.id}`,
      timestamp: new Date(now - (index + 1) * 1000 * 60 * 38).toISOString(),
      analysisSource: 'local_fallback' as const,
    };
  });

  const safeSample = analyzeInputSync(
    {
      input: 'Check official bank updates directly at https://sbi.co.in or via your verified mobile app.',
      language: 'en',
      sampleId: 'safe-reference',
    },
    true
  );
  seeded.push({
    ...safeSample,
    id: 'demo-safe-reference',
    timestamp: new Date(now - 4 * 1000 * 60 * 52).toISOString(),
    analysisSource: 'local_fallback' as const,
  });

  return seeded;
}

export function migrateAndLoadHistory(
  storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>
): ScanResult[] {
  try {
    const rawCurrent = storage.getItem(HISTORY_STORAGE_KEY);
    if (rawCurrent !== null) {
      const parsed = JSON.parse(rawCurrent) as ScanResult[];
      if (Array.isArray(parsed)) {
        // Sanitize all previously persisted rows before they enter application state.
        const sanitized = parsed
          .filter(
            (item): item is ScanResult =>
              Boolean(
                item &&
                  typeof item === 'object' &&
                  typeof item.id === 'string' &&
                  typeof item.input === 'string'
              )
          )
          .map(sanitizeScanResultForHistoryPersistence);
        const serialized = JSON.stringify(sanitized);
        if (serialized !== rawCurrent) {
          try {
            storage.setItem(HISTORY_STORAGE_KEY, serialized);
          } catch {
            // Keep sanitized records in state even if persisting back hits quota/read-only errors
          }
        }
        return sanitized;
      }
    }

    for (const legacyKey of LEGACY_HISTORY_KEYS) {
      const rawLegacy = storage.getItem(legacyKey);
      if (!rawLegacy) continue;
      const parsedLegacy = JSON.parse(rawLegacy) as ScanResult[];
      if (Array.isArray(parsedLegacy) && parsedLegacy.length > 0) {
        // Preserve all user scans with credentials masked; refresh pre-seeded demo records
        const userRecords = parsedLegacy
          .filter((item) => !item.isDemoRecord)
          .map(sanitizeScanResultForHistoryPersistence);
        const migrated = [...userRecords, ...buildSeedDemoHistory()].slice(0, 25);
        try {
          storage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(migrated));
          LEGACY_HISTORY_KEYS.forEach((k) => storage.removeItem(k));
        } catch {
          // Return sanitized migrated records even if storage write fails
        }
        return migrated;
      }
    }
  } catch {
    // Fallback cleanly to demo seed
  }
  return buildSeedDemoHistory();
}

export interface VerdictQueryOutcome {
  ok: boolean;
  items: ScanResult[];
  error?: string;
}

export function useScanHistory(language: Language = 'en') {
  const [history, setHistory] = useState<ScanResult[]>([]);
  const [historySource, setHistorySource] = useState<HistorySourceState>('loading');
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(true);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [saveHistoryEnabled, setSaveHistoryState] = useState<boolean>(() =>
    typeof window !== 'undefined' ? loadHistoryPersistencePref(window.localStorage) : true
  );
  const requestSeqRef = useRef(0);
  const historySourceRef = useRef<HistorySourceState>('loading');
  const serverHistoryDisabledRef = useRef<boolean>(false);

  const setSaveHistoryEnabled = useCallback((enabled: boolean) => {
    setSaveHistoryState(enabled);
    if (typeof window !== 'undefined') {
      saveHistoryPersistencePref(window.localStorage, enabled);
    }
  }, []);

  const getFallbackHistoryItems = useCallback((): ScanResult[] => {
    if (typeof window === 'undefined') {
      return buildSeedDemoHistory();
    }
    return migrateAndLoadHistory(window.localStorage);
  }, []);

  const commitTransition = useCallback(
    (next: { history: ScanResult[]; historySource: HistorySourceState; historyError: string | null }) => {
      historySourceRef.current = next.historySource;
      setHistory(next.history);
      setHistorySource(next.historySource);
      setHistoryError(next.historyError);
    },
    []
  );

  const syncServerHistoryAvailability = useCallback(
    (enabled: boolean) => {
      if (enabled) {
        serverHistoryDisabledRef.current = false;
        return;
      }
      serverHistoryDisabledRef.current = true;
      if (historySourceRef.current !== 'local_only_privacy') {
        requestSeqRef.current += 1;
        commitTransition(transitionHistoryOnSharedHistoryDisabled(getFallbackHistoryItems()));
        setIsLoadingHistory(false);
      }
    },
    [commitTransition, getFallbackHistoryItems]
  );

  const refreshFromBackend = useCallback(async (): Promise<boolean> => {
    if (serverHistoryDisabledRef.current) {
      commitTransition(transitionHistoryOnSharedHistoryDisabled(getFallbackHistoryItems()));
      setIsLoadingHistory(false);
      return false;
    }
    const reqId = ++requestSeqRef.current;
    setIsLoadingHistory(true);
    try {
      const data = await fetchHistoryFromBackend({ limit: 100 });
      if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
        return false;
      }
      serverHistoryDisabledRef.current = false;
      commitTransition(reconcileAuthoritativeBackendHistory(data.items));
      return true;
    } catch (err) {
      if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
        return false;
      }
      if (isSharedServerHistoryDisabledError(err)) {
        serverHistoryDisabledRef.current = true;
        commitTransition(transitionHistoryOnSharedHistoryDisabled(getFallbackHistoryItems()));
        return false;
      }
      const msg = err instanceof Error ? err.message : 'Unable to fetch SQLite scan history';
      commitTransition(transitionHistoryOnBackendFailure(msg, getFallbackHistoryItems()));
      return false;
    } finally {
      if (!isStaleHistoryRequest(reqId, requestSeqRef.current)) {
        setIsLoadingHistory(false);
      }
    }
  }, [commitTransition, getFallbackHistoryItems]);

  const queryBackendByVerdict = useCallback(
    async (verdict?: RiskLevel): Promise<VerdictQueryOutcome> => {
      if (serverHistoryDisabledRef.current || historySourceRef.current === 'local_only_privacy') {
        return { ok: false, items: [], error: 'Shared server history is disabled in production.' };
      }
      const reqId = ++requestSeqRef.current;
      try {
        const data = await fetchHistoryFromBackend({ verdict, limit: 100 });
        if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
          return { ok: false, items: [], error: 'Superseded by a newer history request.' };
        }
        serverHistoryDisabledRef.current = false;
        historySourceRef.current = 'backend';
        setHistorySource('backend');
        setHistoryError(null);
        if (!verdict) {
          setHistory(reconcileAuthoritativeBackendHistory(data.items).history);
        }
        return { ok: true, items: data.items };
      } catch (err) {
        if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
          return { ok: false, items: [], error: 'Superseded by a newer history request.' };
        }
        if (isSharedServerHistoryDisabledError(err)) {
          serverHistoryDisabledRef.current = true;
          commitTransition(transitionHistoryOnSharedHistoryDisabled(getFallbackHistoryItems()));
          return { ok: false, items: [], error: undefined };
        }
        const msg = err instanceof Error ? err.message : 'Unable to query scan history by verdict.';
        setHistoryError(msg);
        return { ok: false, items: [], error: msg };
      }
    },
    [commitTransition, getFallbackHistoryItems]
  );

  useEffect(() => {
    let cancelled = false;
    const reqId = ++requestSeqRef.current;
    fetchHistoryFromBackend({ limit: 100 })
      .then((data) => {
        if (cancelled || isStaleHistoryRequest(reqId, requestSeqRef.current)) return;
        serverHistoryDisabledRef.current = false;
        commitTransition(reconcileAuthoritativeBackendHistory(data.items));
      })
      .catch((err) => {
        if (cancelled || isStaleHistoryRequest(reqId, requestSeqRef.current)) return;
        if (isSharedServerHistoryDisabledError(err)) {
          serverHistoryDisabledRef.current = true;
          commitTransition(transitionHistoryOnSharedHistoryDisabled(getFallbackHistoryItems()));
          return;
        }
        const msg = err instanceof Error ? err.message : 'Unable to fetch SQLite scan history';
        commitTransition(transitionHistoryOnBackendFailure(msg, getFallbackHistoryItems()));
      })
      .finally(() => {
        if (!cancelled && !isStaleHistoryRequest(reqId, requestSeqRef.current)) {
          setIsLoadingHistory(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [commitTransition, getFallbackHistoryItems]);

  // Keep offline / privacy-mode browser localStorage updated only when persistence is enabled
  useEffect(() => {
    if (
      (historySource !== 'local_fallback' && historySource !== 'local_only_privacy') ||
      !saveHistoryEnabled ||
      typeof window === 'undefined'
    ) {
      return;
    }
    try {
      const sanitizedList = history.map(sanitizeScanResultForHistoryPersistence);
      window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(sanitizedList));
    } catch {
      // Ignore storage quota errors
    }
  }, [history, historySource, saveHistoryEnabled]);

  const addRecord = useCallback(
    (record: ScanResult) => {
      if (!saveHistoryEnabled) {
        return;
      }
      requestSeqRef.current += 1;
      const isLocalPrivacyMode =
        serverHistoryDisabledRef.current || historySourceRef.current === 'local_only_privacy';
      const nextSource: HistorySourceState = isLocalPrivacyMode
        ? 'local_only_privacy'
        : record.analysisSource === 'backend'
          ? 'backend'
          : 'local_fallback';
      historySourceRef.current = nextSource;
      setHistorySource(nextSource);
      if (nextSource === 'backend' || nextSource === 'local_only_privacy') {
        setHistoryError(null);
      }
      setHistory(
        (prev) => applyRecordedScanToHistory(prev, record, true, isLocalPrivacyMode).history
      );
    },
    [saveHistoryEnabled]
  );

  const clearHistory = useCallback(async () => {
    const reqId = ++requestSeqRef.current;
    setHistoryError(null);

    const clearScope = resolveClearHistoryScope(historySourceRef.current);
    if (clearScope === 'local_only' || serverHistoryDisabledRef.current) {
      if (typeof window !== 'undefined') {
        try {
          if (saveHistoryEnabled) {
            window.localStorage.setItem(HISTORY_STORAGE_KEY, '[]');
          } else {
            window.localStorage.removeItem(HISTORY_STORAGE_KEY);
          }
        } catch {
          // Ignore storage removal errors safely
        }
      }
      commitTransition({
        history: [],
        historySource: serverHistoryDisabledRef.current ? 'local_only_privacy' : 'local_fallback',
        historyError: null,
      });
      return true;
    }

    try {
      await clearBackendHistory();
      if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
        return false;
      }
      commitTransition(reconcileAuthoritativeBackendHistory([]));
      return true;
    } catch (err) {
      if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
        return false;
      }
      if (err instanceof ApiClientError && err.status === 403) {
        setHistoryError(getServerHistoryDeleteRestrictedMessage(language));
        return false;
      }
      setHistoryError(
        err instanceof Error ? err.message : 'Unable to clear SQLite history on backend'
      );
      return false;
    }
  }, [commitTransition, language, saveHistoryEnabled]);

  const resetDemoData = useCallback(() => {
    requestSeqRef.current += 1;
    const demoSeed = buildSeedDemoHistory();
    if (typeof window !== 'undefined' && saveHistoryEnabled) {
      try {
        window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(demoSeed));
      } catch {
        // Ignore storage errors
      }
    }
    commitTransition({
      history: demoSeed,
      historySource: serverHistoryDisabledRef.current ? 'local_only_privacy' : 'local_fallback',
      historyError: null,
    });
  }, [commitTransition, saveHistoryEnabled]);

  return {
    history,
    historySource,
    isLoadingHistory,
    historyError,
    saveHistoryEnabled,
    setSaveHistoryEnabled,
    syncServerHistoryAvailability,
    refreshFromBackend,
    queryBackendByVerdict,
    addRecord,
    clearHistory,
    resetDemoData,
  };
}
