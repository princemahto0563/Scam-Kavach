import { useCallback, useEffect, useRef, useState } from 'react';
import { sampleMessages } from '../data/sampleMessages.ts';
import { analyzeInputSync } from '../services/analyzerService.ts';
import {
  clearBackendHistory,
  fetchHistoryFromBackend,
} from '../services/apiClient.ts';
import {
  applyRecordedScanToHistory,
  isStaleHistoryRequest,
  reconcileAuthoritativeBackendHistory,
  transitionHistoryOnBackendFailure,
  type HistorySourceState,
} from '../utils/historyState.ts';
import type { RiskLevel, ScanResult } from '../types/scan.ts';

export type { HistorySourceState };

export const HISTORY_STORAGE_KEY = 'scam_kavach_scan_history_v1';
const LEGACY_HISTORY_KEYS = ['jaanch_scan_history_v2', 'jaanch_scan_history_v1'];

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
    if (rawCurrent) {
      const parsed = JSON.parse(rawCurrent) as ScanResult[];
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed;
      }
    }

    for (const legacyKey of LEGACY_HISTORY_KEYS) {
      const rawLegacy = storage.getItem(legacyKey);
      if (!rawLegacy) continue;
      const parsedLegacy = JSON.parse(rawLegacy) as ScanResult[];
      if (Array.isArray(parsedLegacy) && parsedLegacy.length > 0) {
        // Preserve all user scans verbatim; refresh pre-seeded demo records with calibrated scores
        const userRecords = parsedLegacy.filter((item) => !item.isDemoRecord);
        const migrated = [...userRecords, ...buildSeedDemoHistory()].slice(0, 25);
        storage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(migrated));
        LEGACY_HISTORY_KEYS.forEach((k) => storage.removeItem(k));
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

export function useScanHistory() {
  const [history, setHistory] = useState<ScanResult[]>([]);
  const [historySource, setHistorySource] = useState<HistorySourceState>('loading');
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(true);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);
  const historySourceRef = useRef<HistorySourceState>('loading');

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

  const refreshFromBackend = useCallback(async (): Promise<boolean> => {
    const reqId = ++requestSeqRef.current;
    setIsLoadingHistory(true);
    try {
      const data = await fetchHistoryFromBackend({ limit: 100 });
      if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
        return false;
      }
      commitTransition(reconcileAuthoritativeBackendHistory(data.items));
      return true;
    } catch (err) {
      if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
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
      const reqId = ++requestSeqRef.current;
      try {
        const data = await fetchHistoryFromBackend({ verdict, limit: 100 });
        if (isStaleHistoryRequest(reqId, requestSeqRef.current)) {
          return { ok: false, items: [], error: 'Superseded by a newer history request.' };
        }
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
        const msg = err instanceof Error ? err.message : 'Unable to query scan history by verdict.';
        setHistoryError(msg);
        return { ok: false, items: [], error: msg };
      }
    },
    []
  );

  useEffect(() => {
    let cancelled = false;
    const reqId = ++requestSeqRef.current;
    fetchHistoryFromBackend({ limit: 100 })
      .then((data) => {
        if (cancelled || isStaleHistoryRequest(reqId, requestSeqRef.current)) return;
        commitTransition(reconcileAuthoritativeBackendHistory(data.items));
      })
      .catch((err) => {
        if (cancelled || isStaleHistoryRequest(reqId, requestSeqRef.current)) return;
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

  // Keep offline localStorage updated only when operating in offline fallback mode
  useEffect(() => {
    if (historySource !== 'local_fallback' || typeof window === 'undefined') return;
    try {
      window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage quota errors
    }
  }, [history, historySource]);

  const addRecord = useCallback((record: ScanResult) => {
    requestSeqRef.current += 1;
    const nextSource: HistorySourceState =
      record.analysisSource === 'backend' ? 'backend' : 'local_fallback';
    historySourceRef.current = nextSource;
    setHistorySource(nextSource);
    if (nextSource === 'backend') {
      setHistoryError(null);
    }
    setHistory((prev) => applyRecordedScanToHistory(prev, record).history);
  }, []);

  const clearHistory = useCallback(async () => {
    const reqId = ++requestSeqRef.current;
    setHistoryError(null);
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
      if (historySourceRef.current === 'local_fallback') {
        setHistory((prev) => {
          const demosOnly = prev.filter((item) => item.isDemoRecord);
          return demosOnly.length > 0 ? demosOnly : buildSeedDemoHistory();
        });
        return true;
      }
      setHistoryError(
        err instanceof Error ? err.message : 'Unable to clear SQLite history on backend'
      );
      return false;
    }
  }, [commitTransition]);

  const resetDemoData = useCallback(() => {
    requestSeqRef.current += 1;
    commitTransition({
      history: buildSeedDemoHistory(),
      historySource: 'local_fallback',
      historyError: null,
    });
  }, [commitTransition]);

  return {
    history,
    historySource,
    isLoadingHistory,
    historyError,
    refreshFromBackend,
    queryBackendByVerdict,
    addRecord,
    clearHistory,
    resetDemoData,
  };
}
