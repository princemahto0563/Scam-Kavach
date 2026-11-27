import { useCallback, useEffect, useRef, useState } from 'react';
import { sampleMessages } from '../data/sampleMessages.ts';
import { analyzeInputSync } from '../services/analyzerService.ts';
import {
  clearBackendHistory,
  fetchHistoryFromBackend,
} from '../services/apiClient.ts';
import type { RiskLevel, ScanResult } from '../types/scan.ts';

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

export type HistorySourceState = 'loading' | 'backend' | 'local_fallback';

export function useScanHistory() {
  const [history, setHistory] = useState<ScanResult[]>([]);
  const [historySource, setHistorySource] = useState<HistorySourceState>('loading');
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(true);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const loadedFallbackOnceRef = useRef(false);

  const loadLocalFallbackHistory = useCallback(() => {
    if (typeof window === 'undefined') {
      setHistory(buildSeedDemoHistory());
      setHistorySource('local_fallback');
      return;
    }
    setHistory(migrateAndLoadHistory(window.localStorage));
    setHistorySource('local_fallback');
    loadedFallbackOnceRef.current = true;
  }, []);

  const refreshFromBackend = useCallback(async (): Promise<boolean> => {
    setIsLoadingHistory(true);
    try {
      const data = await fetchHistoryFromBackend({ limit: 100 });
      setHistory(data.items);
      setHistorySource('backend');
      setHistoryError(null);
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to fetch SQLite scan history';
      setHistoryError(msg);
      if (!loadedFallbackOnceRef.current) {
        loadLocalFallbackHistory();
      }
      return false;
    } finally {
      setIsLoadingHistory(false);
    }
  }, [loadLocalFallbackHistory]);

  const queryBackendByVerdict = useCallback(
    async (verdict?: RiskLevel): Promise<ScanResult[] | null> => {
      try {
        const data = await fetchHistoryFromBackend({ verdict, limit: 100 });
        setHistorySource('backend');
        setHistoryError(null);
        if (!verdict) {
          setHistory(data.items);
        }
        return data.items;
      } catch {
        return null;
      }
    },
    []
  );

  useEffect(() => {
    let cancelled = false;
    fetchHistoryFromBackend({ limit: 100 })
      .then((data) => {
        if (cancelled) return;
        setHistory(data.items);
        setHistorySource('backend');
        setHistoryError(null);
      })
      .catch((err) => {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : 'Unable to fetch SQLite scan history';
        setHistoryError(msg);
        if (!loadedFallbackOnceRef.current) {
          loadLocalFallbackHistory();
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsLoadingHistory(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [loadLocalFallbackHistory]);

  // Keep offline localStorage updated only when operating in offline fallback mode
  useEffect(() => {
    if (historySource !== 'local_fallback' || typeof window === 'undefined') return;
    try {
      window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage quota errors
    }
  }, [history, historySource]);

  const isDuplicateConsecutiveBackendInput = useCallback(
    (rawInput: string): boolean => {
      if (historySource !== 'backend') return false;
      const normalizedCandidate = rawInput.normalize('NFC').trim();
      const latestBackend = history.find(
        (item) => item.analysisSource === 'backend' && !item.isDemoRecord
      );
      return latestBackend ? latestBackend.input === normalizedCandidate : false;
    },
    [history, historySource]
  );

  const addRecord = useCallback(
    (record: ScanResult) => {
      if (record.analysisSource === 'backend') {
        setHistorySource('backend');
        setHistoryError(null);
        setHistory((prev) => {
          // Drop any fallback placeholder for the same input or same ID
          const withoutDup = prev.filter(
            (item) =>
              item.id !== record.id &&
              !(item.analysisSource === 'local_fallback' && item.input === record.input) &&
              !(
                prev[0]?.id === item.id &&
                item.analysisSource === 'backend' &&
                item.input === record.input
              )
          );
          return [record, ...withoutDup].slice(0, 50);
        });
        return;
      }

      // Offline fallback recording
      setHistorySource((curr) => (curr === 'backend' ? curr : 'local_fallback'));
      setHistory((prev) => {
        const withoutSameTopFallback = prev.filter(
          (item, idx) =>
            item.id !== record.id &&
            !(idx === 0 && item.analysisSource === 'local_fallback' && item.input === record.input)
        );
        return [record, ...withoutSameTopFallback].slice(0, 25);
      });
    },
    []
  );

  const clearHistory = useCallback(async () => {
    setHistoryError(null);
    try {
      await clearBackendHistory();
      setHistory([]);
      setHistorySource('backend');
      return true;
    } catch (err) {
      if (historySource === 'local_fallback') {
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
  }, [historySource]);

  const resetDemoData = useCallback(() => {
    setHistory(buildSeedDemoHistory());
    setHistorySource('local_fallback');
  }, []);

  return {
    history,
    historySource,
    isLoadingHistory,
    historyError,
    refreshFromBackend,
    queryBackendByVerdict,
    isDuplicateConsecutiveBackendInput,
    addRecord,
    clearHistory,
    resetDemoData,
  };
}
