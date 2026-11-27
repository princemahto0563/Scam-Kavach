import type { BackendConnectionState, RiskLevel, ScanResult } from '../types/scan.ts';

export type HistorySourceState = 'loading' | 'backend' | 'local_fallback';

export interface HistoryTransitionState {
  history: ScanResult[];
  historySource: HistorySourceState;
  historyError: string | null;
}

/**
 * Identifies unverified local-fallback results whose underlying rules fired nothing
 * or carried an offline SAFE placeholder. Never treat these as confirmed SAFE.
 */
export function isUnverifiedFallbackResult(result: ScanResult): boolean {
  if (result.analysisSource !== 'local_fallback') {
    return false;
  }
  return (
    result.verdict === 'SAFE' ||
    result.scamCategoryKey === 'unverified_offline' ||
    result.evidenceAssessment?.ruleSignal === 'SAFE'
  );
}

/**
 * Only non-demo backend-verified SAFE scans count as confirmed SAFE.
 */
export function isConfirmedSafeRecord(item: ScanResult): boolean {
  return (
    item.verdict === 'SAFE' &&
    item.analysisSource !== 'local_fallback' &&
    !item.isDemoRecord
  );
}

/**
 * Returns effective display verdict so offline/fallback SAFE entries render and aggregate as SUSPICIOUS.
 */
export function getEffectiveDisplayVerdict(item: ScanResult): RiskLevel {
  if (item.verdict === 'SAFE' && !isConfirmedSafeRecord(item)) {
    return 'SUSPICIOUS';
  }
  return item.verdict;
}

export function filterHistoryRecords(
  items: ScanResult[],
  filter: 'ALL' | RiskLevel
): ScanResult[] {
  if (filter === 'ALL') {
    return items;
  }
  if (filter === 'SAFE') {
    return items.filter(isConfirmedSafeRecord);
  }
  if (filter === 'SUSPICIOUS') {
    return items.filter(
      (item) => item.verdict === 'SUSPICIOUS' || (item.verdict === 'SAFE' && !isConfirmedSafeRecord(item))
    );
  }
  return items.filter((item) => item.verdict === 'DANGEROUS');
}

export function getNoRulesCalloutTone(isFallback: boolean): 'amber' | 'green' {
  return isFallback ? 'amber' : 'green';
}

export function getColdStartWaitKey(
  backendState: BackendConnectionState,
  isScanning: boolean
): string {
  return backendState === 'checking' || isScanning ? 'backend-wait' : '';
}

export function isStaleHistoryRequest(requestId: number, latestRequestId: number): boolean {
  return requestId !== latestRequestId;
}

export function reconcileAuthoritativeBackendHistory(
  items: ScanResult[]
): HistoryTransitionState {
  // Backend SQLite response is authoritative: keep strictly backend-origin records.
  const cleaned = items.map((item) => ({
    ...item,
    analysisSource: 'backend' as const,
  }));
  return {
    history: cleaned,
    historySource: 'backend',
    historyError: null,
  };
}

export function transitionHistoryOnBackendFailure(
  errorMessage: string,
  fallbackItems: ScanResult[]
): HistoryTransitionState {
  // Never keep previous backend SQLite records labeled as backend when refresh fails.
  const sanitizedFallback = fallbackItems.filter((item) => item.analysisSource !== 'backend');
  return {
    history: sanitizedFallback,
    historySource: 'local_fallback',
    historyError: errorMessage,
  };
}

export function applyRecordedScanToHistory(
  prev: ScanResult[],
  record: ScanResult
): HistoryTransitionState {
  if (record.analysisSource === 'backend') {
    // Switching to authoritative backend history purges demo and local-fallback records.
    const backendOnly = prev.filter(
      (item) =>
        item.analysisSource === 'backend' &&
        !item.isDemoRecord &&
        item.id !== record.id
    );
    return {
      history: [record, ...backendOnly].slice(0, 50),
      historySource: 'backend',
      historyError: null,
    };
  }

  // Fallback mode keeps only non-backend items.
  const nonBackendPrev = prev.filter(
    (item, idx) =>
      item.analysisSource !== 'backend' &&
      item.id !== record.id &&
      !(idx === 0 && item.analysisSource === 'local_fallback' && item.input === record.input)
  );
  return {
    history: [record, ...nonBackendPrev].slice(0, 25),
    historySource: 'local_fallback',
    historyError: null,
  };
}
