import type { BackendConnectionState, Language, RiskLevel, ScanResult } from '../types/scan.ts';

export type HistorySourceState = 'loading' | 'backend' | 'local_only_privacy' | 'local_fallback';

export const HISTORY_PERSISTENCE_PREF_KEY = 'scam_kavach_save_history_v1';

export function loadHistoryPersistencePref(
  storage?: Pick<Storage, 'getItem'> | null,
): boolean {
  try {
    if (!storage) return true;
    return storage.getItem(HISTORY_PERSISTENCE_PREF_KEY) !== 'false';
  } catch {
    return true;
  }
}

export function saveHistoryPersistencePref(
  storage: Pick<Storage, 'setItem'> | null | undefined,
  enabled: boolean,
): void {
  try {
    storage?.setItem(HISTORY_PERSISTENCE_PREF_KEY, enabled ? 'true' : 'false');
  } catch {
    // Ignore storage errors
  }
}

const HIST_UPI_RE =
  /\b([a-z0-9][a-z0-9._-]{1,62}@(?:oksbi|okicici|okhdfcbank|okaxis|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|apl|upi|fbl|kotak|indus|barodampay|sbi|icici|hdfc|axis|idfcbank|aubank|yesbank|airtel|jio|waicici|wahdfcbank|wasbi|postbank))\b/gi;
const HIST_PW_ASSIGN_RE =
  /\b(?:password|passcode|passphrase|passwd|pwd|netbanking\s*(?:pin|id|password))\b\s*(?:is|no\.?|:|=|-)\s*\S{2,64}/gi;
const HIST_PW_INLINE_RE =
  /\b(?:password|passcode|passphrase|passwd|pwd)\b\s+(?=[^\s]*(?:\d|[@#$%^&*_!]))\S{3,64}/gi;
const HIST_HINDI_SECRET_RE = /(?:ओटीपी|पिन|एमपिन|पासवर्ड)\s*(?:है|:|=|-)?\s*\S{3,48}/gi;
const HIST_LABELED_CODE_RE =
  /\b(?:otp|upi\s*pin|mpin|cvv|pin|code)\b(?:\s*(?:is|no\.?|:|=|-))?\s*\d{4,8}\b/gi;
const HIST_CODE_BEFORE_RE =
  /\b\d{4,8}\s+(?:is\s+(?:the\s+|your\s+)?)?(?:otp|upi\s*pin|mpin|cvv|pin|code)\b/gi;
const HIST_PHONE_RE =
  /(?<!\d)(?:\+?91[\s.-]?|0)?[6-9](?:\d{9}|\d{4}[\s.-]\d{5}|\d{2}[\s.-]\d{3}[\s.-]\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{3})(?!\d)/g;
const HIST_LONG_DIGIT_RE = /(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?:[\s-]?\d{4})?(?!\d)/g;

function maskPhoneHistory(raw: string): string {
  const trimmed = raw.trim();
  if (/^\*+/.test(trimmed) || trimmed.includes('******')) return trimmed;
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 6) return '******';
  if (digits.length >= 12 && digits.startsWith('91')) {
    return `+91******${digits.slice(-4)}`;
  }
  return `******${digits.slice(-4)}`;
}

function maskUpiHistory(raw: string): string {
  const lowered = raw.trim().toLowerCase();
  const atIdx = lowered.indexOf('@');
  if (atIdx <= 0) return '***@***';
  const handle = lowered.slice(0, atIdx);
  const psp = lowered.slice(atIdx + 1);
  if (handle.includes('***')) return `${handle}@${psp}`;
  return `${handle.slice(0, Math.min(2, handle.length))}****@${psp}`;
}

/**
 * Returns a history-safe copy of ScanResult with OTPs, PINs, passwords, UPI IDs,
 * phone numbers, and Aadhaar/card numbers masked before saving to local or backend history,
 * preserving aligned UTF-16 annotation offsets without mutating active scan/Report Kit evidence.
 */
export function sanitizeScanResultForHistoryPersistence(result: ScanResult): ScanResult {
  const text = result.input ?? '';
  const spans: Array<{ start: number; end: number; replacement: string }> = [];
  const rules: Array<[RegExp, (m: string) => string]> = [
    [HIST_UPI_RE, maskUpiHistory],
    [HIST_PW_ASSIGN_RE, () => '[PASSWORD/SECRET MASKED]'],
    [HIST_PW_INLINE_RE, () => '[PASSWORD/SECRET MASKED]'],
    [HIST_HINDI_SECRET_RE, () => '[SECRET MASKED]'],
    [HIST_LABELED_CODE_RE, () => '[OTP/PIN MASKED]'],
    [HIST_CODE_BEFORE_RE, () => '[OTP/PIN MASKED]'],
    [HIST_PHONE_RE, maskPhoneHistory],
    [
      HIST_LONG_DIGIT_RE,
      (m) => {
        const digits = m.replace(/\D/g, '');
        return digits.length >= 12 ? `XXXX-XXXX-${digits.slice(-4)}` : '[ID MASKED]';
      },
    ],
  ];

  for (const [regex, replFn] of rules) {
    regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      const s = match.index;
      const e = s + match[0].length;
      if (e <= s) continue;
      if (spans.some((existing) => !(e <= existing.start || s >= existing.end))) {
        continue;
      }
      spans.push({ start: s, end: e, replacement: replFn(match[0]) });
    }
  }

  if (spans.length === 0) {
    return result;
  }

  spans.sort((a, b) => a.start - b.start);
  let maskedInput = '';
  let cursor = 0;
  for (const span of spans) {
    maskedInput += text.slice(cursor, span.start) + span.replacement;
    cursor = span.end;
  }
  maskedInput += text.slice(cursor);

  const mapIndex = (pos: number, isEnd: boolean): number => {
    let delta = 0;
    for (const span of spans) {
      const origLen = span.end - span.start;
      if (pos >= span.end) {
        delta += span.replacement.length - origLen;
      } else if ((pos > span.start && pos < span.end) || (isEnd && pos === span.end)) {
        return span.start + delta + span.replacement.length;
      } else if (pos <= span.start) {
        break;
      }
    }
    return pos + delta;
  };

  const anns = Array.isArray(result.annotations) ? result.annotations : [];
  const updatedAnnotations = anns
    .map((ann) => {
      const ns = Math.max(0, mapIndex(ann.startIndex, false));
      const ne = Math.max(ns, Math.min(maskedInput.length, mapIndex(ann.endIndex, true)));
      if (ne <= ns) return null;
      return {
        ...ann,
        startIndex: ns,
        endIndex: ne,
        phrase: maskedInput.slice(ns, ne),
      };
    })
    .filter((item): item is NonNullable<typeof item> => item !== null);

  return {
    ...result,
    input: maskedInput,
    annotations: updatedAnnotations,
  };
}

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

export function transitionHistoryOnSharedHistoryDisabled(
  localItems: ScanResult[]
): HistoryTransitionState {
  // Shared server history is intentionally disabled in public production; keep sanitized local browser items only.
  return {
    history: localItems.map(sanitizeScanResultForHistoryPersistence),
    historySource: 'local_only_privacy',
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

export function resolveClearHistoryScope(historySource: HistorySourceState): 'local_only' | 'server_dev' {
  if (historySource === 'local_only_privacy' || historySource === 'local_fallback') {
    return 'local_only';
  }
  return 'server_dev';
}

export function getServerHistoryDeleteRestrictedMessage(language: Language): string {
  return language === 'hi'
    ? 'सर्वर-व्यापी इतिहास हटाना केवल प्रशासक के लिए प्रतिबंधित है और सार्वजनिक ब्राउज़र के लिए अक्षम है। आप इस डिवाइस का स्थानीय ब्राउज़र इतिहास अलग से नियंत्रित कर सकते हैं।'
    : 'Server-wide history deletion is restricted to server administrators and disabled in public production mode. Personal history controls on this device affect local browser storage only.';
}

export function applyRecordedScanToHistory(
  prev: ScanResult[],
  record: ScanResult,
  saveHistoryEnabled = true,
  localOnlyPrivacy = false,
): HistoryTransitionState {
  if (!saveHistoryEnabled) {
    const inferredSource: HistorySourceState = localOnlyPrivacy
      ? 'local_only_privacy'
      : record.analysisSource === 'backend'
        ? 'backend'
        : 'local_fallback';
    return {
      history: prev,
      historySource: inferredSource,
      historyError: null,
    };
  }
  const sanitized = sanitizeScanResultForHistoryPersistence(record);
  if (localOnlyPrivacy) {
    const existing = prev.filter(
      (item, idx) =>
        item.id !== sanitized.id &&
        !(idx === 0 && !item.isDemoRecord && item.input === sanitized.input)
    );
    return {
      history: [sanitized, ...existing].slice(0, 25),
      historySource: 'local_only_privacy',
      historyError: null,
    };
  }

  if (sanitized.analysisSource === 'backend') {
    // Switching to authoritative backend history purges demo and local-fallback records.
    const backendOnly = prev.filter(
      (item) =>
        item.analysisSource === 'backend' &&
        !item.isDemoRecord &&
        item.id !== sanitized.id
    );
    return {
      history: [sanitized, ...backendOnly].slice(0, 50),
      historySource: 'backend',
      historyError: null,
    };
  }

  // Fallback mode keeps only non-backend items.
  const nonBackendPrev = prev.filter(
    (item, idx) =>
      item.analysisSource !== 'backend' &&
      item.id !== sanitized.id &&
      !(idx === 0 && item.analysisSource === 'local_fallback' && item.input === sanitized.input)
  );
  return {
    history: [sanitized, ...nonBackendPrev].slice(0, 25),
    historySource: 'local_fallback',
    historyError: null,
  };
}
