import { analyzeInputSync, detectInputType } from './analyzerService.ts';
import { computeRiskSeverity } from '../utils/riskSeverity.ts';
import type {
  BlockchainAnchorResponse,
  BlockchainStatusResponse,
  BlockchainVerifyResponse,
  CanonicalDigestResponse,
  CanonicalEvidenceReport,
  ClearHistoryResponse,
  ConfidenceLevel,
  DomainIntelResponse,
  EvidenceAgreementStatus,
  EvidenceAssessment,
  FeaturePhoneSmsResponse,
  HealthResponse,
  HistoryResponse,
  IvrMenuResponse,
  IvrOptionDetailResponse,
  Language,
  LocalizedText,
  MlClassificationStatus,
  MlSubModelResult,
  OcrScanResponse,
  RedPenMatch,
  RiskLevel,
  SandboxInspectResponse,
  ScanRequest,
  ScanResult,
  SeverityAssessment,
  SeverityLevel,
} from '../types/scan.ts';

const IS_VITE_PROD =
  typeof import.meta !== 'undefined' &&
  Boolean((import.meta as { env?: { PROD?: boolean } }).env?.PROD);

export const DEFAULT_API_BASE_URL = IS_VITE_PROD ? '' : 'http://127.0.0.1:8000';

// Render Free web services spin down after inactivity and can take 30-60s on first request.
export const COLD_START_REQUEST_TIMEOUT_MS = 65000;
export const BOUNDED_OCR_TIMEOUT_MS = 65000;
// History deletion runs from an active session; keep shorter so failed deletes don't hang 65s.
export const QUICK_MUTATION_TIMEOUT_MS = 20000;

const backendReachableListeners = new Set<(url: string) => void>();

export function subscribeBackendReachable(listener: (url: string) => void): () => void {
  backendReachableListeners.add(listener);
  return () => {
    backendReachableListeners.delete(listener);
  };
}

function notifyBackendReachable(url: string): void {
  for (const listener of backendReachableListeners) {
    try {
      listener(url);
    } catch {
      // Listener errors must never break API responses
    }
  }
}

export class ApiClientError extends Error {
  readonly kind: 'timeout' | 'network' | 'http' | 'invalid_response';
  readonly status?: number;

  constructor(
    kind: 'timeout' | 'network' | 'http' | 'invalid_response',
    message: string,
    status?: number
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.kind = kind;
    this.status = status;
  }
}

export interface ApiCallOptions {
  baseUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export function getApiBaseUrl(overrideUrl?: string): string {
  const envUrl =
    typeof import.meta !== 'undefined'
      ? (import.meta as { env?: { VITE_API_BASE_URL?: string } }).env?.VITE_API_BASE_URL
      : undefined;
  const candidate = (overrideUrl ?? envUrl ?? '').trim();
  if (!candidate) {
    return DEFAULT_API_BASE_URL;
  }
  const normalized = candidate.replace(/\/+$/, '');
  if (!/^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(normalized)) {
    return DEFAULT_API_BASE_URL;
  }
  const pageIsHttps =
    typeof window !== 'undefined' && window.location && window.location.protocol === 'https:';
  if (
    pageIsHttps &&
    normalized.toLowerCase().startsWith('http://') &&
    !/^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(normalized)
  ) {
    return DEFAULT_API_BASE_URL;
  }
  return normalized;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isLocalizedText(value: unknown): value is LocalizedText {
  return isRecord(value) && typeof value.en === 'string' && typeof value.hi === 'string';
}

function isRiskLevel(value: unknown): value is RiskLevel {
  return value === 'SAFE' || value === 'SUSPICIOUS' || value === 'DANGEROUS';
}

/**
 * Verifies every annotation against the exact JavaScript string without modifying backend offsets.
 */
export function verifyRedPenOffsets(text: string, annotations: RedPenMatch[]): boolean {
  let prevEnd = 0;
  for (const ann of annotations) {
    if (
      !Number.isInteger(ann.startIndex) ||
      !Number.isInteger(ann.endIndex) ||
      ann.startIndex < prevEnd ||
      ann.endIndex <= ann.startIndex ||
      ann.endIndex > text.length
    ) {
      return false;
    }
    if (text.slice(ann.startIndex, ann.endIndex) !== ann.phrase) {
      return false;
    }
    prevEnd = ann.endIndex;
  }
  return true;
}

function validateAnnotationsForText(text: string, raw: unknown): RedPenMatch[] {
  if (!Array.isArray(raw)) {
    throw new ApiClientError('invalid_response', 'Invalid annotations list in scan response.');
  }
  const verified: RedPenMatch[] = [];
  let cursor = 0;

  for (const item of raw) {
    if (
      !isRecord(item) ||
      typeof item.id !== 'string' ||
      typeof item.indexNumber !== 'number' ||
      typeof item.phrase !== 'string' ||
      typeof item.startIndex !== 'number' ||
      typeof item.endIndex !== 'number' ||
      typeof item.category !== 'string' ||
      !isLocalizedText(item.categoryLabel) ||
      !isLocalizedText(item.whySuspicious) ||
      !isLocalizedText(item.potentialImpact) ||
      !isLocalizedText(item.recommendedAction) ||
      (item.severity !== 'high' && item.severity !== 'medium')
    ) {
      throw new ApiClientError('invalid_response', 'Malformed annotation entry in scan response.');
    }

    const validSpan =
      Number.isInteger(item.startIndex) &&
      Number.isInteger(item.endIndex) &&
      item.startIndex >= cursor &&
      item.endIndex > item.startIndex &&
      item.endIndex <= text.length &&
      text.slice(item.startIndex, item.endIndex) === item.phrase;

    if (validSpan) {
      verified.push(item as unknown as RedPenMatch);
      cursor = item.endIndex;
    }
  }

  return verified;
}

function validateSubModel(raw: unknown): MlSubModelResult | null {
  if (raw === undefined || raw === null) return null;
  if (
    !isRecord(raw) ||
    typeof raw.modelName !== 'string' ||
    typeof raw.modelVersion !== 'string' ||
    (raw.status !== 'active' &&
      raw.status !== 'not_applicable' &&
      raw.status !== 'unsupported_script' &&
      raw.status !== 'unavailable')
  ) {
    throw new ApiClientError('invalid_response', 'Malformed ML sub-model payload.');
  }
  if (raw.prediction !== undefined && raw.prediction !== null && !isRiskLevel(raw.prediction)) {
    throw new ApiClientError('invalid_response', 'Invalid ML sub-model prediction.');
  }
  if (
    raw.rawScore !== undefined &&
    raw.rawScore !== null &&
    (typeof raw.rawScore !== 'number' || !Number.isFinite(raw.rawScore) || raw.rawScore < 0 || raw.rawScore > 1)
  ) {
    throw new ApiClientError('invalid_response', 'Invalid ML sub-model rawScore.');
  }
  if (!Array.isArray(raw.topIndicators) || !raw.topIndicators.every((t) => typeof t === 'string')) {
    throw new ApiClientError('invalid_response', 'Invalid ML sub-model topIndicators.');
  }
  if (raw.note !== undefined && raw.note !== null && !isLocalizedText(raw.note)) {
    throw new ApiClientError('invalid_response', 'Invalid ML sub-model note.');
  }

  return {
    modelName: raw.modelName,
    modelVersion: raw.modelVersion,
    status: raw.status,
    prediction: (raw.prediction as RiskLevel | null | undefined) ?? null,
    rawScore: (raw.rawScore as number | null | undefined) ?? null,
    topIndicators: raw.topIndicators,
    note: (raw.note as LocalizedText | null | undefined) ?? null,
  };
}

function validateEvidenceAssessment(raw: unknown): EvidenceAssessment | null {
  if (raw === undefined || raw === null) return null;
  if (
    !isRecord(raw) ||
    typeof raw.status !== 'string' ||
    typeof raw.requiresFurtherVerification !== 'boolean' ||
    !isRiskLevel(raw.ruleSignal) ||
    typeof raw.mlConfidenceLevel !== 'string' ||
    !isLocalizedText(raw.headline) ||
    !isLocalizedText(raw.explanation) ||
    !Array.isArray(raw.disagreeingSignals) ||
    !raw.disagreeingSignals.every(isLocalizedText)
  ) {
    throw new ApiClientError('invalid_response', 'Invalid evidenceAssessment in scan response.');
  }
  const validStatuses = new Set<EvidenceAgreementStatus>([
    'aligned',
    'mixed_evidence',
    'ml_unavailable',
    'unsupported_script',
    'partial_ml',
  ]);
  const validConf = new Set<ConfidenceLevel>(['high', 'medium', 'low', 'unavailable']);
  if (
    !validStatuses.has(raw.status as EvidenceAgreementStatus) ||
    !validConf.has(raw.mlConfidenceLevel as ConfidenceLevel)
  ) {
    throw new ApiClientError('invalid_response', 'Unsupported evidenceAssessment status.');
  }
  if (raw.mlSignal !== undefined && raw.mlSignal !== null && !isRiskLevel(raw.mlSignal)) {
    throw new ApiClientError('invalid_response', 'Invalid evidenceAssessment mlSignal.');
  }
  return {
    status: raw.status as EvidenceAgreementStatus,
    requiresFurtherVerification: raw.requiresFurtherVerification,
    ruleSignal: raw.ruleSignal,
    mlSignal: (raw.mlSignal as RiskLevel | null | undefined) ?? null,
    mlConfidenceLevel: raw.mlConfidenceLevel as ConfidenceLevel,
    headline: raw.headline,
    explanation: raw.explanation,
    disagreeingSignals: raw.disagreeingSignals,
  };
}

export function validateScanResult(raw: unknown): ScanResult {
  if (!isRecord(raw)) {
    throw new ApiClientError('invalid_response', 'Scan response is not a JSON object.');
  }
  if (
    typeof raw.id !== 'string' ||
    typeof raw.timestamp !== 'string' ||
    typeof raw.input !== 'string' ||
    (raw.inputType !== 'empty' &&
      raw.inputType !== 'url' &&
      raw.inputType !== 'message' &&
      raw.inputType !== 'mixed') ||
    typeof raw.scamCategoryKey !== 'string' ||
    !isLocalizedText(raw.scamCategory) ||
    !isRiskLevel(raw.verdict) ||
    typeof raw.riskScore !== 'number' ||
    !Number.isFinite(raw.riskScore) ||
    raw.riskScore < 0 ||
    raw.riskScore > 100 ||
    !isLocalizedText(raw.summary) ||
    !Array.isArray(raw.urlAnatomyList) ||
    !Array.isArray(raw.ruleHits) ||
    !Array.isArray(raw.supportingSignals) ||
    !isRecord(raw.mlStatus)
  ) {
    throw new ApiClientError('invalid_response', 'Scan response failed schema validation.');
  }

  if (!Array.isArray(raw.supportingSignals) || !raw.supportingSignals.every(isLocalizedText)) {
    throw new ApiClientError('invalid_response', 'Invalid supportingSignals field in scan response.');
  }

  const validRules = raw.ruleHits.every(
    (rule) =>
      isRecord(rule) &&
      typeof rule.id === 'string' &&
      isLocalizedText(rule.name) &&
      (rule.source === 'url' || rule.source === 'language') &&
      typeof rule.points === 'number' &&
      isLocalizedText(rule.explanation)
  );
  if (!validRules) {
    throw new ApiClientError('invalid_response', 'Invalid ruleHits entries in scan response.');
  }

  const validUrls = raw.urlAnatomyList.every(
    (u) =>
      isRecord(u) &&
      typeof u.rawUrl === 'string' &&
      typeof u.scheme === 'string' &&
      typeof u.registeredDomain === 'string' &&
      Array.isArray(u.notes) &&
      u.notes.every(isLocalizedText)
  );
  if (!validUrls) {
    throw new ApiClientError('invalid_response', 'Invalid urlAnatomyList entries in scan response.');
  }

  const ml = raw.mlStatus;
  if (
    (ml.status !== 'pending_backend' &&
      ml.status !== 'pending_training' &&
      ml.status !== 'active' &&
      ml.status !== 'partial' &&
      ml.status !== 'unavailable') ||
    !isLocalizedText(ml.label) ||
    !isLocalizedText(ml.note) ||
    typeof ml.plannedEndpoint !== 'string'
  ) {
    throw new ApiClientError('invalid_response', 'Invalid mlStatus field in scan response.');
  }

  const verifiedAnnotations = validateAnnotationsForText(raw.input, raw.annotations);

  const normalizedMlStatus: MlClassificationStatus = {
    status: ml.status,
    label: ml.label,
    note: ml.note,
    plannedEndpoint: ml.plannedEndpoint,
    modelVersion: typeof ml.modelVersion === 'string' ? ml.modelVersion : null,
    urlModel: validateSubModel(ml.urlModel),
    messageModel: validateSubModel(ml.messageModel),
    inferenceLatencyMs:
      typeof ml.inferenceLatencyMs === 'number' && Number.isFinite(ml.inferenceLatencyMs)
        ? ml.inferenceLatencyMs
        : null,
  };

  const validatedEvidence = validateEvidenceAssessment(raw.evidenceAssessment);
  const typedRaw = raw as unknown as ScanResult;
  const rawSev = raw.severity;
  const validLevels = new Set<SeverityLevel>(['LOW', 'MEDIUM', 'HIGH', 'UNKNOWN', 'UNAVAILABLE']);

  let resolvedSeverity: SeverityAssessment;
  if (
    isRecord(rawSev) &&
    typeof rawSev.level === 'string' &&
    validLevels.has(rawSev.level as SeverityLevel) &&
    isLocalizedText(rawSev.label) &&
    isLocalizedText(rawSev.explanation) &&
    isLocalizedText(rawSev.guidance) &&
    isLocalizedText(rawSev.rationale) &&
    isLocalizedText(rawSev.scoreCaveat)
  ) {
    resolvedSeverity = {
      level: rawSev.level as SeverityLevel,
      label: rawSev.label,
      explanation: rawSev.explanation,
      guidance: rawSev.guidance,
      rationale: rawSev.rationale,
      scoreCaveat: rawSev.scoreCaveat,
      overrideTriggered: Boolean(rawSev.overrideTriggered),
      overrideRuleIds: Array.isArray(rawSev.overrideRuleIds)
        ? rawSev.overrideRuleIds.filter((x): x is string => typeof x === 'string')
        : [],
    };
  } else {
    resolvedSeverity = computeRiskSeverity({
      verdict: typedRaw.verdict,
      riskScore: typedRaw.riskScore,
      scamCategoryKey: typedRaw.scamCategoryKey,
      ruleHits: typedRaw.ruleHits,
      mlStatus: normalizedMlStatus,
      evidenceAssessment: validatedEvidence,
      isLocalFallback: false,
    });
  }

  return {
    ...typedRaw,
    severity: resolvedSeverity,
    annotations: verifiedAnnotations,
    mlStatus: normalizedMlStatus,
    evidenceAssessment: validatedEvidence,
    analysisSource: 'backend',
  };
}

async function fetchJsonWithTimeout<T>(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchImpl: typeof fetch
): Promise<T> {
  const controller = new AbortController();
  const timeoutId = globalThis.setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(url, {
      ...init,
      credentials: 'omit',
      signal: controller.signal,
    });

    if (!response.ok) {
      let safeDetail = `Backend responded with HTTP ${response.status}`;
      try {
        const errPayload = (await response.json()) as { detail?: unknown };
        if (
          errPayload &&
          typeof errPayload.detail === 'string' &&
          errPayload.detail.length > 0 &&
          errPayload.detail.length <= 200
        ) {
          safeDetail = errPayload.detail;
        }
      } catch {
        // Ignore unparseable error payloads safely
      }
      throw new ApiClientError('http', safeDetail, response.status);
    }

    try {
      const parsed = (await response.json()) as T;
      notifyBackendReachable(url);
      return parsed;
    } catch {
      throw new ApiClientError('invalid_response', 'Backend returned invalid JSON.');
    }
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof Error && err.name === 'AbortError') {
      throw new ApiClientError('timeout', `Backend request timed out after ${timeoutMs}ms.`);
    }
    throw new ApiClientError(
      'network',
      err instanceof Error ? err.message : 'Unable to reach backend service.'
    );
  } finally {
    globalThis.clearTimeout(timeoutId);
  }
}

export async function fetchBackendHealth(options: ApiCallOptions = {}): Promise<HealthResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/health`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );

  if (
    !isRecord(raw) ||
    raw.status !== 'ok' ||
    raw.ruleEngine !== 'active' ||
    typeof raw.sqliteReady !== 'boolean' ||
    typeof raw.storedHistoryCount !== 'number'
  ) {
    throw new ApiClientError('invalid_response', 'Health check response failed validation.');
  }

  return raw as unknown as HealthResponse;
}

export async function postAnalyzeToBackend(
  request: ScanRequest,
  options: ApiCallOptions = {}
): Promise<ScanResult> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const payload = {
    input: request.input,
    language: request.language,
    sampleId: request.sampleId ?? null,
    saveToHistory: request.saveToHistory ?? true,
  };

  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/analyze`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );

  return validateScanResult(raw);
}

export async function fetchHistoryFromBackend(
  params: { verdict?: RiskLevel; limit?: number } = {},
  options: ApiCallOptions = {}
): Promise<HistoryResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const query = new URLSearchParams();
  if (params.verdict) {
    query.set('verdict', params.verdict);
  }
  query.set('limit', String(params.limit ?? 50));

  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/history?${query.toString()}`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );

  if (!isRecord(raw) || typeof raw.total !== 'number' || !Array.isArray(raw.items)) {
    throw new ApiClientError('invalid_response', 'History response failed schema validation.');
  }

  const items = raw.items.map((item) => validateScanResult(item));
  return {
    total: raw.total,
    items,
  };
}

export async function clearBackendHistory(
  options: ApiCallOptions = {}
): Promise<ClearHistoryResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/history`,
    {
      method: 'DELETE',
      headers: { Accept: 'application/json' },
    },
    options.timeoutMs ?? QUICK_MUTATION_TIMEOUT_MS,
    fetchImpl
  );

  if (!isRecord(raw) || typeof raw.deleted !== 'number') {
    throw new ApiClientError('invalid_response', 'Clear history response failed validation.');
  }

  return { deleted: raw.deleted };
}

export function buildLocalFallbackScanResult(request: ScanRequest): ScanResult {
  const base = analyzeInputSync(request, false);
  const mode = detectInputType(base.input);

  const urlModel: MlSubModelResult =
    mode === 'message' || mode === 'empty'
      ? {
          modelName: 'url-tfidf-lexical-logreg',
          modelVersion: '1.0.0',
          status: 'not_applicable',
          prediction: null,
          rawScore: null,
          topIndicators: [],
          note: {
            en: 'No URL present in input; URL classifier skipped.',
            hi: 'इनपुट में कोई लिंक नहीं मिला; URL मॉडल लागू नहीं।',
          },
        }
      : {
          modelName: 'url-tfidf-lexical-logreg',
          modelVersion: '1.0.0',
          status: 'unavailable',
          prediction: null,
          rawScore: null,
          topIndicators: [],
          note: {
            en: 'Backend unavailable: ML URL model did not run. Local fallback relies strictly on deterministic URL rules.',
            hi: 'बैकएंड उपलब्ध नहीं है: URL ML मॉडल नहीं चल सका। स्थानीय फ़ॉलबैक केवल नियम-आधारित जाँच पर निर्भर है।',
          },
        };

  const messageModel: MlSubModelResult =
    mode === 'url'
      ? {
          modelName: 'message-word-char-tfidf-logreg',
          modelVersion: '1.0.0',
          status: 'not_applicable',
          prediction: null,
          rawScore: null,
          topIndicators: [],
          note: {
            en: 'URL-only input; message classifier skipped.',
            hi: 'केवल लिंक इनपुट; संदेश मॉडल लागू नहीं।',
          },
        }
      : {
          modelName: 'message-word-char-tfidf-logreg',
          modelVersion: '1.0.0',
          status: 'unavailable',
          prediction: null,
          rawScore: null,
          topIndicators: [],
          note: {
            en: 'Backend unavailable: ML message model did not run. Local fallback relies strictly on deterministic phrase rules.',
            hi: 'बैकएंड उपलब्ध नहीं है: संदेश ML मॉडल नहीं चल सका। स्थानीय फ़ॉलबैक केवल भाषा के नियमों पर निर्भर है।',
          },
        };

  const wasRuleSafe = base.verdict === 'SAFE';
  const fallbackVerdict: RiskLevel = wasRuleSafe ? 'SUSPICIOUS' : base.verdict;
  const fallbackCategoryKey = wasRuleSafe ? 'unverified_offline' : base.scamCategoryKey;
  const fallbackMlStatus: MlClassificationStatus = {
    status: 'unavailable',
    label: {
      en: 'Backend Unavailable — Local Fallback Rules Active',
      hi: 'बैकएंड अनुपलब्ध — स्थानीय नियम फ़ॉलबैक सक्रिय',
    },
    note: {
      en: 'FastAPI backend could not be reached. Deterministic rules ran in your browser as a fallback; ML models were not executed.',
      hi: 'FastAPI बैकएंड से संपर्क नहीं हो सका। सुरक्षा के लिए नियम-आधारित जाँच आपके ब्राउज़र में चली है; ML मॉडल सक्रिय नहीं हैं।',
    },
    plannedEndpoint: 'POST /api/v1/analyze',
    modelVersion: null,
    urlModel,
    messageModel,
    inferenceLatencyMs: null,
  };
  const fallbackEvidence: EvidenceAssessment = {
    status: 'ml_unavailable',
    requiresFurtherVerification: base.verdict !== 'DANGEROUS',
    ruleSignal: base.verdict,
    mlSignal: null,
    mlConfidenceLevel: 'unavailable',
    headline: {
      en: 'Rules Active · ML Unavailable (Verify Independently)',
      hi: 'नियम सक्रिय · ML अनुपलब्ध (स्वतंत्र पुष्टि करें)',
    },
    explanation: {
      en: 'Backend ML classifiers did not run during local fallback. Avoid treating an unverified offline scan as guaranteed SAFE.',
      hi: 'स्थानीय फ़ॉलबैक के दौरान बैकएंड ML मॉडल नहीं चले। अधूरी जाँच को पूरी तरह सुरक्षित न मानें।',
    },
    disagreeingSignals: [],
  };

  return {
    ...base,
    // Never return SAFE when backend analysis failed, timed out, or hit a database error.
    verdict: fallbackVerdict,
    severity: computeRiskSeverity({
      verdict: fallbackVerdict,
      riskScore: base.riskScore,
      scamCategoryKey: fallbackCategoryKey,
      ruleHits: base.ruleHits,
      mlStatus: fallbackMlStatus,
      evidenceAssessment: fallbackEvidence,
      isLocalFallback: true,
    }),
    scamCategoryKey: fallbackCategoryKey,
    scamCategory: wasRuleSafe
      ? {
          en: 'Unverified · Backend Unavailable',
          hi: 'असत्यापित · बैकएंड अनुपलब्ध',
        }
      : base.scamCategory,
    summary: wasRuleSafe
      ? {
          en: 'Backend verification did not complete (offline, timed out, or database unavailable). Browser rules found no known trigger, yet unverified content must never be treated as SAFE.',
          hi: 'बैकएंड सत्यापन पूरा नहीं हो सका (ऑफ़लाइन, टाइमआउट या डेटाबेस त्रुटि)। ब्राउज़र नियमों में कोई ज्ञात संकेत नहीं मिला, फिर भी असत्यापित सामग्री को कभी सुरक्षित (SAFE) न मानें।',
        }
      : base.summary,
    scoreType: 'heuristic_rule_score',
    analysisSource: 'local_fallback',
    evidenceAssessment: fallbackEvidence,
    mlStatus: fallbackMlStatus,
  };
}

export interface AnalyzeWithFallbackOutcome {
  result: ScanResult;
  backendOnline: boolean;
  fallbackReason?: string;
}

export async function analyzeWithBackendFallback(
  request: ScanRequest,
  options: ApiCallOptions = {}
): Promise<AnalyzeWithFallbackOutcome> {
  try {
    const result = await postAnalyzeToBackend(request, options);
    return {
      result,
      backendOnline: true,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'Backend service unavailable';
    return {
      result: buildLocalFallbackScanResult(request),
      backendOnline: false,
      fallbackReason: reason,
    };
  }
}

export function validateDomainIntelResponse(raw: unknown): DomainIntelResponse {
  if (
    !isRecord(raw) ||
    typeof raw.normalizedDomain !== 'string' ||
    typeof raw.asciiDomain !== 'string' ||
    !isRecord(raw.rdap) ||
    !isRecord(raw.lookalike) ||
    !isLocalizedText(raw.disclaimer)
  ) {
    throw new ApiClientError('invalid_response', 'Domain intel response failed schema validation.');
  }

  const rdap = raw.rdap;
  if (
    (rdap.status !== 'available' &&
      rdap.status !== 'missing_registration_date' &&
      rdap.status !== 'rate_limited' &&
      rdap.status !== 'timeout' &&
      rdap.status !== 'unavailable') ||
    typeof rdap.isNewlyRegistered !== 'boolean' ||
    typeof rdap.cached !== 'boolean' ||
    typeof rdap.lastCheckedAt !== 'string' ||
    !isLocalizedText(rdap.note)
  ) {
    throw new ApiClientError('invalid_response', 'Invalid RDAP metadata in domain intel response.');
  }

  const look = raw.lookalike;
  if (
    typeof look.isOfficialVerified !== 'boolean' ||
    typeof look.isLookalike !== 'boolean' ||
    typeof look.suspiciousDomain !== 'string' ||
    typeof look.hasPunycode !== 'boolean' ||
    typeof look.hasUnicodeHomograph !== 'boolean' ||
    !Array.isArray(look.suspiciousTokens) ||
    !Array.isArray(look.officialTokens) ||
    !isLocalizedText(look.explanation)
  ) {
    throw new ApiClientError('invalid_response', 'Invalid lookalike diff in domain intel response.');
  }

  return raw as unknown as DomainIntelResponse;
}

export async function postDomainIntel(
  domainOrUrl: string,
  options: ApiCallOptions = {}
): Promise<DomainIntelResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/domain-intel`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ domainOrUrl }),
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );

  return validateDomainIntelResponse(raw);
}

export function validateOcrScanResponse(raw: unknown): OcrScanResponse {
  if (
    !isRecord(raw) ||
    typeof raw.extractedText !== 'string' ||
    !Array.isArray(raw.ocrLanguagesUsed) ||
    typeof raw.hindiTextDetected !== 'boolean' ||
    !Array.isArray(raw.detectedUrls) ||
    !Array.isArray(raw.detectedUpiIds) ||
    !Array.isArray(raw.detectedPhonesMasked) ||
    !Array.isArray(raw.qrPayloads) ||
    typeof raw.containsPaymentQr !== 'boolean' ||
    !Array.isArray(raw.warnings) ||
    !raw.warnings.every(isLocalizedText) ||
    typeof raw.processingMs !== 'number'
  ) {
    throw new ApiClientError('invalid_response', 'OCR response failed schema validation.');
  }

  for (const item of raw.qrPayloads) {
    if (
      !isRecord(item) ||
      typeof item.format !== 'string' ||
      typeof item.rawContent !== 'string' ||
      !Array.isArray(item.extractedUrls) ||
      typeof item.isPaymentUri !== 'boolean' ||
      typeof item.isSensitive !== 'boolean'
    ) {
      throw new ApiClientError('invalid_response', 'Malformed QR payload entry in OCR response.');
    }
  }

  if (
    raw.qrDecodeStatus !== undefined &&
    raw.qrDecodeStatus !== 'decoded' &&
    raw.qrDecodeStatus !== 'not_detected' &&
    raw.qrDecodeStatus !== 'unreadable'
  ) {
    throw new ApiClientError('invalid_response', 'Invalid qrDecodeStatus in OCR response.');
  }

  const normalized: OcrScanResponse = {
    ...(raw as unknown as OcrScanResponse),
    qrDecodeStatus:
      (raw.qrDecodeStatus as OcrScanResponse['qrDecodeStatus']) ??
      (raw.qrPayloads.length > 0 ? 'decoded' : 'not_detected'),
  };

  return normalized;
}

export async function postOcrScreenshot(
  file: Blob,
  language: 'en' | 'hi',
  ocrLangs: 'eng+hin' | 'eng' | 'hin' = 'eng+hin',
  options: ApiCallOptions = {}
): Promise<OcrScanResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const form = new FormData();
  form.append('file', file);
  form.append('language', language);
  form.append('ocrLangs', ocrLangs);

  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/ocr/scan`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
      },
      body: form,
    },
    options.timeoutMs ?? BOUNDED_OCR_TIMEOUT_MS,
    fetchImpl
  );

  return validateOcrScanResponse(raw);
}

const VALID_SANDBOX_STATUSES = new Set([
  'inspected',
  'blocked_ssrf',
  'invalid_url',
  'dns_error',
  'tls_error',
  'timeout',
  'oversized',
  'unsupported_content',
  'redirect_limit',
  'network_error',
]);

export function validateSandboxInspectResponse(raw: unknown): SandboxInspectResponse {
  if (
    !isRecord(raw) ||
    typeof raw.requestedUrl !== 'string' ||
    typeof raw.status !== 'string' ||
    !VALID_SANDBOX_STATUSES.has(raw.status) ||
    typeof raw.bytesRead !== 'number' ||
    typeof raw.truncated !== 'boolean' ||
    typeof raw.inspectedAt !== 'string' ||
    typeof raw.durationMs !== 'number' ||
    !isLocalizedText(raw.executionPolicyNote) ||
    !Array.isArray(raw.redirectChain) ||
    !Array.isArray(raw.forms) ||
    typeof raw.formCount !== 'number' ||
    typeof raw.scriptTagCount !== 'number' ||
    typeof raw.iframeCount !== 'number' ||
    typeof raw.metaRefreshPresent !== 'boolean' ||
    !Array.isArray(raw.advisorySignals)
  ) {
    throw new ApiClientError('invalid_response', 'Sandbox inspect response failed schema validation.');
  }

  for (const hop of raw.redirectChain) {
    if (
      !isRecord(hop) ||
      typeof hop.step !== 'number' ||
      typeof hop.url !== 'string' ||
      typeof hop.statusCode !== 'number'
    ) {
      throw new ApiClientError('invalid_response', 'Malformed redirect hop in sandbox response.');
    }
  }

  for (const fm of raw.forms) {
    if (
      !isRecord(fm) ||
      typeof fm.method !== 'string' ||
      typeof fm.action !== 'string' ||
      typeof fm.hasPasswordField !== 'boolean' ||
      typeof fm.hasSensitiveField !== 'boolean' ||
      !Array.isArray(fm.fieldHints)
    ) {
      throw new ApiClientError('invalid_response', 'Malformed form summary in sandbox response.');
    }
  }

  return raw as unknown as SandboxInspectResponse;
}

export async function postSandboxInspect(
  url: string,
  options: ApiCallOptions = {}
): Promise<SandboxInspectResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/sandbox/inspect`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url }),
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );

  return validateSandboxInspectResponse(raw);
}

export function validateFeaturePhoneSmsResponse(raw: unknown): FeaturePhoneSmsResponse {
  if (
    !isRecord(raw) ||
    typeof raw.isPrototypeSimulation !== 'boolean' ||
    typeof raw.smsSent !== 'boolean' ||
    (raw.language !== 'en' && raw.language !== 'hi') ||
    !isRiskLevel(raw.verdict) ||
    typeof raw.riskScore !== 'number' ||
    typeof raw.scamCategoryKey !== 'string' ||
    !isLocalizedText(raw.scamCategory) ||
    typeof raw.smsReplyText !== 'string' ||
    typeof raw.smsCharCount !== 'number' ||
    !isLocalizedText(raw.reason) ||
    !isLocalizedText(raw.recommendedAction) ||
    !Array.isArray(raw.maskedPhonesDetected) ||
    !isRecord(raw.mlStatus) ||
    !isRecord(raw.scanResult)
  ) {
    throw new ApiClientError('invalid_response', 'Feature phone SMS response failed schema validation.');
  }

  const typed = raw as unknown as FeaturePhoneSmsResponse;
  const validatedScan = validateScanResult(raw.scanResult);
  return {
    ...typed,
    severity: typed.severity ?? validatedScan.severity,
    scanResult: validatedScan,
  };
}

export async function postFeaturePhoneSms(
  message: string,
  language: Language,
  options: ApiCallOptions = {}
): Promise<FeaturePhoneSmsResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/feature-phone/analyze-sms`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ message, language }),
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );

  return validateFeaturePhoneSmsResponse(raw);
}

export function validateIvrMenuResponse(raw: unknown): IvrMenuResponse {
  if (
    !isRecord(raw) ||
    typeof raw.isPrototypeSimulation !== 'boolean' ||
    typeof raw.voiceCallsActive !== 'boolean' ||
    (raw.language !== 'en' && raw.language !== 'hi') ||
    !isLocalizedText(raw.greeting) ||
    !isLocalizedText(raw.disclaimer) ||
    !Array.isArray(raw.options)
  ) {
    throw new ApiClientError('invalid_response', 'IVR menu response failed schema validation.');
  }

  for (const opt of raw.options) {
    if (
      !isRecord(opt) ||
      typeof opt.digit !== 'number' ||
      typeof opt.key !== 'string' ||
      !isLocalizedText(opt.title) ||
      !isLocalizedText(opt.prompt)
    ) {
      throw new ApiClientError('invalid_response', 'Malformed IVR menu option.');
    }
  }

  return raw as unknown as IvrMenuResponse;
}

export async function fetchIvrMenu(
  language: Language,
  options: ApiCallOptions = {}
): Promise<IvrMenuResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/feature-phone/ivr/menu?language=${encodeURIComponent(language)}`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );
  return validateIvrMenuResponse(raw);
}

export function validateIvrOptionDetailResponse(raw: unknown): IvrOptionDetailResponse {
  if (
    !isRecord(raw) ||
    typeof raw.isPrototypeSimulation !== 'boolean' ||
    typeof raw.voiceCallsActive !== 'boolean' ||
    (raw.language !== 'en' && raw.language !== 'hi') ||
    typeof raw.digit !== 'number' ||
    typeof raw.key !== 'string' ||
    !isLocalizedText(raw.title) ||
    !isLocalizedText(raw.prompt) ||
    !isLocalizedText(raw.script) ||
    !isLocalizedText(raw.keyTakeaway) ||
    !isLocalizedText(raw.helplineNote) ||
    !isLocalizedText(raw.disclaimer)
  ) {
    throw new ApiClientError('invalid_response', 'IVR option script response failed schema validation.');
  }

  return raw as unknown as IvrOptionDetailResponse;
}

export async function fetchIvrOptionDetail(
  digit: number,
  language: Language,
  options: ApiCallOptions = {}
): Promise<IvrOptionDetailResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const raw = await fetchJsonWithTimeout<unknown>(
    `${baseUrl}/api/v1/feature-phone/ivr/option/${encodeURIComponent(String(digit))}?language=${encodeURIComponent(language)}`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );
  return validateIvrOptionDetailResponse(raw);
}

export async function fetchBlockchainStatus(
  options: ApiCallOptions = {}
): Promise<BlockchainStatusResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  return fetchJsonWithTimeout<BlockchainStatusResponse>(
    `${baseUrl}/api/v1/blockchain/status`,
    { method: 'GET', headers: { Accept: 'application/json' } },
    options.timeoutMs ?? QUICK_MUTATION_TIMEOUT_MS,
    fetchImpl
  );
}

export async function requestCanonicalDigest(
  report: CanonicalEvidenceReport,
  options: ApiCallOptions = {}
): Promise<CanonicalDigestResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  return fetchJsonWithTimeout<CanonicalDigestResponse>(
    `${baseUrl}/api/v1/blockchain/canonical-digest`,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ report }),
    },
    options.timeoutMs ?? QUICK_MUTATION_TIMEOUT_MS,
    fetchImpl
  );
}

export async function postBlockchainAnchor(
  params: { digest: string; userConsent: boolean; privacyAcknowledged: boolean },
  options: ApiCallOptions = {}
): Promise<BlockchainAnchorResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  return fetchJsonWithTimeout<BlockchainAnchorResponse>(
    `${baseUrl}/api/v1/blockchain/anchor`,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    },
    options.timeoutMs ?? COLD_START_REQUEST_TIMEOUT_MS,
    fetchImpl
  );
}

export async function postBlockchainVerify(
  params: {
    report?: CanonicalEvidenceReport;
    digest?: string;
    expectedDigest?: string | null;
    txHash?: string | null;
  },
  options: ApiCallOptions = {}
): Promise<BlockchainVerifyResponse> {
  const baseUrl = getApiBaseUrl(options.baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  return fetchJsonWithTimeout<BlockchainVerifyResponse>(
    `${baseUrl}/api/v1/blockchain/verify`,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        report: params.report ?? null,
        digest: params.digest ?? null,
        expectedDigest: params.expectedDigest ?? null,
        txHash: params.txHash ?? null,
      }),
    },
    options.timeoutMs ?? QUICK_MUTATION_TIMEOUT_MS,
    fetchImpl
  );
}
