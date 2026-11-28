export type Language = 'en' | 'hi';

export type AppSection =
  | 'analyze'
  | 'report'
  | 'history'
  | 'feature_phone'
  | 'learn'
  | 'reliability'
  | 'emergency';

export type RiskLevel = 'SAFE' | 'SUSPICIOUS' | 'DANGEROUS';

export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN' | 'UNAVAILABLE';

export interface SeverityAssessment {
  level: SeverityLevel;
  label: LocalizedText;
  explanation: LocalizedText;
  guidance: LocalizedText;
  rationale: LocalizedText;
  scoreCaveat: LocalizedText;
  overrideTriggered: boolean;
  overrideRuleIds: string[];
}

export type InputMode = 'empty' | 'url' | 'message' | 'mixed';

export interface LocalizedText {
  en: string;
  hi: string;
}

export type RedPenCategory =
  | 'urgent_threat'
  | 'otp_request'
  | 'payment_trap'
  | 'fake_domain'
  | 'reward_lure'
  | 'impersonation'
  | 'account_verification'
  | 'malware_link';

export interface ScanRequest {
  input: string;
  language: Language;
  sampleId?: string;
  saveToHistory?: boolean;
}

export type ReputationStatus = 'unavailable' | 'not_implemented' | 'flagged' | 'clean';

export interface RedPenMatch {
  id: string;
  indexNumber: number;
  phrase: string;
  startIndex: number;
  endIndex: number;
  category: RedPenCategory;
  categoryLabel: LocalizedText;
  whySuspicious: LocalizedText;
  potentialImpact: LocalizedText;
  recommendedAction: LocalizedText;
  severity: 'high' | 'medium';
}

export interface UrlAnatomy {
  rawUrl: string;
  scheme: string;
  subdomain: string | null;
  registeredDomain: string;
  tld: string;
  path: string;
  suspiciousParams: string[];
  isIpHost: boolean;
  isPunycode: boolean;
  isShortener: boolean;
  isHttpOnly: boolean;
  hasApkExtension: boolean;
  impersonatedBrand?: string | null;
  legitimateDomain?: string | null;
  reputationStatus?: ReputationStatus;
  notes: LocalizedText[];
}

export interface RuleHit {
  id: string;
  name: LocalizedText;
  source: 'url' | 'language';
  severity: 'high' | 'medium' | 'low';
  points: number;
  explanation: LocalizedText;
}

export type MlSubModelStatus = 'active' | 'not_applicable' | 'unsupported_script' | 'unavailable';

export interface MlSubModelResult {
  modelName: string;
  modelVersion: string;
  status: MlSubModelStatus;
  prediction?: RiskLevel | null;
  rawScore?: number | null;
  topIndicators: string[];
  note?: LocalizedText | null;
}

export interface MlClassificationStatus {
  status: 'pending_backend' | 'pending_training' | 'active' | 'partial' | 'unavailable';
  label: LocalizedText;
  note: LocalizedText;
  plannedEndpoint: string;
  modelVersion?: string | null;
  urlModel?: MlSubModelResult | null;
  messageModel?: MlSubModelResult | null;
  inferenceLatencyMs?: number | null;
}

export type AnalysisSource = 'backend' | 'local_fallback';

export type EvidenceAgreementStatus =
  | 'aligned'
  | 'mixed_evidence'
  | 'ml_unavailable'
  | 'unsupported_script'
  | 'partial_ml';

export type ConfidenceLevel = 'high' | 'medium' | 'low' | 'unavailable';

export interface EvidenceAssessment {
  status: EvidenceAgreementStatus;
  requiresFurtherVerification: boolean;
  ruleSignal: RiskLevel;
  mlSignal?: RiskLevel | null;
  mlConfidenceLevel: ConfidenceLevel;
  headline: LocalizedText;
  explanation: LocalizedText;
  disagreeingSignals: LocalizedText[];
}

export interface ScanResult {
  id: string;
  timestamp: string;
  input: string;
  inputType: InputMode;
  sampleLabel?: string | null;
  scamCategoryKey: string;
  scamCategory: LocalizedText;
  verdict: RiskLevel;
  severity?: SeverityAssessment;
  riskScore: number;
  scoreType?: string;
  summary: LocalizedText;
  annotations: RedPenMatch[];
  urlAnatomyList: UrlAnatomy[];
  ruleHits: RuleHit[];
  supportingSignals: LocalizedText[];
  recommendedActions?: LocalizedText[];
  mlStatus: MlClassificationStatus;
  evidenceAssessment?: EvidenceAssessment | null;
  isDemoRecord?: boolean;
  analysisSource?: AnalysisSource;
}

export interface HealthResponse {
  status: 'ok';
  service: string;
  version: string;
  ruleEngine: 'active';
  mlStatus: 'active' | 'partial' | 'unavailable' | 'pending_training';
  sqliteReady: boolean;
  storedHistoryCount: number;
  serverHistoryEnabled?: boolean;
  zeroFetchPolicy: 'enforced';
}

export interface HistoryResponse {
  total: number;
  items: ScanResult[];
}

export interface ClearHistoryResponse {
  deleted: number;
}

export type BackendConnectionState = 'checking' | 'online' | 'offline';

export type DiffOp =
  | 'equal'
  | 'inserted'
  | 'substituted'
  | 'missing'
  | 'reordered'
  | 'homograph';

export type LookalikeMutationType =
  | 'character_substitution'
  | 'missing_character'
  | 'extra_character'
  | 'hyphen_insertion'
  | 'reordered_characters'
  | 'unicode_homograph'
  | 'punycode_idn'
  | 'brand_impersonation'
  | 'tld_difference';

export type RdapLookupStatus =
  | 'available'
  | 'missing_registration_date'
  | 'rate_limited'
  | 'timeout'
  | 'unavailable';

export interface DiffToken {
  text: string;
  op: DiffOp;
}

export interface DomainLookalikeResult {
  isOfficialVerified: boolean;
  isLookalike: boolean;
  suspiciousDomain: string;
  officialDomain: string | null;
  matchedBrand: string | null;
  punycodeDecoded: string | null;
  hasPunycode: boolean;
  hasUnicodeHomograph: boolean;
  homographDetails: LocalizedText[];
  mutationTypes: LookalikeMutationType[];
  suspiciousTokens: DiffToken[];
  officialTokens: DiffToken[];
  similarityScore: number;
  explanation: LocalizedText;
}

export interface RdapIntelResult {
  status: RdapLookupStatus;
  createdAt?: string | null;
  lastChangedAt?: string | null;
  expiresAt?: string | null;
  ageDays?: number | null;
  isNewlyRegistered: boolean;
  registrar?: string | null;
  registrySource?: string | null;
  cached: boolean;
  lastCheckedAt: string;
  note: LocalizedText;
}

export interface DomainIntelResponse {
  normalizedDomain: string;
  asciiDomain: string;
  rdap: RdapIntelResult;
  lookalike: DomainLookalikeResult;
  disclaimer: LocalizedText;
}

export interface QrDecodedItem {
  format: string;
  rawContent: string;
  extractedUrls: string[];
  isPaymentUri: boolean;
  isSensitive: boolean;
}

export type QrDecodeStatus = 'decoded' | 'not_detected' | 'unreadable';

export interface OcrScanResponse {
  extractedText: string;
  ocrLanguagesUsed: string[];
  ocrConfidence?: number | null;
  hindiTextDetected: boolean;
  detectedUrls: string[];
  detectedUpiIds: string[];
  detectedPhonesMasked: string[];
  qrPayloads: QrDecodedItem[];
  qrDecodeStatus?: QrDecodeStatus;
  containsPaymentQr: boolean;
  warnings: LocalizedText[];
  processingMs: number;
}

export type SandboxInspectStatus =
  | 'inspected'
  | 'blocked_ssrf'
  | 'invalid_url'
  | 'dns_error'
  | 'tls_error'
  | 'timeout'
  | 'oversized'
  | 'unsupported_content'
  | 'redirect_limit'
  | 'network_error';

export interface SandboxRedirectHop {
  step: number;
  url: string;
  statusCode: number;
}

export interface SandboxFormSummary {
  method: string;
  action: string;
  hasPasswordField: boolean;
  hasSensitiveField: boolean;
  fieldHints: string[];
}

export interface SandboxInspectResponse {
  requestedUrl: string;
  finalUrl?: string | null;
  status: SandboxInspectStatus;
  httpStatus?: number | null;
  contentType?: string | null;
  bytesRead: number;
  truncated: boolean;
  inspectedAt: string;
  durationMs: number;
  executionPolicyNote: LocalizedText;
  blockedOrFailedReason?: LocalizedText | null;
  pageTitle?: string | null;
  metaDescription?: string | null;
  visibleText?: string | null;
  redirectChain: SandboxRedirectHop[];
  forms: SandboxFormSummary[];
  formCount: number;
  scriptTagCount: number;
  iframeCount: number;
  metaRefreshPresent: boolean;
  advisoryVerdict?: RiskLevel | null;
  advisorySignals: RuleHit[];
  advisorySummary?: LocalizedText | null;
}

export interface SampleMessage {
  id: string;
  chipLabel: LocalizedText;
  senderLabel: LocalizedText;
  categoryKey: string;
  text: string;
}

export interface ScamAwarenessCardData {
  id: string;
  categoryKey: string;
  title: LocalizedText;
  badge: LocalizedText;
  explanation: LocalizedText;
  warningSigns: {
    en: string[];
    hi: string[];
  };
  howToStaySafe: LocalizedText;
  relatedSampleId?: string;
}

export interface FeaturePhoneSmsResponse {
  isPrototypeSimulation: boolean;
  smsSent: boolean;
  language: Language;
  verdict: RiskLevel;
  severity?: SeverityAssessment;
  riskScore: number;
  scamCategoryKey: string;
  scamCategory: LocalizedText;
  smsReplyText: string;
  smsCharCount: number;
  reason: LocalizedText;
  recommendedAction: LocalizedText;
  maskedPhonesDetected: string[];
  mlStatus: MlClassificationStatus;
  scanResult: ScanResult;
}

export type BlockchainVerificationStatus =
  | 'VERIFIED'
  | 'MISMATCH'
  | 'NOT_ANCHORED'
  | 'VERIFICATION_UNAVAILABLE';

export interface CanonicalEntityCounts {
  urlCount: number;
  maskedPhoneCount: number;
  maskedUpiCount: number;
}

export interface CanonicalEvidenceReport {
  schemaVersion: 'scam-kavach.evidence-report.v1';
  reportId: string;
  scanTimestamp: string;
  language: Language;
  inputType: InputMode;
  verdict: RiskLevel;
  severity: SeverityLevel;
  riskScore: number;
  scamCategoryKey: string;
  ruleIds: string[];
  maskedFindingCategories: string[];
  urlDigests: string[];
  entityCounts: CanonicalEntityCounts;
  ocrUsed: boolean;
  containsPaymentQr: boolean;
  complaintDraftSha256: string;
}

export interface CanonicalDigestResponse {
  schemaVersion: 'scam-kavach.evidence-report.v1';
  canonicalJson: string;
  sha256Digest: string;
  onChainPayloadBytes: number;
  contractCalldata: string;
  privacyGuarantee: LocalizedText;
}

export interface BlockchainStatusResponse {
  network: string;
  chainId: number;
  rpcConfigured: boolean;
  contractAddress: string | null;
  serverSignerConfigured: boolean;
  anchorMode: 'server_signer' | 'wallet_only' | 'unconfigured';
  verifyMode: 'backend_rpc' | 'wallet_rpc' | 'unconfigured';
  explorerBaseUrl: string;
  anchorCalldataSelector: string;
  verifyCalldataSelector: string;
  integrityDisclaimer: LocalizedText;
}

export interface BlockchainAnchorResponse {
  status:
    | 'anchored'
    | 'already_anchored'
    | 'consent_required'
    | 'not_configured'
    | 'wallet_required'
    | 'failed'
    | 'unavailable';
  anchored: boolean;
  digest: string;
  network: string;
  chainId: number;
  contractAddress: string | null;
  txHash?: string | null;
  explorerUrl?: string | null;
  calldata?: string | null;
  submitter?: string | null;
  anchoredAt?: number | null;
  blockNumber?: number | null;
  message: LocalizedText;
  integrityDisclaimer: LocalizedText;
}

export interface BlockchainVerifyResponse {
  status: BlockchainVerificationStatus;
  verified: boolean;
  recomputedDigest: string;
  expectedDigest?: string | null;
  network: string;
  chainId: number;
  contractAddress: string | null;
  txHash?: string | null;
  explorerUrl?: string | null;
  submitter?: string | null;
  anchoredAt?: number | null;
  blockNumber?: number | null;
  headline: LocalizedText;
  explanation: LocalizedText;
  integrityDisclaimer: LocalizedText;
}

export interface IvrMenuOptionSummary {
  digit: number;
  key: string;
  title: LocalizedText;
  prompt: LocalizedText;
}

export interface IvrMenuResponse {
  isPrototypeSimulation: boolean;
  voiceCallsActive: boolean;
  language: Language;
  greeting: LocalizedText;
  disclaimer: LocalizedText;
  options: IvrMenuOptionSummary[];
}

export interface IvrOptionDetailResponse {
  isPrototypeSimulation: boolean;
  voiceCallsActive: boolean;
  language: Language;
  digit: number;
  key: string;
  title: LocalizedText;
  prompt: LocalizedText;
  script: LocalizedText;
  keyTakeaway: LocalizedText;
  helplineNote: LocalizedText;
  disclaimer: LocalizedText;
}

export type PrivacyMode = 'masked' | 'unmasked';

export interface CanonicalEvidenceSnapshotV2 {
  schemaVersion: 'scam-kavach.evidence-report.v2';
  reportId: string;
  scanTimestamp: string;
  language: Language;
  inputType: InputMode;
  verdict: RiskLevel;
  severity: SeverityLevel;
  riskScore: number;
  scamCategoryKey: string;
  privacyMode: PrivacyMode;
  submittedText: string;
  urls: string[];
  phoneNumbers: string[];
  upiIds: string[];
  ruleIds: string[];
  ruleHitsSummary: string[];
  annotationCategories: string[];
  findingPhrases: string[];
  entityCounts: CanonicalEntityCounts;
  ocrUsed: boolean;
  ocrText: string;
  containsPaymentQr: boolean;
  qrPayloads: string[];
  complaintDraft: string;
}

export interface RedactedCanonicalEnvelopeV2 {
  schemaVersion: 'scam-kavach.evidence-report.v2';
  bundleNonce: string;
  metaCommitment: string;
  urlsCommitment: string;
  findingsCommitment: string;
  entitiesCommitment: string;
  draftCommitment: string;
}

export interface V2CommitmentSecrets {
  bundleNonce: string;
  commitmentKey: string;
}

export interface V2CommitmentResult {
  schemaVersion: 'scam-kavach.evidence-report.v2';
  redactedCanonicalJson: string;
  redactedEnvelope: RedactedCanonicalEnvelopeV2;
  anchorDigest: string;
  onChainPayloadBytes: number;
  contractCalldata: string;
  secrets: V2CommitmentSecrets;
  privacyGuarantee: LocalizedText;
}

export interface EvidenceBundleChainRecord {
  network: string;
  chainId: number;
  contractAddress: string | null;
  txHash: string | null;
  explorerUrl: string | null;
  submitter?: string | null;
  blockNumber?: number | null;
}

export type BundleExportMode = 'redacted_proof' | 'portable_masked_snapshot';

export interface RedactedMetadataV2 {
  schemaVersion: 'scam-kavach.evidence-report.v2';
  reportId: string;
  scanTimestamp: string;
  language: Language;
  inputType: InputMode;
  verdict: RiskLevel;
  severity: SeverityLevel;
  riskScore: number;
  scamCategoryKey: string;
  privacyMode: PrivacyMode;
}

export interface EvidenceBundleV2 {
  schemaVersion: 'scam-kavach.evidence-report.v2';
  bundleType: 'redacted-offchain-verification-bundle' | 'private-offchain-verification-bundle';
  exportMode: BundleExportMode;
  exportedAt: string;
  privacyWarning: string;
  verificationInstructions: LocalizedText;
  redactedMetadata: RedactedMetadataV2;
  snapshot?: CanonicalEvidenceSnapshotV2;
  secrets: V2CommitmentSecrets;
  redactedEnvelope: RedactedCanonicalEnvelopeV2;
  anchorDigest: string;
  chainRecord: EvidenceBundleChainRecord;
}

export interface V2BundleIntegrityCheck {
  matched: boolean;
  verificationScope: 'full_snapshot' | 'redacted_proof_and_metadata' | 'candidate_override';
  recomputedAnchorDigest: string;
  recomputedEnvelope: RedactedCanonicalEnvelopeV2;
  mismatchedSections: string[];
  candidateDraftMatched?: boolean | null;
  candidateUrlsMatched?: boolean | null;
}
