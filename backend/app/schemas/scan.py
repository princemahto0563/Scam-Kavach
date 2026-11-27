import re
import unicodedata
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator


Language = Literal["en", "hi"]
RiskLevel = Literal["SAFE", "SUSPICIOUS", "DANGEROUS"]
InputMode = Literal["empty", "url", "message", "mixed"]
RedPenCategory = Literal[
    "urgent_threat",
    "otp_request",
    "payment_trap",
    "fake_domain",
    "reward_lure",
    "impersonation",
    "account_verification",
    "malware_link",
]
ReputationStatus = Literal["unavailable", "not_implemented", "flagged", "clean"]


CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class LocalizedText(BaseModel):
    model_config = ConfigDict(extra="forbid")
    en: str
    hi: str


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: str = Field(..., min_length=1, max_length=2500)
    language: Language = "en"
    sampleId: str | None = Field(default=None, max_length=64)
    saveToHistory: bool = True

    @field_validator("input")
    @classmethod
    def sanitize_and_validate_input(cls, v: str) -> str:
        # Strip ASCII control characters (preserve newlines/tabs) & NFC-normalize Devanagari
        cleaned = CONTROL_CHARS_RE.sub("", v)
        normalized = unicodedata.normalize("NFC", cleaned).strip()
        if len(normalized) < 4:
            raise ValueError("Input must contain at least 4 non-whitespace characters.")
        if len(normalized) > 2000:
            raise ValueError("Input must not exceed 2000 characters.")
        return normalized


class RedPenMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    indexNumber: int = Field(..., ge=1)
    phrase: str
    startIndex: int = Field(..., ge=0)
    endIndex: int = Field(..., ge=0)
    category: RedPenCategory
    categoryLabel: LocalizedText
    whySuspicious: LocalizedText
    potentialImpact: LocalizedText
    recommendedAction: LocalizedText
    severity: Literal["high", "medium"]


class UrlAnatomy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rawUrl: str
    scheme: str
    subdomain: str | None = None
    registeredDomain: str
    tld: str
    path: str
    suspiciousParams: list[str] = Field(default_factory=list)
    isIpHost: bool = False
    isPunycode: bool = False
    isShortener: bool = False
    isHttpOnly: bool = False
    hasApkExtension: bool = False
    impersonatedBrand: str | None = None
    legitimateDomain: str | None = None
    reputationStatus: ReputationStatus = "unavailable"
    notes: list[LocalizedText] = Field(default_factory=list)


class RuleHit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: LocalizedText
    source: Literal["url", "language"]
    severity: Literal["high", "medium", "low"]
    points: int = Field(..., ge=0)
    explanation: LocalizedText


class MlSubModelResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    modelName: str
    modelVersion: str
    status: Literal["active", "not_applicable", "unsupported_script", "unavailable"]
    prediction: RiskLevel | None = None
    rawScore: float | None = Field(default=None, ge=0.0, le=1.0)
    topIndicators: list[str] = Field(default_factory=list)
    note: LocalizedText | None = None


class MlClassificationStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["pending_backend", "pending_training", "active", "partial", "unavailable"] = "pending_training"
    label: LocalizedText
    note: LocalizedText
    plannedEndpoint: str = "POST /api/v1/analyze"
    modelVersion: str | None = None
    urlModel: MlSubModelResult | None = None
    messageModel: MlSubModelResult | None = None
    inferenceLatencyMs: float | None = None


EvidenceAgreementStatus = Literal[
    "aligned",
    "mixed_evidence",
    "ml_unavailable",
    "unsupported_script",
    "partial_ml",
]
ConfidenceLevel = Literal["high", "medium", "low", "unavailable"]


class EvidenceAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: EvidenceAgreementStatus
    requiresFurtherVerification: bool = False
    ruleSignal: RiskLevel
    mlSignal: RiskLevel | None = None
    mlConfidenceLevel: ConfidenceLevel = "unavailable"
    headline: LocalizedText
    explanation: LocalizedText
    disagreeingSignals: list[LocalizedText] = Field(default_factory=list)


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    timestamp: str
    input: str
    inputType: InputMode
    sampleLabel: str | None = None
    scamCategoryKey: str
    scamCategory: LocalizedText
    verdict: RiskLevel
    riskScore: int = Field(..., ge=0, le=96)
    scoreType: str = "heuristic_rule_score"
    summary: LocalizedText
    annotations: list[RedPenMatch] = Field(default_factory=list)
    urlAnatomyList: list[UrlAnatomy] = Field(default_factory=list)
    ruleHits: list[RuleHit] = Field(default_factory=list)
    supportingSignals: list[LocalizedText] = Field(default_factory=list)
    recommendedActions: list[LocalizedText] = Field(default_factory=list)
    mlStatus: MlClassificationStatus
    evidenceAssessment: EvidenceAssessment | None = None
    isDemoRecord: bool = False


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]
    service: str
    version: str
    ruleEngine: Literal["active"]
    mlStatus: Literal["active", "partial", "unavailable", "pending_training"]
    sqliteReady: bool
    storedHistoryCount: int
    zeroFetchPolicy: Literal["enforced"]


class HistoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    items: list[ScanResult]


class DomainIntelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domainOrUrl: str = Field(..., min_length=3, max_length=512)


DiffOp = Literal["equal", "inserted", "substituted", "missing", "reordered", "homograph"]
LookalikeMutationType = Literal[
    "character_substitution",
    "missing_character",
    "extra_character",
    "hyphen_insertion",
    "reordered_characters",
    "unicode_homograph",
    "punycode_idn",
    "brand_impersonation",
    "tld_difference",
]
RdapLookupStatus = Literal[
    "available",
    "missing_registration_date",
    "rate_limited",
    "timeout",
    "unavailable",
]


class DiffToken(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    op: DiffOp


class DomainLookalikeResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    isOfficialVerified: bool = False
    isLookalike: bool = False
    suspiciousDomain: str
    officialDomain: str | None = None
    matchedBrand: str | None = None
    punycodeDecoded: str | None = None
    hasPunycode: bool = False
    hasUnicodeHomograph: bool = False
    homographDetails: list[LocalizedText] = Field(default_factory=list)
    mutationTypes: list[LookalikeMutationType] = Field(default_factory=list)
    suspiciousTokens: list[DiffToken] = Field(default_factory=list)
    officialTokens: list[DiffToken] = Field(default_factory=list)
    similarityScore: float = Field(default=0.0, ge=0.0, le=1.0)
    explanation: LocalizedText


class RdapIntelResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: RdapLookupStatus
    createdAt: str | None = None
    lastChangedAt: str | None = None
    expiresAt: str | None = None
    ageDays: int | None = Field(default=None, ge=0)
    isNewlyRegistered: bool = False
    registrar: str | None = None
    registrySource: str | None = None
    cached: bool = False
    lastCheckedAt: str
    note: LocalizedText


class DomainIntelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    normalizedDomain: str
    asciiDomain: str
    rdap: RdapIntelResult
    lookalike: DomainLookalikeResult
    disclaimer: LocalizedText


class QrDecodedItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: str
    rawContent: str
    extractedUrls: list[str] = Field(default_factory=list)
    isPaymentUri: bool = False
    isSensitive: bool = False


class OcrScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    extractedText: str
    ocrLanguagesUsed: list[str] = Field(default_factory=list)
    ocrConfidence: float | None = Field(default=None, ge=0.0, le=100.0)
    hindiTextDetected: bool = False
    detectedUrls: list[str] = Field(default_factory=list)
    detectedUpiIds: list[str] = Field(default_factory=list)
    detectedPhonesMasked: list[str] = Field(default_factory=list)
    qrPayloads: list[QrDecodedItem] = Field(default_factory=list)
    qrDecodeStatus: Literal["decoded", "not_detected", "unreadable"] = "not_detected"
    containsPaymentQr: bool = False
    warnings: list[LocalizedText] = Field(default_factory=list)
    processingMs: float = Field(..., ge=0.0)


SandboxInspectStatus = Literal[
    "inspected",
    "blocked_ssrf",
    "invalid_url",
    "dns_error",
    "tls_error",
    "timeout",
    "oversized",
    "unsupported_content",
    "redirect_limit",
    "network_error",
]


class SandboxInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=4, max_length=2048)

    @field_validator("url")
    @classmethod
    def sanitize_url(cls, v: str) -> str:
        cleaned = CONTROL_CHARS_RE.sub("", v).strip()
        if not cleaned:
            raise ValueError("URL cannot be blank.")
        return cleaned


class SandboxRedirectHop(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step: int = Field(..., ge=1, le=10)
    url: str
    statusCode: int


class SandboxFormSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str
    action: str
    hasPasswordField: bool = False
    hasSensitiveField: bool = False
    fieldHints: list[str] = Field(default_factory=list)


class SandboxInspectResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requestedUrl: str
    finalUrl: str | None = None
    status: SandboxInspectStatus
    httpStatus: int | None = None
    contentType: str | None = None
    bytesRead: int = Field(default=0, ge=0)
    truncated: bool = False
    inspectedAt: str
    durationMs: float = Field(..., ge=0.0)
    executionPolicyNote: LocalizedText
    blockedOrFailedReason: LocalizedText | None = None
    pageTitle: str | None = None
    metaDescription: str | None = None
    visibleText: str | None = None
    redirectChain: list[SandboxRedirectHop] = Field(default_factory=list)
    forms: list[SandboxFormSummary] = Field(default_factory=list)
    formCount: int = Field(default=0, ge=0)
    scriptTagCount: int = Field(default=0, ge=0)
    iframeCount: int = Field(default=0, ge=0)
    metaRefreshPresent: bool = False
    advisoryVerdict: RiskLevel | None = None
    advisorySignals: list[RuleHit] = Field(default_factory=list)
    advisorySummary: LocalizedText | None = None


class FeaturePhoneSmsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=4, max_length=600)
    language: Language = "en"

    @field_validator("message")
    @classmethod
    def sanitize_sms_message(cls, v: str) -> str:
        cleaned = CONTROL_CHARS_RE.sub("", v)
        normalized = unicodedata.normalize("NFC", cleaned).strip()
        if len(normalized) < 4:
            raise ValueError("SMS message must be at least 4 non-whitespace characters.")
        return normalized


class FeaturePhoneSmsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    isPrototypeSimulation: bool = True
    smsSent: bool = False
    language: Language
    verdict: RiskLevel
    riskScore: int = Field(..., ge=0, le=96)
    scamCategoryKey: str
    scamCategory: LocalizedText
    smsReplyText: str = Field(..., max_length=160)
    smsCharCount: int = Field(..., ge=1, le=160)
    reason: LocalizedText
    recommendedAction: LocalizedText
    maskedPhonesDetected: list[str] = Field(default_factory=list)
    mlStatus: MlClassificationStatus
    scanResult: ScanResult


class IvrMenuOptionSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    digit: int = Field(..., ge=1, le=5)
    key: str
    title: LocalizedText
    prompt: LocalizedText


class IvrMenuResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    isPrototypeSimulation: bool = True
    voiceCallsActive: bool = False
    language: Language
    greeting: LocalizedText
    disclaimer: LocalizedText
    options: list[IvrMenuOptionSummary]


class IvrOptionDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    isPrototypeSimulation: bool = True
    voiceCallsActive: bool = False
    language: Language
    digit: int = Field(..., ge=1, le=5)
    key: str
    title: LocalizedText
    prompt: LocalizedText
    script: LocalizedText
    keyTakeaway: LocalizedText
    helplineNote: LocalizedText
    disclaimer: LocalizedText


ThreatIntelProviderName = Literal["google_safe_browsing", "virustotal"]
ThreatIntelLookupStatus = Literal[
    "consent_required",
    "not_configured",
    "flagged",
    "no_match",
    "rate_limited",
    "timeout",
    "unavailable",
]


class ThreatIntelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=4, max_length=2500)
    provider: ThreatIntelProviderName = "google_safe_browsing"
    userConsent: bool = False

    @field_validator("url")
    @classmethod
    def sanitize_url(cls, v: str) -> str:
        cleaned = CONTROL_CHARS_RE.sub("", v).strip()
        if len(cleaned) < 4:
            raise ValueError("URL must contain at least 4 characters.")
        if len(cleaned) > 2000:
            raise ValueError("URL must not exceed 2000 characters.")
        return cleaned


class ThreatIntelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: ThreatIntelProviderName
    status: ThreatIntelLookupStatus
    isExternalCallMade: bool = False
    threatMatched: bool = False
    cached: bool = False
    checkedAt: str
    note: LocalizedText
    disclaimer: LocalizedText
