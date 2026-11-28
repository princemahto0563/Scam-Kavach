import re
import unicodedata
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


Language = Literal["en", "hi"]
RiskLevel = Literal["SAFE", "SUSPICIOUS", "DANGEROUS"]
SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "UNKNOWN", "UNAVAILABLE"]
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


class SeverityAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: SeverityLevel
    label: LocalizedText
    explanation: LocalizedText
    guidance: LocalizedText
    rationale: LocalizedText
    scoreCaveat: LocalizedText
    overrideTriggered: bool = False
    overrideRuleIds: list[str] = Field(default_factory=list)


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
    severity: SeverityAssessment | None = None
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

    @model_validator(mode="after")
    def ensure_severity_populated(self) -> "ScanResult":
        if self.severity is None:
            from app.core.risk_severity import compute_risk_severity

            self.severity = compute_risk_severity(
                verdict=self.verdict,
                risk_score=self.riskScore,
                scam_category_key=self.scamCategoryKey,
                rule_hits=self.ruleHits,
                ml_status=self.mlStatus,
                evidence_assessment=self.evidenceAssessment,
                is_local_fallback=False,
            )
        return self


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]
    service: str
    version: str
    ruleEngine: Literal["active"]
    mlStatus: Literal["active", "partial", "unavailable", "pending_training"]
    sqliteReady: bool
    storedHistoryCount: int
    serverHistoryEnabled: bool = True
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
    severity: SeverityAssessment | None = None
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

    @model_validator(mode="after")
    def ensure_fp_severity_populated(self) -> "FeaturePhoneSmsResponse":
        if self.severity is None:
            self.severity = self.scanResult.severity
        return self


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


# ---------------------------------------------------------------------------
# Blockchain Evidence Integrity Verification Schemas (Polygon Amoy Only)
# ---------------------------------------------------------------------------
BlockchainVerificationStatus = Literal[
    "VERIFIED",
    "MISMATCH",
    "NOT_ANCHORED",
    "VERIFICATION_UNAVAILABLE",
]


class CanonicalEntityCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    urlCount: int = Field(default=0, ge=0, le=500)
    maskedPhoneCount: int = Field(default=0, ge=0, le=500)
    maskedUpiCount: int = Field(default=0, ge=0, le=500)


class CanonicalEvidenceReport(BaseModel):
    """Privacy-preserving non-PII canonical report summary used strictly off-chain to compute SHA-256."""

    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["scam-kavach.evidence-report.v1"] = "scam-kavach.evidence-report.v1"
    reportId: str = Field(..., min_length=1, max_length=120)
    scanTimestamp: str = Field(..., min_length=1, max_length=80)
    language: Language
    inputType: InputMode
    verdict: RiskLevel
    severity: SeverityLevel
    riskScore: int = Field(..., ge=0, le=96)
    scamCategoryKey: str = Field(..., min_length=1, max_length=80)
    ruleIds: list[str] = Field(default_factory=list, max_length=50)
    maskedFindingCategories: list[str] = Field(default_factory=list, max_length=50)
    urlDigests: list[str] = Field(default_factory=list, max_length=50)
    entityCounts: CanonicalEntityCounts = Field(default_factory=CanonicalEntityCounts)
    ocrUsed: bool = False
    containsPaymentQr: bool = False
    complaintDraftSha256: str = Field(..., min_length=66, max_length=66)

    @field_validator("ruleIds", "maskedFindingCategories")
    @classmethod
    def bound_canonical_slugs(cls, items: list[str]) -> list[str]:
        for item in items:
            if len(item) > 80:
                raise ValueError("Canonical tag entries must not exceed 80 characters.")
        return items

    @field_validator("urlDigests")
    @classmethod
    def validate_url_digests_format(cls, items: list[str]) -> list[str]:
        for item in items:
            if not re.match(r"^0x[a-f0-9]{64}$", item.lower()):
                raise ValueError("Each URL digest must be a 32-byte 0x hex SHA-256 string.")
        return items

    @field_validator("complaintDraftSha256")
    @classmethod
    def validate_draft_sha256_format(cls, v: str) -> str:
        if not re.match(r"^0x[a-f0-9]{64}$", v.lower()):
            raise ValueError("complaintDraftSha256 must be a valid 32-byte 0x hex SHA-256 string.")
        return v.lower()


class CanonicalDigestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report: CanonicalEvidenceReport


class CanonicalDigestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["scam-kavach.evidence-report.v1"]
    canonicalJson: str
    sha256Digest: str
    onChainPayloadBytes: int = 32
    contractCalldata: str
    privacyGuarantee: LocalizedText


class BlockchainStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    network: str
    chainId: int
    rpcConfigured: bool
    contractAddress: str | None = None
    serverSignerConfigured: bool
    anchorMode: Literal["server_signer", "wallet_only", "unconfigured"]
    verifyMode: Literal["backend_rpc", "wallet_rpc", "unconfigured"]
    explorerBaseUrl: str
    anchorCalldataSelector: str
    verifyCalldataSelector: str
    integrityDisclaimer: LocalizedText


class BlockchainAnchorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    digest: str = Field(..., min_length=66, max_length=66)
    userConsent: bool = False
    privacyAcknowledged: bool = False


class BlockchainAnchorResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal[
        "anchored",
        "already_anchored",
        "consent_required",
        "not_configured",
        "wallet_required",
        "failed",
        "unavailable",
    ]
    anchored: bool = False
    digest: str
    network: str
    chainId: int
    contractAddress: str | None = None
    txHash: str | None = None
    explorerUrl: str | None = None
    calldata: str | None = None
    submitter: str | None = None
    anchoredAt: int | None = None
    blockNumber: int | None = None
    message: LocalizedText
    integrityDisclaimer: LocalizedText


class BlockchainVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report: CanonicalEvidenceReport | None = None
    digest: str | None = Field(default=None, min_length=66, max_length=66)
    expectedDigest: str | None = Field(default=None, min_length=66, max_length=66)
    txHash: str | None = Field(default=None, min_length=66, max_length=66)

    @field_validator("digest", "expectedDigest", "txHash")
    @classmethod
    def validate_optional_bytes32_hex(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not re.match(r"^0x[a-fA-F0-9]{64}$", v):
            raise ValueError("Value must be a valid 32-byte 0x hex string.")
        return v.lower()


class BlockchainVerifyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: BlockchainVerificationStatus
    verified: bool = False
    recomputedDigest: str
    expectedDigest: str | None = None
    network: str
    chainId: int
    contractAddress: str | None = None
    txHash: str | None = None
    explorerUrl: str | None = None
    submitter: str | None = None
    anchoredAt: int | None = None
    blockNumber: int | None = None
    headline: LocalizedText
    explanation: LocalizedText
    integrityDisclaimer: LocalizedText


PrivacyMode = Literal["masked", "unmasked"]
ZERO_BYTES32_HEX = "0x" + ("0" * 64)


class CanonicalEvidenceSnapshotV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["scam-kavach.evidence-report.v2"] = "scam-kavach.evidence-report.v2"
    reportId: str = Field(..., min_length=1, max_length=120)
    scanTimestamp: str = Field(..., min_length=1, max_length=80)
    language: Language
    inputType: InputMode
    verdict: RiskLevel
    severity: SeverityLevel
    riskScore: int = Field(..., ge=0, le=96)
    scamCategoryKey: str = Field(..., min_length=1, max_length=80)
    privacyMode: PrivacyMode = "masked"
    submittedText: str = Field(default="", max_length=4000, repr=False)
    urls: list[str] = Field(default_factory=list, max_length=50, repr=False)
    phoneNumbers: list[str] = Field(default_factory=list, max_length=50, repr=False)
    upiIds: list[str] = Field(default_factory=list, max_length=50, repr=False)
    ruleIds: list[str] = Field(default_factory=list, max_length=50)
    ruleHitsSummary: list[str] = Field(default_factory=list, max_length=50)
    annotationCategories: list[str] = Field(default_factory=list, max_length=50)
    findingPhrases: list[str] = Field(default_factory=list, max_length=50, repr=False)
    entityCounts: CanonicalEntityCounts = Field(default_factory=CanonicalEntityCounts)
    ocrUsed: bool = False
    ocrText: str = Field(default="", max_length=5000, repr=False)
    containsPaymentQr: bool = False
    qrPayloads: list[str] = Field(default_factory=list, max_length=25, repr=False)
    complaintDraft: str = Field(default="", max_length=8000, repr=False)

    @field_validator(
        "reportId",
        "scanTimestamp",
        "scamCategoryKey",
        "submittedText",
        "ocrText",
        "complaintDraft",
    )
    @classmethod
    def normalize_v2_strings(cls, v: str) -> str:
        cleaned = CONTROL_CHARS_RE.sub("", v)
        return unicodedata.normalize("NFC", cleaned)


class RedactedCanonicalEnvelopeV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["scam-kavach.evidence-report.v2"] = "scam-kavach.evidence-report.v2"
    bundleNonce: str = Field(..., min_length=66, max_length=66)
    metaCommitment: str = Field(..., min_length=66, max_length=66)
    urlsCommitment: str = Field(..., min_length=66, max_length=66)
    findingsCommitment: str = Field(..., min_length=66, max_length=66)
    entitiesCommitment: str = Field(..., min_length=66, max_length=66)
    draftCommitment: str = Field(..., min_length=66, max_length=66)

    @field_validator(
        "bundleNonce",
        "metaCommitment",
        "urlsCommitment",
        "findingsCommitment",
        "entitiesCommitment",
        "draftCommitment",
    )
    @classmethod
    def validate_nonzero_bytes32(cls, v: str) -> str:
        if not re.match(r"^0x[a-fA-F0-9]{64}$", v) or v.lower() == ZERO_BYTES32_HEX:
            raise ValueError("Commitment value must be a valid non-zero 32-byte 0x hex string.")
        return v.lower()


class V2EphemeralSecrets(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundleNonce: str = Field(..., min_length=66, max_length=66, repr=False)
    commitmentKey: str = Field(..., min_length=66, max_length=66, repr=False)

    @field_validator("bundleNonce", "commitmentKey")
    @classmethod
    def validate_nonzero_secret_hex(cls, v: str) -> str:
        if not re.match(r"^0x[a-fA-F0-9]{64}$", v) or v.lower() == ZERO_BYTES32_HEX:
            raise ValueError("Secret hex must be a valid non-zero 32-byte 0x hex string.")
        return v.lower()


class CanonicalV2CommitmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    snapshot: CanonicalEvidenceSnapshotV2
    bundleNonce: str | None = Field(default=None, min_length=66, max_length=66, repr=False)
    commitmentKey: str | None = Field(default=None, min_length=66, max_length=66, repr=False)

    @field_validator("bundleNonce", "commitmentKey")
    @classmethod
    def validate_optional_nonzero_secret(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not re.match(r"^0x[a-fA-F0-9]{64}$", v) or v.lower() == ZERO_BYTES32_HEX:
            raise ValueError("Commitment secret/nonce must be a non-zero 32-byte 0x hex string.")
        return v.lower()

    @model_validator(mode="after")
    def validate_secret_pair(self) -> "CanonicalV2CommitmentRequest":
        if (self.bundleNonce is None) != (self.commitmentKey is None):
            raise ValueError("Provide both bundleNonce and commitmentKey together, or omit both to generate CSRNG secrets.")
        return self


class CanonicalV2CommitmentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["scam-kavach.evidence-report.v2"] = "scam-kavach.evidence-report.v2"
    redactedCanonicalJson: str
    redactedEnvelope: RedactedCanonicalEnvelopeV2
    anchorDigest: str
    onChainPayloadBytes: int
    contractCalldata: str
    ephemeralSecrets: V2EphemeralSecrets | None = Field(default=None, repr=False)
    privacyGuarantee: LocalizedText
