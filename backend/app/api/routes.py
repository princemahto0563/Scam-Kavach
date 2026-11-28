import asyncio
import hmac
from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from app.config import Settings, get_settings
from app.core.domain_intel import DomainValidationError, RdapRateLimiter, run_domain_intelligence
from app.core.security import resolve_rate_limit_client_key, sanitize_scan_result_for_history
from app.core.blockchain_evidence import (
    BYTES32_HEX_RE,
    PrivacyViolationError,
    anchor_digest_on_chain,
    compute_canonical_digest_response,
    compute_v2_commitment_response,
    get_blockchain_status,
    verify_digest_on_chain,
)
from app.core.ml_classifier import MlEngine
from app.core.ocr_scanner import MAX_UPLOAD_BYTES, OcrUploadError, process_screenshot_in_memory
from app.core.pipeline import run_analysis_pipeline
from app.core.reputation import query_optional_threat_intel
from app.core.sandbox_inspector import run_sandbox_inspection
from app.db.history_store import HistoryStorageError, HistoryStore
from app.schemas.scan import (
    BlockchainAnchorRequest,
    BlockchainAnchorResponse,
    BlockchainStatusResponse,
    BlockchainVerifyRequest,
    BlockchainVerifyResponse,
    CanonicalDigestRequest,
    CanonicalDigestResponse,
    CanonicalV2CommitmentRequest,
    CanonicalV2CommitmentResponse,
    DomainIntelRequest,
    DomainIntelResponse,
    HealthResponse,
    HistoryResponse,
    Language,
    OcrScanResponse,
    RiskLevel,
    SandboxInspectRequest,
    SandboxInspectResponse,
    ScanRequest,
    ScanResult,
    ThreatIntelRequest,
    ThreatIntelResponse,
)

analyze_rate_limiter = RdapRateLimiter(max_requests=45, window_seconds=60, max_keys=2048)
history_read_rate_limiter = RdapRateLimiter(max_requests=60, window_seconds=60, max_keys=2048)
history_delete_rate_limiter = RdapRateLimiter(max_requests=10, window_seconds=60, max_keys=1024)
ocr_rate_limiter = RdapRateLimiter(max_requests=15, window_seconds=60, max_keys=2048)
sandbox_rate_limiter = RdapRateLimiter(max_requests=10, window_seconds=60, max_keys=2048)
blockchain_rate_limiter = RdapRateLimiter(max_requests=25, window_seconds=60, max_keys=2048)

router = APIRouter(prefix="/api/v1", tags=["scam-kavach"])


def _resolve_settings(request: Request, dep_settings: Settings) -> Settings:
    return getattr(request.app.state, "settings", None) or dep_settings


def _get_limiter(request: Request, attr_name: str, fallback: RdapRateLimiter) -> RdapRateLimiter:
    limiter = getattr(request.app.state, attr_name, None)
    return limiter if isinstance(limiter, RdapRateLimiter) else fallback


def _get_client_key(request: Request) -> str:
    return resolve_rate_limit_client_key(request.client.host if request.client else None)


def get_history_store(request: Request) -> HistoryStore:
    return request.app.state.history_store


def get_ml_engine(request: Request) -> MlEngine:
    return request.app.state.ml_engine


def _is_production(settings: Settings) -> bool:
    return settings.app_env.strip().lower() == "production"


@router.get("/health", response_model=HealthResponse)
def health_check(
    request: Request,
    dep_settings: Settings = Depends(get_settings),
    store: HistoryStore = Depends(get_history_store),
    ml_engine: MlEngine = Depends(get_ml_engine),
) -> HealthResponse:
    settings = _resolve_settings(request, dep_settings)
    is_prod = _is_production(settings)
    sqlite_ready, history_count = store.check_health()
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        ruleEngine="active",
        mlStatus=ml_engine.health_status,  # type: ignore[arg-type]
        sqliteReady=sqlite_ready,
        storedHistoryCount=0 if is_prod else history_count,
        serverHistoryEnabled=not is_prod,
        zeroFetchPolicy="enforced",
    )


@router.post("/analyze", response_model=ScanResult)
def analyze_message(
    payload: ScanRequest,
    request: Request,
    dep_settings: Settings = Depends(get_settings),
    store: HistoryStore = Depends(get_history_store),
    ml_engine: MlEngine = Depends(get_ml_engine),
) -> ScanResult:
    if not _get_limiter(request, "analyze_rate_limiter", analyze_rate_limiter).allow(_get_client_key(request)):
        raise HTTPException(
            status_code=429,
            detail="Too many analysis requests in a short window. Please wait a minute and retry.",
        )

    settings = _resolve_settings(request, dep_settings)

    try:
        result = run_analysis_pipeline(payload, ml_engine=ml_engine)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Analysis could not complete safely; never treat unverified content as safe.",
        ) from exc

    # Public production deployments never persist visitor scans into shared SQLite history.
    if payload.saveToHistory and not _is_production(settings):
        try:
            store.save_scan(sanitize_scan_result_for_history(result))
        except HistoryStorageError as exc:
            raise HTTPException(
                status_code=503,
                detail="Scan history database is temporarily unavailable; check could not be saved. Never treat unverified or failed checks as safe.",
            ) from exc
    return result


@router.get("/history", response_model=HistoryResponse)
def list_history(
    request: Request,
    verdict: RiskLevel | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    dep_settings: Settings = Depends(get_settings),
    store: HistoryStore = Depends(get_history_store),
) -> HistoryResponse:
    if not _get_limiter(request, "history_read_rate_limiter", history_read_rate_limiter).allow(_get_client_key(request)):
        raise HTTPException(
            status_code=429,
            detail="Too many history requests in a short window. Please wait a minute and retry.",
        )

    settings = _resolve_settings(request, dep_settings)
    if _is_production(settings):
        raise HTTPException(
            status_code=403,
            detail=(
                "Shared server scan history is disabled in public production mode to protect visitor privacy. "
                "Personal scan history stays locally in your browser."
            ),
        )

    try:
        items = store.list_scans(verdict=verdict, limit=limit)
    except HistoryStorageError as exc:
        raise HTTPException(
            status_code=503,
            detail="Scan history database is temporarily unavailable. Verify messages manually and never assume unverified links are safe.",
        ) from exc
    return HistoryResponse(total=len(items), items=items)


@router.delete("/history")
def clear_history(
    request: Request,
    x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
    dep_settings: Settings = Depends(get_settings),
    store: HistoryStore = Depends(get_history_store),
) -> dict[str, int]:
    if not _get_limiter(request, "history_delete_rate_limiter", history_delete_rate_limiter).allow(_get_client_key(request)):
        raise HTTPException(
            status_code=429,
            detail="Too many history deletion attempts in a short window. Please wait a minute.",
        )

    settings = _resolve_settings(request, dep_settings)
    if settings.app_env.strip().lower() == "production":
        configured_token = (settings.admin_history_token or "").strip()
        if (
            len(configured_token) < 24
            or not x_admin_token
            or not hmac.compare_digest(x_admin_token.strip(), configured_token)
        ):
            raise HTTPException(
                status_code=403,
                detail="Clearing shared demo scan history is disabled in production deployments without valid administrative authorization.",
            )

    try:
        deleted = store.clear_scans()
    except HistoryStorageError as exc:
        raise HTTPException(
            status_code=503,
            detail="Scan history database is temporarily unavailable; history could not be cleared.",
        ) from exc
    return {"deleted": deleted}


@router.post("/domain-intel", response_model=DomainIntelResponse)
async def inspect_domain_intel(
    payload: DomainIntelRequest,
    request: Request,
    store: HistoryStore = Depends(get_history_store),
) -> DomainIntelResponse:
    client_key = _get_client_key(request)
    try:
        return await run_domain_intelligence(
            raw_input=payload.domainOrUrl,
            store=store,
            client_key=client_key,
        )
    except DomainValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/ocr/scan", response_model=OcrScanResponse)
async def scan_screenshot_ocr(
    request: Request,
    file: UploadFile = File(...),
    language: Language = Form(default="en"),
    ocrLangs: str = Form(default="eng+hin"),
) -> OcrScanResponse:
    del language  # OCR warning responses already provide complete EN + HI translations
    client_key = _get_client_key(request)
    if not _get_limiter(request, "ocr_rate_limiter", ocr_rate_limiter).allow(client_key):
        raise HTTPException(
            status_code=429,
            detail="Too many screenshot scans in a short window. Please wait a minute and retry.",
        )

    try:
        # Read strictly up to 5 MB + 1 byte so oversized payloads abort early in RAM
        raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    finally:
        await file.close()

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Image exceeds the strict 5 MB maximum upload limit.",
        )

    try:
        return await asyncio.to_thread(
            process_screenshot_in_memory,
            raw_bytes,
            file.content_type,
            ocrLangs,
        )
    except OcrUploadError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.post("/sandbox/inspect", response_model=SandboxInspectResponse)
async def inspect_static_sandbox_page(
    payload: SandboxInspectRequest,
    request: Request,
) -> SandboxInspectResponse:
    """
    Opt-in, zero-execution, SSRF-hardened static HTML inspector.
    Never executes scripts, never opens a browser, never persists inspected pages.
    """
    client_key = _get_client_key(request)
    if not _get_limiter(request, "sandbox_rate_limiter", sandbox_rate_limiter).allow(client_key):
        raise HTTPException(
            status_code=429,
            detail="Too many static sandbox inspections in a short window. Please wait a minute and retry.",
        )

    return await run_sandbox_inspection(raw_url=payload.url)


@router.post("/threat-intel", response_model=ThreatIntelResponse)
async def check_optional_threat_intel(
    payload: ThreatIntelRequest,
    request: Request,
    dep_settings: Settings = Depends(get_settings),
) -> ThreatIntelResponse:
    """
    Strictly opt-in external threat intelligence adapter (Google Safe Browsing / VirusTotal).
    Requires explicit userConsent=True and server-side API credentials; never called automatically.
    """
    settings = _resolve_settings(request, dep_settings)
    client_key = _get_client_key(request)
    return await query_optional_threat_intel(
        raw_url=payload.url,
        provider_name=payload.provider,
        user_consent=payload.userConsent,
        settings=settings,
        client_key=client_key,
    )


@router.get("/blockchain/status", response_model=BlockchainStatusResponse)
def blockchain_status(
    request: Request,
    dep_settings: Settings = Depends(get_settings),
) -> BlockchainStatusResponse:
    """Return safe Polygon Amoy configuration availability (never exposes private keys or raw RPC secrets)."""
    return get_blockchain_status(_resolve_settings(request, dep_settings))


@router.post("/blockchain/canonical-digest", response_model=CanonicalDigestResponse)
def compute_report_canonical_digest(
    payload: CanonicalDigestRequest,
    request: Request,
) -> CanonicalDigestResponse:
    """Build deterministic canonical JSON and SHA-256 digest strictly without raw PII or secret values."""
    client_key = _get_client_key(request)
    if not _get_limiter(request, "blockchain_rate_limiter", blockchain_rate_limiter).allow(client_key):
        raise HTTPException(
            status_code=429,
            detail="Too many blockchain digest requests in a short window. Please wait a minute.",
        )
    try:
        return compute_canonical_digest_response(payload.report)
    except PrivacyViolationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/blockchain/anchor", response_model=BlockchainAnchorResponse)
async def anchor_report_digest(
    payload: BlockchainAnchorRequest,
    request: Request,
    dep_settings: Settings = Depends(get_settings),
) -> BlockchainAnchorResponse:
    """
    Submit ONLY the 32-byte SHA-256 digest to Polygon Amoy when server-side signer is configured
    and explicit user consent + privacy acknowledgement are both True.
    """
    settings = _resolve_settings(request, dep_settings)
    client_key = _get_client_key(request)
    if not _get_limiter(request, "blockchain_rate_limiter", blockchain_rate_limiter).allow(client_key):
        raise HTTPException(
            status_code=429,
            detail="Too many blockchain anchor attempts in a short window. Please wait a minute.",
        )
    if not BYTES32_HEX_RE.match(payload.digest.lower()):
        raise HTTPException(
            status_code=422,
            detail="Digest must be a valid 32-byte 0x-prefixed hex SHA-256 hash.",
        )
    if not payload.userConsent or not payload.privacyAcknowledged:
        raise HTTPException(
            status_code=400,
            detail="Explicit user consent and privacy confirmation are required before anchoring on-chain.",
        )
    return await anchor_digest_on_chain(
        digest_hex=payload.digest,
        user_consent=payload.userConsent,
        privacy_acknowledged=payload.privacyAcknowledged,
        settings=settings,
    )


@router.post("/blockchain/verify", response_model=BlockchainVerifyResponse)
async def verify_report_digest(
    payload: BlockchainVerifyRequest,
    request: Request,
    dep_settings: Settings = Depends(get_settings),
) -> BlockchainVerifyResponse:
    """
    Recompute the report digest (or use provided validated digest) and verify against Polygon Amoy registry.
    """
    settings = _resolve_settings(request, dep_settings)
    client_key = _get_client_key(request)
    if not _get_limiter(request, "blockchain_rate_limiter", blockchain_rate_limiter).allow(client_key):
        raise HTTPException(
            status_code=429,
            detail="Too many blockchain verification requests in a short window. Please wait a minute.",
        )

    recomputed = payload.digest
    if payload.report is not None:
        try:
            computed = compute_canonical_digest_response(payload.report)
            recomputed = computed.sha256Digest
        except PrivacyViolationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    if not recomputed or not BYTES32_HEX_RE.match(recomputed.lower()):
        raise HTTPException(
            status_code=422,
            detail="Provide either a valid canonical report or a valid 32-byte SHA-256 digest.",
        )

    return await verify_digest_on_chain(
        recomputed_digest=recomputed,
        expected_digest=payload.expectedDigest,
        tx_hash=payload.txHash,
        settings=settings,
    )


@router.post("/blockchain/canonical-digest-v2", response_model=CanonicalV2CommitmentResponse)
async def canonical_blockchain_digest_v2(
    payload: CanonicalV2CommitmentRequest,
    request: Request,
    response: Response,
    dep_settings: Settings = Depends(get_settings),
) -> CanonicalV2CommitmentResponse:
    settings = _resolve_settings(request, dep_settings)
    client_ip = _get_client_key(request)
    if not _get_limiter(request, "blockchain_rate_limiter", blockchain_rate_limiter).allow(client_ip):
        raise HTTPException(
            status_code=429,
            detail="Blockchain request rate limit exceeded. Please try again shortly.",
        )

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    is_prod = settings.app_env.strip().lower() == "production"
    if is_prod and (payload.bundleNonce is None or payload.commitmentKey is None):
        raise HTTPException(
            status_code=400,
            detail="Server-side secret generation is disabled in production; compute CSRNG secrets locally in your browser.",
        )
    try:
        return compute_v2_commitment_response(
            payload,
            allow_server_secret_generation=not is_prod,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
