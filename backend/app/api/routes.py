import asyncio
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from app.config import Settings, get_settings
from app.core.domain_intel import DomainValidationError, RdapRateLimiter, run_domain_intelligence
from app.core.ml_classifier import MlEngine
from app.core.ocr_scanner import MAX_UPLOAD_BYTES, OcrUploadError, process_screenshot_in_memory
from app.core.pipeline import run_analysis_pipeline
from app.core.reputation import query_optional_threat_intel
from app.core.sandbox_inspector import run_sandbox_inspection
from app.db.history_store import HistoryStorageError, HistoryStore
from app.schemas.scan import (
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

ocr_rate_limiter = RdapRateLimiter(max_requests=15, window_seconds=60)
sandbox_rate_limiter = RdapRateLimiter(max_requests=10, window_seconds=60)

router = APIRouter(prefix="/api/v1", tags=["scam-kavach"])


def get_history_store(request: Request) -> HistoryStore:
    return request.app.state.history_store


def get_ml_engine(request: Request) -> MlEngine:
    return request.app.state.ml_engine


@router.get("/health", response_model=HealthResponse)
def health_check(
    settings: Settings = Depends(get_settings),
    store: HistoryStore = Depends(get_history_store),
    ml_engine: MlEngine = Depends(get_ml_engine),
) -> HealthResponse:
    sqlite_ready, history_count = store.check_health()
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        ruleEngine="active",
        mlStatus=ml_engine.health_status,  # type: ignore[arg-type]
        sqliteReady=sqlite_ready,
        storedHistoryCount=history_count,
        zeroFetchPolicy="enforced",
    )


@router.post("/analyze", response_model=ScanResult)
def analyze_message(
    payload: ScanRequest,
    store: HistoryStore = Depends(get_history_store),
    ml_engine: MlEngine = Depends(get_ml_engine),
) -> ScanResult:
    try:
        result = run_analysis_pipeline(payload, ml_engine=ml_engine)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Analysis could not complete safely; never treat unverified content as safe.",
        ) from exc

    if payload.saveToHistory:
        try:
            store.save_scan(result)
        except HistoryStorageError as exc:
            raise HTTPException(
                status_code=503,
                detail="Scan history database is temporarily unavailable; check could not be saved. Never treat unverified or failed checks as safe.",
            ) from exc
    return result


@router.get("/history", response_model=HistoryResponse)
def list_history(
    verdict: RiskLevel | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    store: HistoryStore = Depends(get_history_store),
) -> HistoryResponse:
    try:
        items = store.list_scans(verdict=verdict, limit=limit)
    except HistoryStorageError as exc:
        raise HTTPException(
            status_code=503,
            detail="Scan history database is temporarily unavailable. Verify messages manually and never assume unverified links are safe.",
        ) from exc
    return HistoryResponse(total=len(items), items=items)


@router.delete("/history")
def clear_history(store: HistoryStore = Depends(get_history_store)) -> dict[str, int]:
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
    client_key = request.client.host if request.client else "local"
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
    client_key = request.client.host if request.client else "local"
    if not ocr_rate_limiter.allow(client_key):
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
    client_key = request.client.host if request.client else "local"
    if not sandbox_rate_limiter.allow(client_key):
        raise HTTPException(
            status_code=429,
            detail="Too many static sandbox inspections in a short window. Please wait a minute and retry.",
        )

    return await run_sandbox_inspection(raw_url=payload.url)


@router.post("/threat-intel", response_model=ThreatIntelResponse)
async def check_optional_threat_intel(
    payload: ThreatIntelRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ThreatIntelResponse:
    """
    Strictly opt-in external threat intelligence adapter (Google Safe Browsing / VirusTotal).
    Requires explicit userConsent=True and server-side API credentials; never called automatically.
    """
    client_key = request.client.host if request.client else "local"
    return await query_optional_threat_intel(
        raw_url=payload.url,
        provider_name=payload.provider,
        user_consent=payload.userConsent,
        settings=settings,
        client_key=client_key,
    )
