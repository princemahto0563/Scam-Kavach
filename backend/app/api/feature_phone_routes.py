from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from app.core.domain_intel import RdapRateLimiter
from app.core.security import resolve_rate_limit_client_key
from app.core.feature_phone import (
    analyze_feature_phone_sms,
    get_ivr_menu,
    get_ivr_option_detail,
)
from app.core.ml_classifier import MlEngine
from app.schemas.scan import (
    FeaturePhoneSmsRequest,
    FeaturePhoneSmsResponse,
    IvrMenuResponse,
    IvrOptionDetailResponse,
    Language,
)


feature_phone_rate_limiter = RdapRateLimiter(max_requests=30, window_seconds=60)

router = APIRouter(prefix="/api/v1/feature-phone", tags=["feature-phone-prototype"])


def get_ml_engine(request: Request) -> MlEngine:
    return request.app.state.ml_engine


@router.post("/analyze-sms", response_model=FeaturePhoneSmsResponse)
def analyze_keypad_phone_sms(
    payload: FeaturePhoneSmsRequest,
    request: Request,
    ml_engine: MlEngine = Depends(get_ml_engine),
) -> FeaturePhoneSmsResponse:
    """
    Prototype endpoint simulating SMS scam verification for basic keypad phones.
    Reuses the authoritative Rule + ML pipeline cleanly without storing raw messages or sending SMS.
    """
    client_key = resolve_rate_limit_client_key(request.client.host if request.client else None)
    limiter = getattr(request.app.state, "feature_phone_rate_limiter", feature_phone_rate_limiter)
    if not limiter.allow(client_key):
        raise HTTPException(
            status_code=429,
            detail="Too many SMS checks in a short window. Please wait a minute and retry.",
        )

    try:
        return analyze_feature_phone_sms(
            message=payload.message,
            language=payload.language,
            ml_engine=ml_engine,
        )
    except Exception as exc:
        # Never return a Safe verdict if analysis fails
        raise HTTPException(
            status_code=500,
            detail="SMS analysis could not complete safely; do not treat unverified messages as safe.",
        ) from exc


@router.get("/ivr/menu", response_model=IvrMenuResponse)
def fetch_ivr_awareness_menu(
    language: Language = Query(default="en"),
) -> IvrMenuResponse:
    """Return structured bilingual IVR awareness menu options (1-5) for prototype simulation only."""
    return get_ivr_menu(language=language)


@router.get("/ivr/option/{digit}", response_model=IvrOptionDetailResponse)
def fetch_ivr_awareness_option(
    digit: int,
    language: Language = Query(default="en"),
) -> IvrOptionDetailResponse:
    """Return bilingual IVR awareness script for a selected keypad digit (1-5)."""
    detail = get_ivr_option_detail(digit=digit, language=language)
    if detail is None:
        raise HTTPException(
            status_code=404,
            detail="Invalid IVR option. Choose a keypad digit between 1 and 5.",
        )
    return detail
