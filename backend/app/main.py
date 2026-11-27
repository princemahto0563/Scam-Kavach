from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from app.api.feature_phone_routes import router as feature_phone_router
from app.api.routes import router as v1_router
from app.config import Settings, get_settings
from app.core.ml_classifier import MlEngine
from app.db.history_store import HistoryStore


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or get_settings()
    is_prod = settings.app_env.strip().lower() == "production"

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        app_instance.state.history_store = HistoryStore(settings.resolved_db_path)
        app_instance.state.ml_engine = MlEngine(settings.resolved_ml_artifacts_dir)
        yield

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "SCAM KAVACH (SW-16) Explainable Phishing Link & Scam Message Inspection API. "
            "Enforces a strict zero-fetch policy on user-submitted URLs."
        ),
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=lifespan,
    )

    cors_origin_regex = settings.cors_origin_regex.strip() or None

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_origin_regex=cors_origin_regex,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    @app.middleware("http")
    async def add_security_and_cache_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    app.include_router(v1_router)
    app.include_router(feature_phone_router)
    return app


app = create_app()
