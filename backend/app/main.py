import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    agent,
    alerts,
    auth,
    behavior,
    dashboard,
    demo,
    enforcement,
    events,
    files,
    health,
    google_drive_activity,
    graph_webhooks,
    incidents,
    investigation,
    privacy,
    relationships,
    risk,
    system,
    users,
    webhooks,
)
from app.core.config import settings
from app.database.mongodb import close_mongo_connection, connect_to_mongo, get_database

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    import asyncio
    await connect_to_mongo()
    db = get_database()
    if db is not None:
        try:
            from app.metadata.vector import vector_service
            await vector_service.hydrate_from_mongodb(db)
        except Exception as exc:
            logger.warning("Could not hydrate vectors on startup: %s", exc)
        try:
            from app.services.onedrive import onedrive_service
            await onedrive_service.hydrate_from_mongodb(db)
        except Exception as exc:
            logger.warning("Could not hydrate OneDrive OAuth state on startup: %s", exc)
    scheduler_stop = asyncio.Event()
    scheduler_task = None
    graph_delta_task = None
    google_drive_activity_task = None
    drive_folder_task = None
    graph_webhook_task = None
    memory_task = None
    if settings.APP_ENV != "test":
        from app.services.memory_monitor import periodic_memory_monitor
        memory_task = asyncio.create_task(periodic_memory_monitor(scheduler_stop))
        from app.privacy.presidio_analyzer import get_privacy_engine_status
        from app.services.graph_delta_sync import periodic_graph_delta_scheduler
        from app.services.offline_analysis import periodic_offline_scheduler
        pii_status = await asyncio.to_thread(get_privacy_engine_status, True)
        logger.info(
            "Startup PII engine readiness: active=%s status=%s presidio=%s spacy=%s model=%s reason=%s",
            pii_status.get("active"),
            pii_status.get("status"),
            pii_status.get("presidio_installed"),
            pii_status.get("spacy_installed"),
            pii_status.get("spacy_model_installed"),
            pii_status.get("fallback_reason"),
        )
        scheduler_task = asyncio.create_task(
            periodic_offline_scheduler(interval_seconds=1800, stop_event=scheduler_stop)
        )
        if settings.GOOGLE_DRIVE_FOLDER_MONITOR_ENABLED:
            from app.services.drive_snapshot_monitor import periodic_drive_snapshot
            drive_folder_task = asyncio.create_task(periodic_drive_snapshot(
                scheduler_stop, settings.GOOGLE_DRIVE_FOLDER_MONITOR_INTERVAL_SECONDS,
            ))
        if settings.GRAPH_DELTA_SYNC_ENABLED:
            graph_delta_task = asyncio.create_task(
                periodic_graph_delta_scheduler(
                    interval_seconds=settings.GRAPH_DELTA_SYNC_INTERVAL_SECONDS,
                    stop_event=scheduler_stop,
                )
            )
        if settings.GRAPH_WEBHOOK_ENABLED:
            from app.services.graph_webhooks import periodic_graph_webhooks
            graph_webhook_task = asyncio.create_task(periodic_graph_webhooks(scheduler_stop))
        if settings.GOOGLE_DRIVE_ACTIVITY_ENABLED:
            from app.services.google_drive_collector import periodic_google_drive_scheduler
            google_drive_activity_task = asyncio.create_task(
                periodic_google_drive_scheduler(
                    interval_seconds=settings.GOOGLE_DRIVE_ACTIVITY_INTERVAL_SECONDS,
                    stop_event=scheduler_stop,
                )
            )
    logger.info("API startup complete for environment '%s'", settings.APP_ENV)
    yield
    scheduler_stop.set()
    if memory_task is not None:
        await memory_task
    if graph_webhook_task is not None:
        try:
            await asyncio.wait_for(graph_webhook_task, timeout=10.0)
        except asyncio.TimeoutError:
            graph_webhook_task.cancel()
            try:
                await graph_webhook_task
            except asyncio.CancelledError:
                pass
    if drive_folder_task is not None:
        try:
            await asyncio.wait_for(drive_folder_task, timeout=10.0)
        except asyncio.TimeoutError:
            drive_folder_task.cancel()
            try:
                await drive_folder_task
            except asyncio.CancelledError:
                pass
    if graph_delta_task is not None:
        try:
            await asyncio.wait_for(graph_delta_task, timeout=10.0)
        except asyncio.TimeoutError:
            logger.warning("Graph delta collector did not finish within drain window; cancelling.")
            graph_delta_task.cancel()
            try:
                await graph_delta_task
            except asyncio.CancelledError:
                pass
        except asyncio.CancelledError:
            pass
    if google_drive_activity_task is not None:
        try:
            await asyncio.wait_for(google_drive_activity_task, timeout=10.0)
        except asyncio.TimeoutError:
            logger.warning("Google Drive collector did not finish within drain window; cancelling.")
            google_drive_activity_task.cancel()
            try:
                await google_drive_activity_task
            except asyncio.CancelledError:
                pass
        except asyncio.CancelledError:
            pass
    if scheduler_task is not None:
        scheduler_task.cancel()
        try:
            await scheduler_task
        except asyncio.CancelledError:
            pass
    await close_mongo_connection()
    logger.info("API shutdown complete")


is_production = settings.APP_ENV.lower() == "production"

app = FastAPI(
    title=settings.PROJECT_NAME,
    version="2.0.0",
    docs_url=None if is_production else "/docs",
    redoc_url=None if is_production else "/redoc",
    openapi_url=None if is_production else f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan,
)

origins = [origin.strip() for origin in settings.FRONTEND_URL.split(",") if origin.strip()]
allow_all = "*" in origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=not allow_all,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Device-Token", "X-Ingestion-Key", "X-MFA-Code"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if settings.COOKIE_SECURE:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


app.include_router(health.router, tags=["health"])
app.include_router(auth.router, prefix=settings.API_V1_STR + "/auth", tags=["auth"])
app.include_router(files.router, prefix=settings.API_V1_STR, tags=["files"])
app.include_router(events.router, prefix=settings.API_V1_STR, tags=["events"])
app.include_router(users.router, prefix=settings.API_V1_STR, tags=["users"])
app.include_router(privacy.router, prefix=settings.API_V1_STR + "/privacy", tags=["privacy"])
app.include_router(behavior.router, prefix=settings.API_V1_STR + "/behavior", tags=["behavior"])
app.include_router(risk.router, prefix=settings.API_V1_STR + "/risk", tags=["risk"])
app.include_router(enforcement.router, prefix=settings.API_V1_STR + "/enforcement", tags=["enforcement"])
app.include_router(alerts.router, prefix=settings.API_V1_STR + "/alerts", tags=["alerts"])
app.include_router(incidents.router, prefix=settings.API_V1_STR + "/incidents", tags=["incidents"])
app.include_router(agent.router, prefix=settings.API_V1_STR + "/agent", tags=["agent"])
app.include_router(dashboard.router, prefix=settings.API_V1_STR, tags=["dashboard"])
app.include_router(demo.router, prefix=settings.API_V1_STR + "/demo", tags=["demo"])
app.include_router(investigation.router, prefix=settings.API_V1_STR, tags=["investigation"])
app.include_router(relationships.router, prefix=settings.API_V1_STR, tags=["relationships"])
app.include_router(system.router, prefix=settings.API_V1_STR, tags=["system"])
app.include_router(webhooks.router, prefix=settings.API_V1_STR + "/webhooks", tags=["webhooks"])
app.include_router(graph_webhooks.router, prefix=settings.API_V1_STR + "/graph", tags=["graph"])
app.include_router(google_drive_activity.router, prefix=settings.API_V1_STR + "/google-drive", tags=["google-drive-activity"])
from app.api import provider_identities
app.include_router(provider_identities.router, prefix=settings.API_V1_STR + "/provider-identities", tags=["provider-identities"])


@app.head("/", include_in_schema=False)
async def root_head():
    return Response(status_code=200)


@app.get("/")
async def root():
    payload = {"message": f"Welcome to {settings.PROJECT_NAME}", "version": "2.0.0"}
    commit = (os.getenv("RENDER_GIT_COMMIT") or os.getenv("GIT_COMMIT") or "").strip()
    if commit:
        payload["commit"] = commit
    return payload
