import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, Response
from fastapi.responses import JSONResponse

from app.database.mongodb import ping_database
from app.privacy.ocr import get_ocr_status
from app.privacy.presidio_analyzer import get_privacy_engine_status

router = APIRouter()

APP_VERSION = "2.0.0"


@router.head("/health", include_in_schema=False)
async def health_check_head():
    """Lightweight HEAD probe for load balancers and platform health checks."""
    database_ok = await ping_database()
    return Response(status_code=200 if database_ok else 503)


@router.get("/health")
async def health_check():
    """Public liveness/readiness probe.

    Returns no configuration, credentials, file paths or exception text. The
    PII status is derived from a real engine probe, never from package presence
    alone, so a client cannot mistake an uninitialised engine for an available
    one.
    """
    database_ok = await ping_database()
    pii_status = await asyncio.to_thread(get_privacy_engine_status, True)
    ocr_status = await asyncio.to_thread(get_ocr_status)
    body = {
        "status": "ok" if database_ok else "unhealthy",
        "database": "connected" if database_ok else "disconnected",
        "version": APP_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "privacy": {
            "engine": pii_status.get("active") or "unavailable",
            "status": pii_status.get("status"),
            "available": bool(pii_status.get("available")),
            "configured": pii_status.get("configured"),
            # Dependency-presence flags help distinguish a missing install from a
            # runtime model-load failure without exposing paths or exception text.
            "presidio_installed": bool(pii_status.get("presidio_installed")),
            "spacy_installed": bool(pii_status.get("spacy_installed")),
            "spacy_model_installed": bool(pii_status.get("spacy_model_installed")),
            "fallback_reason_type": (
                str(pii_status.get("fallback_reason")).split(":", 1)[0]
                if pii_status.get("fallback_reason")
                else None
            ),
        },
        "ocr": {
            "engine": ocr_status.get("engine", "tesseract"),
            "available": bool(ocr_status.get("available")),
        },
    }
    if not database_ok:
        return JSONResponse(status_code=503, content=body)
    return body
