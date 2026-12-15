"""Offline cloud content analysis pipeline.

Implements Phase 1 of the Base Research Paper:
"SaaS API Monitoring for Data Leakage and Access Anomalies: A Privacy-Aware
and Adaptive Behavioral Analytics Framework for Enterprise Cloud Systems."

Performs authorized offline content inspection on cloud documents (.txt, .docx, .xlsx,
.pdf, and images via OCR), detects PII and assigns sensitivity scores using Presidio,
tracks analysis lifecycle (PENDING -> COMPLETED / FAILED), enforces incremental
skipping of unchanged files, and indexes derived metadata in the vector database.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
from pathlib import Path
import re
from typing import Any, Dict, List, Optional
import uuid

from app.core.config import settings
from app.core.memory import release_temporary_memory
from app.database.mongodb import get_database
from app.metadata.vector import build_metadata_vector_text, vector_service
from app.privacy.extractors import ContentExtractionError, extract_file_content
from app.privacy.schemas import PrivacyAnalysisRequest
from app.privacy.service import analyze_text
from app.services.google_drive import drive_service
from app.services.onedrive import onedrive_service

logger = logging.getLogger(__name__)
_offline_run_lock = asyncio.Lock()
_job_start_lock = asyncio.Lock()
_job_tasks: set[asyncio.Task] = set()


def _job_is_stale(job: Dict[str, Any], now: datetime) -> bool:
    stamp = job.get("heartbeat_at") or job.get("started_at")
    if not stamp:
        return True
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return (now - stamp).total_seconds() > (120 if job.get("heartbeat_at") else 900)


async def start_offline_analysis_job(
    user_id: str,
    file_ids: Optional[List[str]] = None,
    force_reanalyze: bool = False,
) -> Dict[str, Any]:
    async with _job_start_lock:
        return await _start_offline_analysis_job(user_id, file_ids, force_reanalyze)


async def _start_offline_analysis_job(
    user_id: str, file_ids: Optional[List[str]], force_reanalyze: bool,
) -> Dict[str, Any]:
    """Start an idempotent persistent offline analysis background job in MongoDB."""
    db = get_database()
    if db is None:
        raise RuntimeError("Database connection unavailable")

    now = datetime.now(timezone.utc)
    # Idempotency check: reuse active job if one is already running
    active_job = await db.analysis_jobs.find_one({"status": "RUNNING"})
    if active_job:
        if not _job_is_stale(active_job, now):
            return {
                    "job_id": active_job.get("job_id"),
                    "status": "RUNNING",
                    "message": "Offline content analysis is already running in background.",
                    "already_running": True,
                    "processed": active_job.get("processed", 0),
                    "total": active_job.get("total", 0),
            }
        await db.analysis_jobs.update_one({"job_id": active_job["job_id"], "status": "RUNNING"},
            {"$set": {"status": "FAILED", "error": "Analysis was interrupted. Run analysis again to continue.", "completed_at": now}})

    job_id = f"job_{uuid.uuid4().hex[:12]}"
    job_doc = {
        "job_id": job_id,
        "status": "RUNNING",
        "started_at": now,
        "heartbeat_at": now,
        "completed_at": None,
        "user_id": user_id,
        "force_reanalyze": force_reanalyze,
        "file_ids": file_ids or [],
        "total": 0,
        "processed": 0,
        "skipped": 0,
        "failed": 0,
        "sensitive_count": 0,
        "high_risk_count": 0,
        "error": None,
    }
    await db.analysis_jobs.insert_one(job_doc)

    # Launch background processing task
    async def run_job_safely() -> None:
        async def heartbeat():
            while True:
                await asyncio.sleep(20)
                try:
                    await db.analysis_jobs.update_one({"job_id": job_id, "status": "RUNNING"},
                        {"$set": {"heartbeat_at": datetime.now(timezone.utc)}})
                except Exception:
                    logger.warning("Could not update analysis job heartbeat")

        heartbeat_task = asyncio.create_task(heartbeat())
        try:
            await run_offline_analysis(
                user_id=user_id,
                file_ids=file_ids,
                force_reanalyze=force_reanalyze,
                job_id=job_id,
            )
        except Exception as exc:
            logger.exception("Offline analysis job %s aborted", job_id)
            await db.analysis_jobs.update_one(
                {"job_id": job_id, "status": "RUNNING"},
                {"$set": {"status": "FAILED", "error": str(exc)[:250],
                          "completed_at": datetime.now(timezone.utc)}},
            )
        finally:
            heartbeat_task.cancel()
            try:
                await heartbeat_task
            except asyncio.CancelledError:
                pass

    task = asyncio.create_task(run_job_safely())
    _job_tasks.add(task)
    task.add_done_callback(_job_tasks.discard)

    return {
        "job_id": job_id,
        "status": "RUNNING",
        "message": "Offline content analysis initiated in background.",
        "already_running": False,
    }


async def get_analysis_job(job_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve persistent background job status and progress from MongoDB."""
    db = get_database()
    if db is None:
        return None
    doc = await db.analysis_jobs.find_one({"job_id": job_id}, {"_id": 0})
    if doc and doc.get("status") == "RUNNING" and _job_is_stale(doc, datetime.now(timezone.utc)):
        await db.analysis_jobs.update_one({"job_id": job_id, "status": "RUNNING"},
            {"$set": {"status": "FAILED", "error": "Analysis was interrupted. Run analysis again to continue."}})
        doc["status"] = "FAILED"
        doc["error"] = "Analysis was interrupted. Run analysis again to continue."
    return doc


async def _collect_file_context(db, file_doc: Dict[str, Any]) -> Dict[str, Any]:
    """Build permission topology and historical access frequency from metadata & events."""
    file_id = file_doc.get("file_id")
    hist_access = 0
    hist_download = 0
    hist_share = 0
    actors: List[str] = []
    external_recipients: List[str] = list(file_doc.get("external_recipients") or [])
    collaborators: List[Dict[str, Any]] = list(file_doc.get("collaborators") or [])
    sharing_scope = file_doc.get("sharing_scope") or "private"

    try:
        ev_cursor = db.events.find({"resource_id": file_id})
        events = await ev_cursor.to_list(length=500)
    except Exception:
        events = []

    for ev in events:
        action = str(ev.get("action") or "").upper()
        actor = str(ev.get("user_id") or "")
        if actor and actor not in actors:
            actors.append(actor)
        if action == "DOWNLOAD":
            hist_download += 1
        elif action in ("SHARE", "PERMISSION_CHANGE"):
            hist_share += 1
            meta = ev.get("metadata") or {}
            recips = meta.get("external_recipients") or meta.get("recipients") or []
            if isinstance(recips, str):
                recips = [recips]
            for r in recips:
                r_str = str(r).strip()
                if r_str and r_str not in external_recipients:
                    external_recipients.append(r_str)
                if r_str and not any(c.get("principal") == r_str for c in collaborators):
                    collaborators.append({"principal": r_str, "roles": ["reader"], "external": True})
            target_scope = str(meta.get("sharing_scope") or "").lower()
            if target_scope in ("public", "external", "domain", "shared"):
                sharing_scope = target_scope
            elif recips and sharing_scope == "private":
                sharing_scope = "external"
        else:
            hist_access += 1

    if file_doc.get("source") == "onedrive" and onedrive_service.is_configured():
        try:
            owner_email = str(file_doc.get("owner_email") or "")
            domain = owner_email.rsplit("@", 1)[-1] if "@" in owner_email else None
            perm_info = await asyncio.to_thread(
                onedrive_service.get_file_permissions,
                file_doc.get("provider_file_id") or file_id,
                domain,
            )
            if perm_info.get("collaborators"):
                collaborators = perm_info["collaborators"]
            for ext in perm_info.get("external_recipients") or []:
                if ext not in external_recipients:
                    external_recipients.append(ext)
            if perm_info.get("sharing_scope"):
                sharing_scope = perm_info["sharing_scope"]
        except Exception as exc:
            logger.debug("OneDrive permissions fetch skipped for %s: %s", file_id, exc)

    return {
        "historical_access_count": hist_access + hist_download + hist_share,
        "historical_download_count": hist_download,
        "historical_share_count": hist_share,
        "recent_actors": actors[:50],
        "sharing_scope": sharing_scope,
        "collaborators": collaborators,
        "external_recipients": external_recipients,
    }


async def run_offline_analysis(
    user_id: str,
    file_ids: Optional[List[str]] = None,
    force_reanalyze: bool = False,
    job_id: Optional[str] = None,
    only_failed: bool = False,
) -> Dict[str, Any]:
    """Execute offline content analysis across synchronized cloud files.

    Raw document bytes and extracted text are used in memory only and
    immediately cleared. Only derived findings, sensitivity metrics,
    permission topology, historical access frequency, and vector
    representations are persisted.
    """
    db = get_database()
    if db is None:
        raise RuntimeError("Database connection unavailable")

    async with _offline_run_lock:
        return await _run_offline_analysis_locked(
            db=db,
            user_id=user_id,
            file_ids=file_ids,
            force_reanalyze=force_reanalyze,
            job_id=job_id,
            only_failed=only_failed,
        )


async def retry_failed_analysis_jobs(
    user_id: str,
    background: bool = False,
) -> Dict[str, Any]:
    """Retry offline content analysis only for files currently in FAILED state."""
    db = get_database()
    if db is None:
        raise RuntimeError("Database connection unavailable")

    failed_docs = await db.files.find(
        {"analysis_status": "FAILED", "available": {"$ne": False}},
        {"file_id": 1},
    ).to_list(length=500)
    failed_ids = [d["file_id"] for d in failed_docs if d.get("file_id")]
    if not failed_ids:
        return {
            "total": 0,
            "processed": 0,
            "skipped": 0,
            "failed": 0,
            "message": "No failed offline analysis files require retry.",
        }
    if background:
        return await start_offline_analysis_job(
            user_id=user_id,
            file_ids=failed_ids,
            force_reanalyze=True,
        )
    return await run_offline_analysis(
        user_id=user_id,
        file_ids=failed_ids,
        force_reanalyze=True,
        only_failed=True,
    )


async def periodic_offline_scheduler(
    interval_seconds: int = 1800,
    stop_event: Optional[asyncio.Event] = None,
) -> None:
    """Periodically run incremental offline analysis outside request/proxy hot paths."""
    if settings.APP_ENV == "production" and stop_event is not None:
        # Let health checks and collectors settle after a restart before starting
        # another resource-intensive pass.
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=60)
            return
        except asyncio.TimeoutError:
            pass
    while stop_event is None or not stop_event.is_set():
        active = None
        try:
            db = get_database()
            if db is not None:
                active = await db.analysis_jobs.find_one({"status": "RUNNING"})
                if active and _job_is_stale(active, datetime.now(timezone.utc)):
                    # Resume incrementally after a worker restart. Completed files
                    # are retained even if the interrupted run was forced.
                    await start_offline_analysis_job(user_id=active.get("user_id") or "system-scheduler",
                        file_ids=active.get("file_ids") or None, force_reanalyze=False)
                pending_count = await db.files.count_documents(
                    {
                        "available": {"$ne": False},
                        "analysis_status": {"$in": ["PENDING", None]},
                    }
                )
                if pending_count > 0:
                    pending = await db.files.find({"available": {"$ne": False},
                        "analysis_status": {"$in": ["PENDING", None]}}, {"file_id": 1}).to_list(length=500)
                    ids = [item["file_id"] for item in pending if item.get("file_id")]
                    if ids:
                        await start_offline_analysis_job(user_id="system-scheduler", file_ids=ids)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Scheduled offline analysis pass skipped: %s", exc)

        if stop_event is not None:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=min(interval_seconds, 30) if active else interval_seconds)
            except asyncio.TimeoutError:
                continue
        else:
            await asyncio.sleep(interval_seconds)


async def _run_offline_analysis_locked(
    db,
    user_id: str,
    file_ids: Optional[List[str]] = None,
    force_reanalyze: bool = False,
    job_id: Optional[str] = None,
    only_failed: bool = False,
) -> Dict[str, Any]:
    query: Dict[str, Any] = {"available": {"$ne": False}}
    if file_ids:
        query["file_id"] = {"$in": file_ids}
    if only_failed:
        query["analysis_status"] = "FAILED"

    cursor = db.files.find(query)
    if hasattr(cursor, "batch_size"):
        cursor = cursor.batch_size(25)
    total = await db.files.count_documents(query)
    processed = 0
    skipped = 0
    failed = 0
    sensitive_count = 0
    high_risk_count = 0

    if job_id:
        await db.analysis_jobs.update_one(
            {"job_id": job_id},
            {"$set": {"total": total}},
        )

    async for file_doc in cursor:
        file_id = file_doc.get("file_id")
        filename = file_doc.get("name", "untitled")
        mime_type = file_doc.get("mime_type", "")
        modified_time = file_doc.get("modified_time")
        last_analyzed_at = file_doc.get("last_analyzed_at")
        status = file_doc.get("analysis_status")

        # Archives are containers, and their members may already be synced
        # separately. Do not download or label an unscanned archive as safe.
        if Path(filename).suffix.lower() in {".zip", ".rar", ".7z", ".tar", ".gz"}:
            await db.files.update_one({"file_id": file_id}, {"$set": {
                "analysis_status": "UNSUPPORTED", "analysis_error": "Archive contents are not scanned. Extract and sync individual files.",
                "last_analyzed_at": datetime.now(timezone.utc),
                "sensitivity_score": None, "sensitivity_tier": None,
            }})
            skipped += 1
            if job_id:
                await db.analysis_jobs.update_one({"job_id": job_id}, {"$set": {"skipped": skipped}})
            continue

        # 1. Incremental check: Skip unchanged files that are already COMPLETED
        if not force_reanalyze and status == "COMPLETED" and last_analyzed_at and modified_time:
            # Ensure both have timezone for comparison
            if last_analyzed_at.tzinfo is None:
                last_analyzed_at = last_analyzed_at.replace(tzinfo=timezone.utc)
            if modified_time.tzinfo is None:
                modified_time = modified_time.replace(tzinfo=timezone.utc)

            if last_analyzed_at >= modified_time:
                # File has not changed since last analysis; ensure vector indexed
                if not file_doc.get("vector_indexed"):
                    try:
                        await asyncio.to_thread(vector_service.index_file, file_id, file_doc)
                    except Exception:
                        logger.exception("Vector refresh failed for unchanged file %s", file_id)
                skipped += 1
                if (file_doc.get("sensitivity_score") or 0) >= 60:
                    high_risk_count += 1
                if (file_doc.get("sensitivity_score") or 0) >= 20:
                    sensitive_count += 1
                if job_id:
                    await db.analysis_jobs.update_one(
                        {"job_id": job_id},
                        {"$set": {"skipped": skipped, "sensitive_count": sensitive_count, "high_risk_count": high_risk_count}},
                    )
                continue

        # 2. Download cloud document content in-memory with bounded retries for transient SSL/socket failures
        raw_payload = None
        content_type = ""
        max_retries = 2
        last_exc: Optional[Exception] = None
        source = file_doc.get("source", "google_drive")

        for attempt in range(max_retries + 1):
            try:
                if source == "onedrive":
                    provider_id = file_doc.get("provider_file_id") or file_id
                    content_stream, content_type = await asyncio.to_thread(
                        onedrive_service.download_file, provider_id
                    )
                    await onedrive_service.sync_token_state_to_db(db)
                else:
                    content_stream, content_type = await asyncio.to_thread(
                        drive_service.download_file, file_id
                    )
                raw_payload = content_stream.read()
                content_stream.close()
                last_exc = None
                break
            except Exception as exc:
                if source == "onedrive":
                    await onedrive_service.sync_token_state_to_db(db)
                last_exc = exc
                exc_str = str(exc).lower()
                is_transient = any(
                    w in exc_str
                    for w in ("ssl", "connection", "reset", "timeout", "wrong_version", "record_mac", "internal error")
                )
                if is_transient and attempt < max_retries:
                    logger.warning(
                        "Transient download error for %s (attempt %d/%d), retrying in 1s: %s",
                        file_id,
                        attempt + 1,
                        max_retries,
                        exc,
                    )
                    await asyncio.sleep(1.0)
                    continue
                break

        if last_exc is not None or raw_payload is None:
            raw_err = str(last_exc) if last_exc else "Empty content stream"
            safe_err = re.sub(r"https?://\S+", "[URL]", raw_err)
            safe_err = re.sub(r"(?i)(bearer|token|secret|key)\s*[:=]\s*\S+", r"\1=[REDACTED]", safe_err)[:250]
            logger.warning("Could not download file %s (%s) for offline analysis: %s", file_id, filename, safe_err)
            await db.files.update_one(
                {"file_id": file_id},
                {
                    "$set": {
                        "analysis_status": "FAILED",
                        "analysis_error": safe_err,
                        "last_analyzed_at": datetime.now(timezone.utc),
                    }
                },
            )
            failed += 1
            if job_id:
                await db.analysis_jobs.update_one(
                    {"job_id": job_id},
                    {"$set": {"failed": failed}},
                )
            continue

        # 3. Extract text from supported formats (.txt, .docx, .xlsx, .pdf, images)
        try:
            extraction_mime = (
                content_type
                if str(mime_type).startswith("application/vnd.google-apps.")
                else mime_type or content_type
            )
            extracted_text, engine, page_count = await asyncio.to_thread(
                extract_file_content, raw_payload, filename, extraction_mime
            )
        except ContentExtractionError as exc:
            extraction_error = str(exc)
            extracted_text, engine, page_count = "", "extraction_error", 0
        except Exception as exc:
            logger.warning("Extraction error for %s (%s): %s", file_id, filename, exc)
            extraction_error = "The document could not be extracted safely."
            extracted_text, engine, page_count = "", "extraction_error", 0
        else:
            extraction_error = None
        finally:
            del raw_payload  # Zero/delete raw payload immediately

        # 4. Run Presidio PII detection and sensitivity scoring
        try:
            now = datetime.now(timezone.utc)
            if extracted_text and extracted_text.strip():
                finding = await analyze_text(
                    PrivacyAnalysisRequest(text=extracted_text, file_id=file_id),
                    user_id=user_id,
                    source="offline_cloud_analysis",
                    ocr_engine=engine,
                    file_type=Path(filename).suffix.lower(),
                    page_count=page_count,
                    allow_large_text=True,
                )
                del extracted_text  # Free source text immediately after analysis
                score = finding.sensitivity_score
                tier = finding.category
                finding_id = finding.finding_id
                entities_summary = [e.model_dump() for e in finding.entities]
            else:
                raise ValueError(extraction_error or "No readable text was found in the document.")

            # 5. Collect permission/sharing topology & historical access frequency, persist derived metadata
            context_info = await _collect_file_context(db, file_doc)
            updated_doc = {
                **file_doc,
                **context_info,
                "sensitivity_tier": tier,
                "sensitivity_score": score,
                "name": filename,
            }
            vector_tokens = build_metadata_vector_text(updated_doc)

            update_data = {
                "analysis_status": "COMPLETED",
                "last_analyzed_at": now,
                "sensitivity_score": score,
                "sensitivity_tier": tier,
                "critical_credentials_detected": finding.critical_credentials_detected,
                "policy_action": finding.policy_action,
                "finding_id": finding_id,
                "entities_summary": entities_summary,
                "analysis_error": None,
                "vector_indexed": True,
                "vector_tokens": vector_tokens,
                "sharing_scope": context_info["sharing_scope"],
                "collaborators": context_info["collaborators"],
                "external_recipients": context_info["external_recipients"],
                "historical_access_count": context_info["historical_access_count"],
                "historical_download_count": context_info["historical_download_count"],
                "historical_share_count": context_info["historical_share_count"],
            }
            await db.files.update_one({"file_id": file_id}, {"$set": update_data})

            # 5b. Persist sanitized offline baseline & update user baseline context for live monitoring reuse
            import inspect
            try:
                res_base = db.offline_baselines.update_one(
                    {"file_id": file_id},
                    {
                        "$set": {
                            "file_id": file_id,
                            "name": filename,
                            "source": source,
                            "sensitivity_score": score,
                            "sensitivity_tier": tier,
                            "sharing_scope": context_info["sharing_scope"],
                            "external_recipients": context_info["external_recipients"],
                            "historical_access_count": context_info["historical_access_count"],
                            "historical_download_count": context_info["historical_download_count"],
                            "vector_indexed": True,
                            "updated_at": now,
                        }
                    },
                    upsert=True,
                )
                if inspect.isawaitable(res_base):
                    await res_base
                owner_email = (file_doc.get("owner_email") or "").lower()
                if owner_email or user_id:
                    baseline_update: Dict[str, Any] = {"$set": {"offline_baseline_updated_at": now}}
                    if score >= 20:
                        baseline_update["$addToSet"] = {"offline_sensitive_files": file_id}
                    res_prof = db.behavior_profiles.update_one(
                        {"user_id": owner_email or user_id},
                        baseline_update,
                    )
                    if inspect.isawaitable(res_prof):
                        await res_prof
            except Exception as exc:
                logger.debug("Auxiliary baseline metadata update skipped for %s: %s", file_id, exc)

            # 6. Index safe metadata in vector service
            try:
                await asyncio.to_thread(vector_service.index_file, file_id, {**updated_doc, **update_data})
            except Exception:
                logger.exception("Vector indexing failed for analyzed file %s", file_id)
                await db.files.update_one(
                    {"file_id": file_id}, {"$set": {"vector_indexed": False}}
                )

            processed += 1
            if score >= 60:
                high_risk_count += 1
            if score >= 20:
                sensitive_count += 1

            if job_id:
                await db.analysis_jobs.update_one(
                    {"job_id": job_id},
                    {
                        "$set": {
                            "processed": processed,
                            "sensitive_count": sensitive_count,
                            "high_risk_count": high_risk_count,
                        }
                    },
                )

            logger.info("Offline analysis completed for %s (%s): score=%s tier=%s", file_id, filename, score, tier)

        except Exception as exc:
            logger.exception("Offline analysis processing failed for %s", file_id)
            await db.files.update_one(
                {"file_id": file_id},
                {
                    "$set": {
                        "analysis_status": "FAILED",
                        "analysis_error": str(exc)[:250],
                        "last_analyzed_at": datetime.now(timezone.utc),
                    }
                },
            )
            failed += 1
            if job_id:
                await db.analysis_jobs.update_one(
                    {"job_id": job_id},
                    {"$set": {"failed": failed}},
                )
        finally:
            await asyncio.to_thread(release_temporary_memory)

    result = {
        "job_id": job_id,
        "total": total,
        "processed": processed,
        "skipped": skipped,
        "failed": failed,
        "sensitive_count": sensitive_count,
        "high_risk_count": high_risk_count,
        "vector_status": vector_service.get_status(),
    }

    if job_id:
        await db.analysis_jobs.update_one(
            {"job_id": job_id},
            {
                "$set": {
                    "status": "COMPLETED",
                    "completed_at": datetime.now(timezone.utc),
                    "processed": processed,
                    "skipped": skipped,
                    "failed": failed,
                    "sensitive_count": sensitive_count,
                    "high_risk_count": high_risk_count,
                }
            },
        )

    return result


async def get_offline_analysis_summary() -> Dict[str, Any]:
    """Retrieve aggregate statistics on offline cloud content analysis and vector indexing."""
    db = get_database()
    if db is None:
        raise RuntimeError("Database connection unavailable")

    base_filter = {"available": {"$ne": False}}
    total = await db.files.count_documents(base_filter)
    completed = await db.files.count_documents({**base_filter, "analysis_status": "COMPLETED"})
    pending = await db.files.count_documents({**base_filter, "analysis_status": {"$in": ["PENDING", None]}})
    failed = await db.files.count_documents({**base_filter, "analysis_status": "FAILED"})
    unsupported = await db.files.count_documents({**base_filter, "analysis_status": "UNSUPPORTED"})
    sensitive_count = await db.files.count_documents(
        {**base_filter, "sensitivity_tier": {"$in": ["SENSITIVE", "HIGH_RISK"]}}
    )
    high_risk_count = await db.files.count_documents({**base_filter, "sensitivity_tier": "HIGH_RISK"})

    # Persisted vectors match completed analyzed files
    persisted_vectors = completed

    # Ensure in-memory local vector store is hydrated if currently empty
    if vector_service.local.count() == 0 and persisted_vectors > 0:
        try:
            await vector_service.hydrate_from_mongodb(db)
        except Exception:
            pass

    last_record = await db.files.find(
        {"analysis_status": "COMPLETED", "last_analyzed_at": {"$ne": None}}
    ).sort("last_analyzed_at", -1).limit(1).to_list(1)

    last_analysis_time = last_record[0]["last_analyzed_at"] if last_record else None

    # Check for active background job safely
    latest_job = None
    try:
        active_job = await db.analysis_jobs.find_one({"status": "RUNNING"}, {"_id": 0})
        if active_job and _job_is_stale(active_job, datetime.now(timezone.utc)):
            active_job = await get_analysis_job(active_job["job_id"])
        latest_job = active_job or await db.analysis_jobs.find_one({}, {"_id": 0}, sort=[("started_at", -1)])
        if not isinstance(latest_job, dict):
            latest_job = None
    except Exception:
        latest_job = None

    vector_status = vector_service.get_status()
    # Report actual persisted count
    vector_status["total_indexed"] = max(vector_status.get("total_indexed", 0), persisted_vectors)

    return {
        "total": total,
        "completed": completed,
        "pending": pending,
        "failed": failed,
        "unsupported": unsupported,
        "sensitive_count": sensitive_count,
        "high_risk_count": high_risk_count,
        "last_analysis_time": last_analysis_time,
        "vector_status": vector_status,
        "active_job": latest_job,
    }
