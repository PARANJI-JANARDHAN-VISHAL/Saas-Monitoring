"""Administrator-only controls for the isolated synthetic demonstration."""

import asyncio
from datetime import datetime, timezone
import logging
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request

from app.core.dependencies import get_current_admin_user
from app.database.mongodb import get_database
from app.models.user import UserModel
from app.services.audit import record_audit
from app.services.demo import generate_demo_run, reset_demo_runs

router = APIRouter()
_job_lock = asyncio.Lock()
logger = logging.getLogger(__name__)


@router.get("/status")
async def demo_status(current_user: UserModel = Depends(get_current_admin_user)):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    runs = await db.demo_runs.find({}, {"_id": 0}).sort("created_at", -1).limit(10).to_list(length=10)
    return {"enabled": True, "synthetic_only": True, "runs": runs}


@router.post("/generate", status_code=201)
async def generate_demo(request: Request, background: bool = False, current_user: UserModel = Depends(get_current_admin_user)):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    if background:
        async with _job_lock:
            active = await db.demo_jobs.find_one({"status": "RUNNING"}, {"_id": 0})
            if active:
                started = active.get("started_at")
                if started and started.tzinfo is None:
                    started = started.replace(tzinfo=timezone.utc)
                if started and (datetime.now(timezone.utc) - started).total_seconds() < 900:
                    return {"job_id": active["job_id"], "status": "RUNNING"}
                await db.demo_jobs.update_one({"job_id": active["job_id"]}, {"$set": {"status": "FAILED", "error": "Previous demo job expired."}})
            job_id = f"demo_job_{uuid4().hex}"
            await db.demo_jobs.insert_one({"job_id": job_id, "status": "RUNNING", "started_at": datetime.now(timezone.utc)})
        actor_id, actor_role = current_user.user_id, current_user.role
        client_ip = request.client.host if request.client else None

        async def run():
            try:
                result = await generate_demo_run(db)
                await record_audit(db, actor_id, actor_role, "demo.generated", "demo_run", result["run_id"], "success", client_ip=client_ip)
                await db.demo_jobs.update_one({"job_id": job_id}, {"$set": {"status": "COMPLETED", "result": result}})
            except Exception:
                logger.exception("Synthetic demo job %s failed", job_id)
                await db.demo_jobs.update_one({"job_id": job_id}, {"$set": {"status": "FAILED", "error": "Synthetic demo generation failed. Check server logs."}})

        asyncio.create_task(run())
        return {"job_id": job_id, "status": "RUNNING"}
    result = await generate_demo_run(db)
    await record_audit(db, current_user.user_id, current_user.role, "demo.generated", "demo_run", result["run_id"], "success", client_ip=request.client.host if request.client else None)
    return result


@router.get("/jobs/{job_id}")
async def demo_job(job_id: str, current_user: UserModel = Depends(get_current_admin_user)):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    job = await db.demo_jobs.find_one({"job_id": job_id}, {"_id": 0})
    if not job:
        raise HTTPException(status_code=404, detail="Demo job not found")
    return job


@router.delete("/reset")
async def reset_demo(request: Request, current_user: UserModel = Depends(get_current_admin_user)):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    async with _job_lock:
        if await db.demo_jobs.find_one({"status": "RUNNING"}):
            raise HTTPException(status_code=409, detail="Wait for the running demo job to finish before resetting.")
        counts = await reset_demo_runs(db)
        await db.demo_jobs.delete_many({"status": {"$in": ["COMPLETED", "FAILED"]}})
    await record_audit(db, current_user.user_id, current_user.role, "demo.reset", "demo_run", "synthetic", "success", client_ip=request.client.host if request.client else None, metadata=counts)
    return {"status": "reset", "deleted": counts, "synthetic_only": True}
