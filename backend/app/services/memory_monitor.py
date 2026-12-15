"""Bounded, low-frequency memory samples for small hosting instances."""
import asyncio
from datetime import datetime, timezone
import logging
from pathlib import Path
import sys

logger = logging.getLogger(__name__)
KEY = "runtime-memory-samples"


def _number(path):
    try:
        value = Path(path).read_text().strip()
        n = int(value)
        return n if 0 < n < (1 << 60) else None
    except (OSError, ValueError):
        return None


def memory_snapshot():
    """Read cgroup usage when available. Missing values remain unknown."""
    current = _number("/sys/fs/cgroup/memory.current")
    limit = _number("/sys/fs/cgroup/memory.max")
    if current is None:
        current = _number("/sys/fs/cgroup/memory/memory.usage_in_bytes")
        limit = _number("/sys/fs/cgroup/memory/memory.limit_in_bytes")
    peak = _number("/sys/fs/cgroup/memory.peak")
    rss = None
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/self/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
                    break
        except (OSError, ValueError, IndexError):
            pass
    return {"timestamp": datetime.now(timezone.utc), "container_bytes": current,
            "limit_bytes": limit, "container_peak_bytes": peak, "process_rss_bytes": rss}


async def sample_memory(db):
    sample = memory_snapshot()
    await db.system_config.update_one(
        {"_id": KEY},
        {"$push": {"samples": {"$each": [sample], "$slice": -288}},
         "$set": {"key": KEY, "latest": sample}},
        upsert=True,
    )


async def memory_health(db):
    result = {"current": memory_snapshot(), "sample_count": 0}
    if db is not None:
        try:
            doc = await db.system_config.find_one({"_id": KEY}) or {}
            samples = doc.get("samples") or []
            result["sample_count"] = len(samples)
            result["oldest_sample"] = samples[0].get("timestamp") if samples else None
            result["highest_sample_bytes"] = max(
                (s["container_bytes"] for s in samples if s.get("container_bytes")), default=None
            )
        except Exception:
            logger.warning("Memory sample history unavailable")
    return result


async def periodic_memory_monitor(stop_event):
    from app.database.mongodb import get_database
    while not stop_event.is_set():
        try:
            db = get_database()
            if db is not None:
                await sample_memory(db)
        except Exception as exc:
            logger.warning("Memory sampling failed: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=300)
        except asyncio.TimeoutError:
            pass
