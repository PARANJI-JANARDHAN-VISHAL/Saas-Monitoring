"""Tamper-evident append-only administrative audit trail with SHA-256 hash chaining.

Never store passwords, tokens, raw event payloads or file contents here.

Note on storage immutability:
  Each audit entry records `seq`, `prev_hash`, and `entry_hash` chained chronologically.
  This detects unauthorized post-hoc modifications or deleted entries via verify_audit_chain().
  Because underlying storage is standard MongoDB documents (not hardware WORM), a database
  superuser with direct DB write access can still rewrite the full collection unless logs are
  continuously replicated to external append-only / WORM storage.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import inspect
import json
import logging
from typing import Any, Dict, List, Optional
from weakref import WeakKeyDictionary

logger = logging.getLogger(__name__)

GENESIS_AUDIT_HASH = "0" * 64
_SENSITIVE_META_KEYS = {"password", "token", "secret", "raw_content", "mfa_secret", "api_key"}
_AUDIT_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = WeakKeyDictionary()


def _get_audit_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _AUDIT_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _AUDIT_LOCKS[loop] = lock
    return lock


def _sanitize_audit_metadata(metadata: Optional[dict[str, Any]]) -> dict[str, Any]:
    if not metadata:
        return {}
    cleaned: dict[str, Any] = {}
    for k, v in metadata.items():
        if str(k).lower() in _SENSITIVE_META_KEYS:
            cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = v
    return cleaned


def compute_audit_entry_hash(document: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hash over canonical audit entry fields and prev_hash."""
    ts = document.get("timestamp")
    if isinstance(ts, datetime):
        ts_utc = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        ts_str = ts_utc.astimezone(timezone.utc).isoformat()
    else:
        ts_str = str(ts or "")

    payload = {
        "seq": int(document.get("seq", 0)),
        "prev_hash": str(document.get("prev_hash") or GENESIS_AUDIT_HASH),
        "timestamp": ts_str,
        "actor_id": document.get("actor_id"),
        "actor_role": document.get("actor_role"),
        "action": document.get("action"),
        "target_type": document.get("target_type"),
        "target_id": document.get("target_id"),
        "result": document.get("result"),
        "reason": document.get("reason"),
        "metadata": document.get("metadata") or {},
        "client_ip": document.get("client_ip"),
    }
    encoded = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


async def record_audit(
    db,
    actor_id: Optional[str],
    actor_role: Optional[str],
    action: str,
    target_type: str,
    target_id: Optional[str],
    result: str,
    reason: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    client_ip: Optional[str] = None,
) -> None:
    if db is None:
        logger.warning("Audit event dropped because the database is unavailable: %s", action)
        return

    async with _get_audit_lock():
        seq = 1
        prev_hash = GENESIS_AUDIT_HASH
        try:
            latest_cursor = db.audit_logs.find({"seq": {"$exists": True}}).sort("seq", -1).limit(1)
            latest_list_res = latest_cursor.to_list(length=1)
            if inspect.isawaitable(latest_list_res):
                latest_list = await latest_list_res
                if latest_list:
                    last_doc = latest_list[0]
                    seq = int(last_doc.get("seq", 0)) + 1
                    prev_hash = str(last_doc.get("entry_hash") or GENESIS_AUDIT_HASH)
        except Exception:
            pass

        clean_meta = _sanitize_audit_metadata(metadata)
        document = {
            "seq": seq,
            "prev_hash": prev_hash,
            "timestamp": datetime.now(timezone.utc),
            "actor_id": actor_id,
            "actor_role": actor_role,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "result": result,
            "reason": reason,
            "metadata": clean_meta,
            "client_ip": client_ip,
        }
        document["entry_hash"] = compute_audit_entry_hash(document)

        try:
            res = db.audit_logs.insert_one(document)
            if inspect.isawaitable(res):
                await res
        except Exception:
            # Audit failures must be visible but must not crash the request path.
            logger.exception("Failed to write audit log entry: %s", action)


def _as_utc_dt(value: Any) -> Optional[datetime]:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


async def verify_audit_chain(db, limit: int = 1000) -> Dict[str, Any]:
    """Verify hash-chain integrity, deletion continuity, and ordering across audit documents."""
    if db is None:
        return {"verified": False, "error": "Database unavailable", "checked_entries": 0, "tampered_entries": []}

    docs = await db.audit_logs.find({"seq": {"$exists": True}}).sort("seq", 1).limit(limit).to_list(length=limit)
    expected_prev = GENESIS_AUDIT_HASH
    expected_seq = 1
    prev_ts: Optional[datetime] = None
    tampered: List[Dict[str, Any]] = []

    for idx, doc in enumerate(docs):
        seq = int(doc.get("seq", 0))
        stored_prev = str(doc.get("prev_hash") or "")
        stored_hash = str(doc.get("entry_hash") or "")
        recomputed = compute_audit_entry_hash(doc)
        cur_ts = _as_utc_dt(doc.get("timestamp"))

        if idx == 0 and (seq != 1 or stored_prev != GENESIS_AUDIT_HASH):
            tampered.append({
                "seq": seq,
                "reason": "genesis_deleted_or_invalid_prefix",
                "expected_seq": 1,
                "expected_prev_hash": GENESIS_AUDIT_HASH,
                "actual_prev_hash": stored_prev,
            })
        elif seq != expected_seq:
            tampered.append({
                "seq": seq,
                "reason": "missing_sequence_entry_deleted",
                "expected_seq": expected_seq,
                "actual_seq": seq,
            })
        elif idx > 0 and stored_prev != expected_prev:
            tampered.append({
                "seq": seq,
                "reason": "prev_hash_mismatch",
                "expected_prev_hash": expected_prev,
                "actual_prev_hash": stored_prev,
            })
        elif stored_hash != recomputed:
            tampered.append({
                "seq": seq,
                "reason": "entry_hash_mismatch",
                "expected_hash": recomputed,
                "actual_hash": stored_hash,
            })
        elif prev_ts is not None and cur_ts is not None and cur_ts < prev_ts:
            tampered.append({
                "seq": seq,
                "reason": "timestamp_reordering_detected",
                "prev_timestamp": prev_ts.isoformat(),
                "actual_timestamp": cur_ts.isoformat(),
            })

        expected_prev = stored_hash
        expected_seq = seq + 1
        if cur_ts is not None:
            prev_ts = cur_ts

    return {
        "verified": len(tampered) == 0,
        "checked_entries": len(docs),
        "tampered_entries": tampered,
        "storage_model_note": (
            "SHA-256 hash chaining detects unauthorized post-hoc modification, non-tail deletion, "
            "and timestamp reordering of stored audit documents; MongoDB collections remain mutable "
            "to database superusers (who could rewrite the entire chain or drop tail records) unless "
            "continuously replicated to external hardware WORM / append-only storage."
        ),
    }
