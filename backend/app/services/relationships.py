"""Relationship mapping service between cloud files and enterprise users.

Aggregates real audit and proxy access/download/modify events from db.events.
Enforces strict RBAC and privacy isolation: non-admin users cannot see other
users' private file interactions.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import HTTPException


def _mask_email(email: Optional[str]) -> Optional[str]:
    if not email:
        return None
    parts = str(email).split("@")
    if len(parts) != 2:
        return "***"
    name, domain = parts
    masked_name = name[0] + "*" * (len(name) - 1) if name else "***"
    return f"{masked_name}@{domain}"


async def get_file_users_mapping(
    db,
    file_id: str,
    caller_user_id: str,
    caller_role: str,
    limit: int = 50,
) -> Dict[str, Any]:
    """Return users associated with a specific file and their activities.

    Non-admin callers only see their own activities. Admins see all users.
    """
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    file_doc = await db.files.find_one({"file_id": file_id})
    if not file_doc:
        raise HTTPException(status_code=404, detail="File not found")

    # File access check for non-admin
    if file_doc.get("available") is False:
        raise HTTPException(status_code=404, detail="File not found")

    # Build event query
    event_query: Dict[str, Any] = {"resource_id": file_id}
    if caller_role != "ADMIN":
        event_query["user_id"] = caller_user_id

    events = await db.events.find(event_query).sort("timestamp", -1).limit(500).to_list(length=500)

    # Sort chronological copy for accurate lineage / escalation / sharing chain traversal
    def _sort_key(ev: Dict[str, Any]) -> float:
        ts = ev.get("timestamp")
        if isinstance(ts, datetime):
            return (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)).timestamp()
        return 0.0

    chronological_events = sorted(events, key=_sort_key)

    accessed_by: List[str] = []
    downloaded_by: List[str] = []
    modified_by: List[str] = []
    shared_by: List[str] = []
    created_by: Optional[str] = file_doc.get("created_by")
    permission_history: List[Dict[str, Any]] = []
    raw_share_edges: List[Tuple[str, str, str, str, Any]] = []

    SCOPE_RANK = {"private": 0, "internal": 1, "shared": 2, "domain": 3, "external": 4, "public": 5}
    current_scope = str(file_doc.get("sharing_scope") or "private").lower()

    # Group interactions by user_id
    user_stats: Dict[str, Dict[str, Any]] = {}
    for ev in chronological_events:
        uid = ev.get("user_id") or "unknown"
        action = str(ev.get("action") or ev.get("event_type") or "ACCESS").upper()
        ts = ev.get("timestamp")
        meta = ev.get("metadata") or {}

        if action in ("UPLOAD", "CREATE") and not created_by:
            created_by = uid
        if uid not in accessed_by:
            accessed_by.append(uid)
        if "DOWNLOAD" in action and uid not in downloaded_by:
            downloaded_by.append(uid)
        if ("MODIFY" in action or "EDIT" in action or "UPLOAD" in action or "DELETE" in action) and uid not in modified_by:
            modified_by.append(uid)
        if ("SHARE" in action or "PERMISSION" in action) and uid not in shared_by:
            shared_by.append(uid)

        if "SHARE" in action or "PERMISSION" in action:
            recips = meta.get("external_recipients") or meta.get("recipients") or meta.get("target_user") or []
            if isinstance(recips, str):
                recips = [recips]
            new_scope = str(meta.get("sharing_scope") or meta.get("new_scope") or ("external" if recips else current_scope)).lower()
            prev_scope = str(meta.get("previous_scope") or current_scope).lower()
            is_revoked = bool(meta.get("revoked")) or "REVOKE" in action or new_scope == "private" and SCOPE_RANK.get(prev_scope, 0) > 0
            is_escalation = (not is_revoked) and (SCOPE_RANK.get(new_scope, 0) > SCOPE_RANK.get(prev_scope, 0))
            permission_history.append({
                "event_id": ev.get("event_id"),
                "timestamp": ts,
                "actor": _mask_email(uid) if caller_role == "VISITOR" and "@" in uid else uid,
                "action": "PERMISSION_REVOKED" if is_revoked else action,
                "recipients": [
                    _mask_email(str(r)) if caller_role == "VISITOR" and "@" in str(r) else str(r)
                    for r in recips
                ],
                "previous_scope": prev_scope,
                "new_scope": new_scope,
                "escalation": is_escalation,
                "revoked": is_revoked,
            })
            current_scope = new_scope
            for r in recips:
                r_str = str(r).strip()
                if r_str:
                    raw_share_edges.append((uid, r_str, action, new_scope, ts))

        if uid not in user_stats:
            user_stats[uid] = {
                "count": 0,
                "actions": {},
                "first_activity": ts,
                "last_activity": ts,
                "recent_events": [],
            }
        st = user_stats[uid]
        st["count"] += 1
        st["actions"][action] = st["actions"].get(action, 0) + 1
        if ts:
            if not st["first_activity"] or ts < st["first_activity"]:
                st["first_activity"] = ts
            if not st["last_activity"] or ts > st["last_activity"]:
                st["last_activity"] = ts
        if len(st["recent_events"]) < 5:
            st["recent_events"].append({
                "event_id": ev.get("event_id"),
                "action": action,
                "timestamp": ts,
                "event_type": ev.get("event_type"),
            })

    # Cycle-free, deduplicated BFS sharing chain traversal starting from owner/root actors
    root_actor = created_by or file_doc.get("owner_email") or file_doc.get("owner_name")
    adj: Dict[str, List[Tuple[str, str, str, Any]]] = {}
    all_edge_sources: Set[str] = set()
    seen_edge_keys: Set[Tuple[str, str, str]] = set()
    for src, dst, act, scope, ts in raw_share_edges:
        edge_key = (src, dst, scope)
        if edge_key in seen_edge_keys:
            continue
        seen_edge_keys.add(edge_key)
        adj.setdefault(src, []).append((dst, act, scope, ts))
        all_edge_sources.add(src)

    sharing_chain: List[Dict[str, Any]] = []
    visited_nodes: Set[str] = set()
    queue: deque[Tuple[str, int]] = deque()
    seeds = [root_actor] if root_actor and root_actor in adj else list(dict.fromkeys(s for s, *_ in raw_share_edges))
    for seed in seeds:
        if seed and seed not in visited_nodes:
            visited_nodes.add(seed)
            queue.append((seed, 0))
    while queue:
        node, hop = queue.popleft()
        for dst, act, scope, ts in adj.get(node, []):
            if dst == node:
                continue  # Ignore trivial self-loop
            # Detect circular back-edge safely without infinite traversal
            is_cycle_target = dst in visited_nodes
            sharing_chain.append({
                "from": _mask_email(node) if caller_role == "VISITOR" and "@" in node else node,
                "to": _mask_email(dst) if caller_role == "VISITOR" and "@" in dst else dst,
                "action": act,
                "scope": scope,
                "hop": hop + 1,
                "timestamp": ts,
                "cycle_avoided": is_cycle_target,
            })
            if not is_cycle_target:
                visited_nodes.add(dst)
                queue.append((dst, hop + 1))

    # Build deduplicated collaborators & external_recipients respecting RBAC
    owner_email = (file_doc.get("owner_email") or "").lower()
    collaborators: List[Dict[str, Any]] = []
    seen_collabs: Set[str] = set()
    external_recipients: List[str] = []
    if caller_role == "ADMIN":
        for c in file_doc.get("collaborators") or []:
            p = str(c.get("principal") or "")
            if p and p not in seen_collabs:
                seen_collabs.add(p)
                collaborators.append({
                    "principal": _mask_email(p) if caller_role == "VISITOR" and "@" in p else p,
                    "roles": list(c.get("roles") or ["reader"]),
                    "external": bool(c.get("external")),
                })
        for r in file_doc.get("external_recipients") or []:
            r_str = str(r)
            if r_str and r_str not in external_recipients:
                external_recipients.append(r_str)
        for _, dst, _, scope, _ in raw_share_edges:
            if dst not in seen_collabs:
                seen_collabs.add(dst)
                is_ext = (scope in ("external", "public")) or (
                    "@" in dst and owner_email and "@" in owner_email
                    and dst.rsplit("@", 1)[-1].lower() != owner_email.rsplit("@", 1)[-1]
                )
                collaborators.append({"principal": dst, "roles": ["reader"], "external": is_ext})
                if is_ext and dst not in external_recipients:
                    external_recipients.append(dst)

    # Fetch user profile metadata
    users_list = []
    for uid, stats in user_stats.items():
        user_doc = await db.users.find_one({"user_id": uid}) if uid != "unknown" else None
        email = user_doc.get("email") if user_doc else None
        if caller_role == "VISITOR" and email:
            email = _mask_email(email)

        is_owner = False
        if email and owner_email and email.lower() == owner_email:
            is_owner = True
        elif user_doc and user_doc.get("user_id") == file_doc.get("owner_name"):
            is_owner = True

        users_list.append({
            "user_id": uid,
            "display_name": (user_doc or {}).get("display_name") or uid,
            "email": email,
            "business_role": (user_doc or {}).get("business_role", "GENERAL"),
            "role": (user_doc or {}).get("role", "USER"),
            "is_owner": is_owner,
            "total_interactions": stats["count"],
            "actions": stats["actions"],
            "first_activity": stats["first_activity"],
            "last_activity": stats["last_activity"],
            "recent_events": stats["recent_events"],
        })

    # Sort users by interaction count descending
    users_list.sort(key=lambda u: u["total_interactions"], reverse=True)

    return {
        "file_id": file_id,
        "name": file_doc.get("name"),
        "mime_type": file_doc.get("mime_type"),
        "size": file_doc.get("size"),
        "source": file_doc.get("source", "google_drive"),
        "sensitivity_tier": file_doc.get("sensitivity_tier", "SAFE"),
        "sensitivity_score": file_doc.get("sensitivity_score", 0),
        "sharing_scope": current_scope,
        "owner_email": _mask_email(file_doc.get("owner_email")) if caller_role == "VISITOR" else file_doc.get("owner_email"),
        "owner_name": file_doc.get("owner_name"),
        "created_by": _mask_email(created_by) if caller_role == "VISITOR" and created_by and "@" in str(created_by) else (created_by or file_doc.get("owner_email") or file_doc.get("owner_name")),
        "owned_by": {
            "email": _mask_email(file_doc.get("owner_email")) if caller_role == "VISITOR" else file_doc.get("owner_email"),
            "name": file_doc.get("owner_name"),
        },
        "action_roles": {
            "accessed_by": accessed_by,
            "downloaded_by": downloaded_by,
            "modified_by": modified_by,
            "shared_by": shared_by,
        },
        "collaborators": collaborators,
        "external_recipients": external_recipients,
        "permission_history": permission_history,
        "sharing_chain": sharing_chain,
        "total_events": len(events),
        "unique_users_count": len(users_list),
        "users": users_list[:limit],
    }


async def get_user_files_mapping(
    db,
    target_user_id: str,
    caller_user_id: str,
    caller_role: str,
    limit: int = 50,
) -> Dict[str, Any]:
    """Return cloud files accessed by a specific user and their activity breakdown.

    Non-admin callers can ONLY view their own file interactions.
    """
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    if caller_role != "ADMIN" and caller_user_id != target_user_id:
        raise HTTPException(status_code=403, detail="Forbidden: You cannot inspect other users' file interactions")

    target_user = await db.users.find_one({"user_id": target_user_id})
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    events = await db.events.find(
        {"user_id": target_user_id, "resource_id": {"$exists": True, "$ne": None}}
    ).sort("timestamp", -1).limit(200).to_list(length=200)

    # Group interactions by resource_id (file_id)
    file_stats: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        fid = ev.get("resource_id")
        if not fid:
            continue
        action = str(ev.get("action") or ev.get("event_type") or "ACCESS").upper()
        ts = ev.get("timestamp")
        rname = ev.get("resource_name") or fid

        if fid not in file_stats:
            file_stats[fid] = {
                "resource_name": rname,
                "count": 0,
                "actions": {},
                "first_activity": ts,
                "last_activity": ts,
                "recent_events": [],
            }
        st = file_stats[fid]
        st["count"] += 1
        st["actions"][action] = st["actions"].get(action, 0) + 1
        if ts:
            if not st["first_activity"] or ts < st["first_activity"]:
                st["first_activity"] = ts
            if not st["last_activity"] or ts > st["last_activity"]:
                st["last_activity"] = ts
        if len(st["recent_events"]) < 5:
            st["recent_events"].append({
                "event_id": ev.get("event_id"),
                "action": action,
                "timestamp": ts,
            })

    # Enrich with file metadata from db.files
    files_list = []
    for fid, stats in file_stats.items():
        file_doc = await db.files.find_one({"file_id": fid})
        files_list.append({
            "file_id": fid,
            "name": (file_doc or {}).get("name") or stats["resource_name"],
            "mime_type": (file_doc or {}).get("mime_type"),
            "size": (file_doc or {}).get("size"),
            "source": (file_doc or {}).get("source", "google_drive"),
            "sensitivity_tier": (file_doc or {}).get("sensitivity_tier", "SAFE"),
            "sensitivity_score": (file_doc or {}).get("sensitivity_score", 0),
            "sharing_scope": (file_doc or {}).get("sharing_scope", "private"),
            "owner_email": (file_doc or {}).get("owner_email"),
            "external_recipients": (file_doc or {}).get("external_recipients", []),
            "total_interactions": stats["count"],
            "actions": stats["actions"],
            "first_activity": stats["first_activity"],
            "last_activity": stats["last_activity"],
            "recent_events": stats["recent_events"],
        })

    files_list.sort(key=lambda f: f["total_interactions"], reverse=True)

    email = target_user.get("email")
    if caller_role == "VISITOR" and email:
        email = _mask_email(email)

    return {
        "user_id": target_user_id,
        "display_name": target_user.get("display_name", target_user_id),
        "email": email,
        "business_role": target_user.get("business_role", "GENERAL"),
        "role": target_user.get("role", "USER"),
        "total_files_accessed": len(files_list),
        "total_interactions": len(events),
        "files": files_list[:limit],
    }


async def get_relationships_summary(
    db,
    caller_user_id: str,
    caller_role: str,
) -> Dict[str, Any]:
    """Aggregate summary statistics of file-user interactions."""
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    event_query: Dict[str, Any] = {"resource_id": {"$exists": True, "$ne": None}}
    if caller_role != "ADMIN":
        event_query["user_id"] = caller_user_id

    events = await db.events.find(event_query).limit(500).to_list(length=500)

    unique_files = set()
    unique_users = set()
    file_interaction_counts: Dict[str, int] = {}
    user_interaction_counts: Dict[str, int] = {}
    user_platforms: Dict[str, Set[str]] = {}
    action_counts: Dict[str, int] = {}

    for ev in events:
        fid = ev.get("resource_id")
        uid = ev.get("user_id")
        act = str(ev.get("action") or "ACCESS").upper()
        saas_app = str(ev.get("saas_app") or ev.get("source") or "google_drive")

        if fid:
            unique_files.add(fid)
            file_interaction_counts[fid] = file_interaction_counts.get(fid, 0) + 1
        if uid:
            unique_users.add(uid)
            user_interaction_counts[uid] = user_interaction_counts.get(uid, 0) + 1
            user_platforms.setdefault(uid, set()).add(saas_app)
        action_counts[act] = action_counts.get(act, 0) + 1

    top_files = sorted(file_interaction_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    top_users = sorted(user_interaction_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    cross_cloud_users = [u for u, apps in user_platforms.items() if len(apps) > 1]

    return {
        "total_relationships": len(events),
        "unique_files_count": len(unique_files),
        "unique_users_count": len(unique_users),
        "cross_cloud_users_count": len(cross_cloud_users),
        "cross_cloud_users": cross_cloud_users[:10],
        "action_breakdown": action_counts,
        "top_active_files": [{"file_id": f[0], "count": f[1]} for f in top_files],
        "top_active_users": [{"user_id": u[0], "count": u[1]} for u in top_users],
    }
