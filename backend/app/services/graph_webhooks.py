"""Opt-in Microsoft Graph change notifications for the connected delegated drive.

Notifications only wake the delta collector. They never establish actor identity.
"""
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
from urllib.parse import quote, urlparse
from uuid import uuid4

import requests

from app.core.config import settings
from app.core.security import SECRET_KEY
from app.database.mongodb import get_database
from app.services.graph_delta_sync import sync_drive_delta
from app.services.onedrive import onedrive_service

logger = logging.getLogger(__name__)
GRAPH = "https://graph.microsoft.com/v1.0"
RECORD_TYPE = "graph_webhook_subscription"


def configured_url():
    url = settings.GRAPH_WEBHOOK_URL.strip()
    parsed = urlparse(url)
    if not settings.GRAPH_WEBHOOK_ENABLED or parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    return url


def client_state(namespace):
    return hmac.new(SECRET_KEY.encode(), ("graph-webhook-v1:" + namespace).encode(), hashlib.sha256).hexdigest()


def record_id(namespace):
    return "graph-webhook:" + namespace


async def accept_notifications(db, notifications):
    """Validate every envelope against the active subscription before queuing."""
    if not isinstance(notifications, list) or not 1 <= len(notifications) <= 100:
        return False
    records = []
    for item in notifications:
        if not isinstance(item, dict):
            return False
        sid, state = item.get("subscriptionId"), item.get("clientState")
        if (not isinstance(sid, str) or not 1 <= len(sid) <= 128 or
                not isinstance(state, str) or len(state) != 64 or not state.isascii()):
            return False
        record = await db.system_config.find_one({"record_type": RECORD_TYPE, "subscription_id": sid, "state": "active"})
        if not record or not hmac.compare_digest(state, client_state(record["account_namespace"])):
            return False
        records.append(record["_id"])
    now = datetime.now(timezone.utc)
    for ident in set(records):
        await db.system_config.update_one(
            {"_id": ident, "state": "active"},
            {"$inc": {"pending_version": 1}, "$set": {"last_notification_at": now}},
        )
    return True


def graph_request(method, path, token, payload=None):
    response = requests.request(
        method, GRAPH + path, headers={"Authorization": "Bearer " + token},
        json=payload, timeout=20, allow_redirects=False,
    )
    return response.status_code, response.json() if response.content else {}


async def maintain_subscription(db, service=onedrive_service):
    """Use a short distributed lease to avoid concurrent subscription creation."""
    url = configured_url()
    namespace = service.account_namespace
    if not url or not namespace or not service.is_delegated_mode() or not service.is_oauth_connected():
        return
    ident = record_id(namespace)
    now = datetime.now(timezone.utc)
    owner = str(uuid4())
    await db.system_config.update_one(
        {"_id": ident},
        {"$setOnInsert": {"key": ident, "record_type": RECORD_TYPE, "account_namespace": namespace,
                          "pending_version": 0, "handled_version": 0}},
        upsert=True,
    )
    lock = await db.system_config.update_one(
        {"_id": ident, "$or": [{"lease_until": {"$lte": now}}, {"lease_until": {"$exists": False}}]},
        {"$set": {"lease_owner": owner, "lease_until": now + timedelta(seconds=90)}},
    )
    if not lock.modified_count:
        return
    try:
        record = await db.system_config.find_one({"_id": ident})
        expiry = record.get("expires_at")
        if expiry and expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        sid = record.get("subscription_id")
        same_url = record.get("notification_url") == url
        if not sid or not same_url or not expiry or expiry < now + timedelta(hours=12):
            token = await asyncio.to_thread(service.get_access_token)
            await service.sync_token_state_to_db(db)
            end = now + timedelta(days=2)
            payload = {"expirationDateTime": end.isoformat()}
            if sid and same_url and expiry and expiry > now:
                status, result = await asyncio.to_thread(graph_request, "PATCH", "/subscriptions/" + quote(sid, safe=""), token, payload)
            else:
                status, result = 404, {}
            if status == 404:
                user_id = await asyncio.to_thread(service._verify_delegated_graph_user_id, token)
                # Recheck the token's identity against the stored namespace.
                from app.services.provider_identity import account_namespace
                if account_namespace("microsoft_graph", "user:" + user_id.lower()) != namespace:
                    raise RuntimeError("Graph account identity changed")
                payload.update({"changeType": "updated", "notificationUrl": url,
                                "resource": "/users/" + quote(user_id, safe="") + "/drive/root",
                                "clientState": client_state(namespace)})
                status, result = await asyncio.to_thread(graph_request, "POST", "/subscriptions", token, payload)
            if status not in (200, 201) or not result.get("id") or not result.get("expirationDateTime"):
                raise RuntimeError("Graph subscription request failed (HTTP %s)" % status)
            expires = datetime.fromisoformat(result["expirationDateTime"].replace("Z", "+00:00"))
            await db.system_config.update_one(
                {"_id": ident, "lease_owner": owner},
                {"$set": {"subscription_id": result["id"], "expires_at": expires,
                          "notification_url": url, "state": "active", "last_error": None}},
            )
        record = await db.system_config.find_one({"_id": ident})
        version = record.get("pending_version", 0)
        if version > record.get("handled_version", 0):
            await sync_drive_delta(db, service=service, triggered_by="graph_webhook")
            await db.system_config.update_one(
                {"_id": ident, "lease_owner": owner},
                {"$set": {"handled_version": version, "last_sync_at": datetime.now(timezone.utc)}},
            )
    except Exception as exc:
        logger.warning("Graph webhook maintenance failed: %s", type(exc).__name__)
        await db.system_config.update_one({"_id": ident, "lease_owner": owner},
            {"$set": {"last_error": type(exc).__name__, "last_error_at": datetime.now(timezone.utc)}})
    finally:
        await db.system_config.update_one({"_id": ident, "lease_owner": owner},
            {"$unset": {"lease_owner": "", "lease_until": ""}})


async def periodic_graph_webhooks(stop_event):
    while not stop_event.is_set():
        try:
            db = get_database()
            if db is not None:
                await maintain_subscription(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Graph webhook scheduler unavailable: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=30)
        except asyncio.TimeoutError:
            pass
