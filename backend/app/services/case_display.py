"""Read-only names for alerts and incidents. Never assigns an identity to a case."""

from app.services.provider_identity import reported_actor_name


async def case_display_names(db, records: list[dict]) -> list[dict]:
    user_ids = {r["user_id"] for r in records if isinstance(r.get("user_id"), str) and r["user_id"]}
    names = {}
    if user_ids:
        users = await db.users.find(
            {"user_id": {"$in": list(user_ids)}, "is_active": {"$ne": False}},
            {"_id": 0, "user_id": 1, "display_name": 1},
        ).to_list(length=len(user_ids))
        names = {u["user_id"]: u.get("display_name") for u in users if u.get("user_id")}

    # Only display a provider name for cases linked exclusively to one actor.
    links = []
    for record in records:
        raw = [record.get("event_id")] if record.get("event_id") else record.get("related_events", [])
        ids = set(x for x in raw[:50] if isinstance(x, str) and x) if isinstance(raw, list) and len(raw) <= 50 else set()
        links.append(ids if not record.get("user_id") else set())
    event_ids = set().union(*links) if links else set()
    events = {}
    if event_ids and len(event_ids) <= 1000:
        docs = await db.events.find(
            {"event_id": {"$in": list(event_ids)}},
            {"_id": 0, "event_id": 1, "source": 1, "saas_app": 1, "metadata": 1},
        ).to_list(length=len(event_ids))
        events = {e["event_id"]: e for e in docs}
    result = []
    for record, ids in zip(records, links):
        name = names.get(record.get("user_id"))
        status = None
        provider = None
        if not name and ids and ids <= events.keys():
            actors = set()
            for event_id in ids:
                event = events[event_id]
                meta = event.get("metadata") or {}
                actor = (event.get("saas_app"), meta.get("account_namespace"),
                         meta.get("actor_id") or meta.get("jira_actor_account_id"), reported_actor_name(event))
                if not all(actor):
                    actors.clear()
                    break
                actors.add(actor)
            if len(actors) == 1:
                provider, _, _, name = next(iter(actors))
                status = "PROVIDER_REPORTED"
        result.append({**record, "user_display_name": name, "display_identity_status": status,
                       "display_identity_provider": provider})
    return result
