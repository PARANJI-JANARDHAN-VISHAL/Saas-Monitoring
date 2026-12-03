"""Unit tests for persistent local vector database and restart continuity.

Verifies:
  - Persistent disk-backed vector storage survives process restarts.
  - Zero raw file content or unredacted PII is ever written to vector storage.
  - CRUD operations: insert, query, delete, and clear.
  - Restart recovery matches pre-restart similarity search rankings.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from app.metadata.vector import (
    LocalVectorDatabase,
    VectorMetadataService,
    build_metadata_vector_text,
    compute_tf,
    cosine_similarity,
)


def test_vector_persistence_crud_and_restart_recovery(tmp_path: Path):
    store_file = tmp_path / "test_vector_store.json"

    # 1. Initialize fresh local database pointing to store_file
    vdb1 = LocalVectorDatabase(persistence_path=store_file)
    assert vdb1.count() == 0

    # 2. Insert test metadata records (strictly derived metadata tokens, zero file content)
    meta_doc1 = {
        "file_id": "file_101",
        "name": "financial_compensation_aadhaar.xlsx",
        "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "sensitivity_tier": "HIGH_RISK",
        "sensitivity_score": 85,
        "sharing_scope": "external",
        "source": "google_drive",
    }
    text1 = build_metadata_vector_text(meta_doc1)
    vdb1.insert("file_101", text1, meta_doc1)

    meta_doc2 = {
        "file_id": "file_102",
        "name": "weekly_sprint_roadmap.docx",
        "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "sensitivity_tier": "SAFE",
        "sensitivity_score": 0,
        "sharing_scope": "internal",
        "source": "google_drive",
    }
    text2 = build_metadata_vector_text(meta_doc2)
    vdb1.insert("file_102", text2, meta_doc2)

    assert vdb1.count() == 2
    assert store_file.exists()

    # 3. Query pre-restart
    query_text = build_metadata_vector_text({"name": "compensation_payroll.xlsx"})
    pre_results = vdb1.search(query_text, top_k=2)
    assert len(pre_results) > 0
    assert pre_results[0][0] == "file_101"  # Highest similarity match

    # 4. Verify disk JSON structure and safety guarantees
    with open(store_file, "r", encoding="utf-8") as f:
        disk_data = json.load(f)

    assert "index" in disk_data
    assert "metadata" in disk_data
    assert "file_101" in disk_data["index"]
    assert "file_102" in disk_data["index"]
    assert "updated_at" in disk_data

    # Strict Safety Guarantee: Ensure raw customer file text or secrets never enter vector storage
    raw_json_str = json.dumps(disk_data)
    assert "CONTENT_SENSITIVE" not in raw_json_str
    assert "password" not in raw_json_str.lower() or "password" in "weekly_sprint_roadmap"

    # 5. Simulate Process Restart: Instantiate a completely new LocalVectorDatabase
    del vdb1  # Destroy first instance in memory

    vdb2 = LocalVectorDatabase(persistence_path=store_file)
    assert vdb2.count() == 2

    # Query post-restart: Verify same result and similarity
    post_results = vdb2.search(query_text, top_k=2)
    assert len(post_results) == len(pre_results)
    assert post_results[0][0] == pre_results[0][0]
    assert abs(post_results[0][1] - pre_results[0][1]) < 0.0001

    # 6. Test Deletion and Persistence of Deletion
    deleted = vdb2.delete("file_102")
    assert deleted is True
    assert vdb2.count() == 1

    # Simulate Second Restart: verify deleted record stays deleted
    del vdb2
    vdb3 = LocalVectorDatabase(persistence_path=store_file)
    assert vdb3.count() == 1
    assert "file_102" not in vdb3.index
    assert "file_101" in vdb3.index

    # 7. Test Clear All
    vdb3.clear()
    assert vdb3.count() == 0

    # Simulate Third Restart: verify empty store persists
    del vdb3
    vdb4 = LocalVectorDatabase(persistence_path=store_file)
    assert vdb4.count() == 0


def test_vector_metadata_service_integration(tmp_path: Path):
    store_file = tmp_path / "svc_vector_store.json"
    local_db = LocalVectorDatabase(persistence_path=store_file)
    service = VectorMetadataService(local_db)

    doc_meta = {
        "file_id": "doc_graph_01",
        "name": "sharepoint_quarterly_audit.pdf",
        "mime_type": "application/pdf",
        "sensitivity_tier": "SENSITIVE",
        "sensitivity_score": 45,
        "sharing_scope": "domain",
        "source": "onedrive",
    }
    indexed = service.index_file("doc_graph_01", doc_meta)
    assert indexed is True

    status = service.get_status()
    assert status["total_indexed"] == 1
    assert status["provider"] == "local_vector_db"

    # Search similar
    similar = service.search_similar("doc_graph_01")
    assert isinstance(similar, list)

    # Delete
    deleted = service.delete_file("doc_graph_01")
    assert deleted is True
    assert service.get_status()["total_indexed"] == 0


def test_vector_persistence_corrupt_json_recovery_and_atomic_writes(tmp_path: Path):
    """Verify graceful recovery from corrupt JSON files and atomic write protections."""
    store_file = tmp_path / "corrupt_store.json"

    # 1. Simulate corrupted JSON on disk
    store_file.write_text("{'broken_json_syntax': True, invalid", encoding="utf-8")
    assert store_file.exists()

    # 2. LocalVectorDatabase must not crash; it logs a warning and starts empty
    vdb = LocalVectorDatabase(persistence_path=store_file)
    assert vdb.count() == 0
    assert vdb.index == {}
    assert vdb.metadata == {}

    # 3. New insert safely restores a valid database
    meta = {"name": "recovery_test.pdf", "sensitivity_tier": "SAFE"}
    text = build_metadata_vector_text(meta)
    vdb.insert("rec_01", text, meta)
    assert vdb.count() == 1

    # 4. Confirm disk file is now valid JSON
    with open(store_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert "rec_01" in data["index"]

    # 5. Simulate orphaned .tmp file from an interrupted write
    tmp_store = store_file.with_suffix(".json.tmp")
    tmp_store.write_text("{\"incomplete\": true}", encoding="utf-8")

    # Reloading vdb must read the valid main file, unaffected by the .tmp file
    vdb_reloaded = LocalVectorDatabase(persistence_path=store_file)
    assert vdb_reloaded.count() == 1
    assert "rec_01" in vdb_reloaded.index


@pytest.mark.asyncio
async def test_vector_service_hydrate_from_mongodb():
    """Verify that VectorMetadataService rehydrates vectors from MongoDB records after container restart."""
    from unittest.mock import AsyncMock, MagicMock

    mock_db = MagicMock()
    mock_cursor = MagicMock()
    mock_cursor.to_list = AsyncMock(
        return_value=[
            {
                "file_id": "f_atlas_01",
                "name": "executive_payroll_compensation.xlsx",
                "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "sensitivity_tier": "HIGH_RISK",
                "sensitivity_score": 85,
                "sharing_scope": "external",
                "vector_tokens": "executive payroll compensation fmt_xlsx tier_high_risk scope_external",
            },
            {
                "file_id": "f_atlas_02",
                "name": "annual_public_calendar.pdf",
                "mime_type": "application/pdf",
                "sensitivity_tier": "SAFE",
                "sensitivity_score": 5,
                "sharing_scope": "public",
                "vector_tokens": "annual public calendar fmt_pdf tier_safe scope_public",
            },
        ]
    )
    mock_db.files.find.return_value = mock_cursor

    # Clean local store simulating a fresh cloud container start
    fresh_local_db = LocalVectorDatabase()
    service = VectorMetadataService(fresh_local_db)
    assert fresh_local_db.count() == 0

    # Hydrate from mock MongoDB
    hydrated = await service.hydrate_from_mongodb(mock_db)
    assert hydrated == 2
    assert fresh_local_db.count() == 2
    assert "f_atlas_01" in fresh_local_db.index
    assert "f_atlas_02" in fresh_local_db.index

    # Verify similarity search functions over the rehydrated vectors
    similar = service.search_similar("f_atlas_01")
    assert isinstance(similar, list)


def test_vector_service_fallback_when_pinecone_unavailable(tmp_path: Path, monkeypatch):
    """Verify graceful local fallback when PINECONE_API_KEY is unset or Pinecone client fails."""
    from app.core.config import settings

    # Case 1: Empty / unconfigured API key
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "")
    vdb_no_key = LocalVectorDatabase(persistence_path=tmp_path / "no_key.json")
    svc_no_key = VectorMetadataService(vdb_no_key)
    assert svc_no_key.is_pinecone_active is False
    assert svc_no_key.get_status()["provider"] == "local_vector_db"
    assert svc_no_key.index_file("f1", {"name": "payroll_secret.xlsx", "sensitivity_tier": "HIGH_RISK"}) is True
    assert svc_no_key.index_file("f2", {"name": "payroll_summary.xlsx", "sensitivity_tier": "SENSITIVE"}) is True
    assert len(svc_no_key.search_similar("f1")) == 1

    # Case 2: Invalid / unreachable Pinecone API key raises error during init
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "pcsk_invalid_test_key")
    import sys
    fake_pinecone = type(sys)("pinecone")
    def _broken_client(**kwargs):
        raise ConnectionError("Pinecone API unreachable")
    fake_pinecone.Pinecone = _broken_client
    monkeypatch.setitem(sys.modules, "pinecone", fake_pinecone)

    vdb_err = LocalVectorDatabase(persistence_path=tmp_path / "err_key.json")
    svc_err = VectorMetadataService(vdb_err)
    assert svc_err.is_pinecone_active is False
    assert svc_err.get_status()["provider"] == "local_vector_db"
    assert svc_err.index_file("f3", {"name": "holiday.pdf", "sensitivity_tier": "SAFE"}) is True
    assert vdb_err.count() == 1


def test_pinecone_real_operations_and_retry_fallback(tmp_path: Path, monkeypatch):
    """Verify full Pinecone upsert, update, filtered query, delete, dimension validation, and retries."""
    import math
    import sys
    from app.core.config import settings
    from app.metadata.vector import PINECONE_EMBEDDING_DIM, compute_dense_embedding

    class _FakeIndex:
        def __init__(self):
            self.vectors = {}
            self.fail_times = 0
            self.force_query_fail = False

        def upsert(self, vectors, namespace=None):
            if self.fail_times > 0:
                self.fail_times -= 1
                raise TimeoutError("transient timeout")
            for item in vectors:
                self.vectors[item["id"]] = {
                    "values": list(item["values"]),
                    "metadata": dict(item.get("metadata") or {}),
                    "namespace": namespace,
                }

        def update(self, id, set_metadata, namespace=None):
            if id in self.vectors:
                self.vectors[id]["metadata"].update(set_metadata)

        def fetch(self, ids, namespace=None):
            return {"vectors": {i: self.vectors[i] for i in ids if i in self.vectors}}

        def query(self, vector, top_k=5, include_metadata=True, filter=None, namespace=None):
            if self.force_query_fail:
                raise RuntimeError("pinecone query timeout")
            from app.metadata.vector import _matches_metadata_filter
            scored = []
            for vid, data in self.vectors.items():
                if not _matches_metadata_filter(data["metadata"], filter):
                    continue
                sim = sum(a * b for a, b in zip(vector, data["values"]))
                scored.append({"id": vid, "score": sim, "metadata": data["metadata"]})
            scored.sort(key=lambda x: x["score"], reverse=True)
            return {"matches": scored[:top_k]}

        def delete(self, ids=None, delete_all=False, namespace=None):
            if delete_all:
                self.vectors.clear()
            elif ids:
                for i in ids:
                    self.vectors.pop(i, None)

    fake_index = _FakeIndex()
    fake_pinecone = type(sys)("pinecone")

    class _FakeClient:
        def __init__(self, api_key):
            self.api_key = api_key

        def describe_index(self, name):
            return {"dimension": PINECONE_EMBEDDING_DIM, "metric": "cosine"}

        def Index(self, name):
            return fake_index

    fake_pinecone.Pinecone = _FakeClient
    monkeypatch.setitem(sys.modules, "pinecone", fake_pinecone)
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "pcsk_valid_mock_key")
    monkeypatch.setattr(settings, "PINECONE_INDEX", "saas-metadata-index")

    svc = VectorMetadataService(LocalVectorDatabase(persistence_path=tmp_path / "pc_local.json"))
    assert svc.is_pinecone_active is True
    assert svc.get_status()["provider"] == "pinecone"
    assert svc.get_status()["embedding_dimension"] == PINECONE_EMBEDDING_DIM

    # Validate L2-normalized dense embeddings
    emb = compute_dense_embedding("payroll salary compensation")
    assert len(emb) == PINECONE_EMBEDDING_DIM
    assert abs(math.sqrt(sum(v * v for v in emb)) - 1.0) < 0.01

    # Transient upsert retry succeeds cleanly
    fake_index.fail_times = 1
    assert svc.index_file("pc_1", {"name": "q4_payroll_salaries.xlsx", "sensitivity_tier": "HIGH_RISK", "sensitivity_score": 90, "sharing_scope": "external"}) is True
    assert svc.index_file("pc_2", {"name": "q3_payroll_bonus.xlsx", "sensitivity_tier": "SENSITIVE", "sensitivity_score": 45, "sharing_scope": "internal"}) is True
    assert svc.index_file("pc_3", {"name": "team_holiday_menu.pdf", "sensitivity_tier": "SAFE", "sensitivity_score": 0, "sharing_scope": "internal"}) is True
    assert "pc_1" in fake_index.vectors
    assert svc.get_status()["retry_count"] >= 1

    # Query with metadata filter returns matching HIGH_RISK/SENSITIVE payroll docs
    filtered = svc.query_similar_vectors("payroll salary", top_k=5, metadata_filter={"sensitivity_tier": "SENSITIVE"})
    assert len(filtered) == 1
    assert filtered[0]["file_id"] == "pc_2"

    # Update metadata syncs to Pinecone
    svc.update_file_metadata("pc_3", {"sharing_scope": "external"})
    assert fake_index.vectors["pc_3"]["metadata"]["sharing_scope"] == "external"

    # Graceful query fallback to local store if Pinecone throws
    fake_index.force_query_fail = True
    fallback_matches = svc.search_similar("pc_1", top_k=2)
    assert len(fallback_matches) >= 1
    assert svc.get_status()["last_error"] is not None

    # Delete and clear
    fake_index.force_query_fail = False
    assert svc.delete_file("pc_3") is True
    assert "pc_3" not in fake_index.vectors
    svc.clear_all()
    assert len(fake_index.vectors) == 0

    # Dimension mismatch rejects Pinecone init safely
    class _WrongDimClient(_FakeClient):
        def describe_index(self, name):
            return {"dimension": 1536, "metric": "cosine"}

    fake_pinecone.Pinecone = _WrongDimClient
    svc_bad_dim = VectorMetadataService(LocalVectorDatabase(persistence_path=tmp_path / "pc_bad.json"))
    assert svc_bad_dim.is_pinecone_active is False
    assert "1536" in (svc_bad_dim.get_status()["last_error"] or "")


@pytest.mark.asyncio
async def test_pinecone_installed_sdk_and_mongodb_recovery_after_outage(db, tmp_path: Path, monkeypatch):
    """Verify real installed pinecone package API shape and MongoDB hydration recovery after container restart."""
    import pinecone
    from app.core.config import settings

    # Verify real installed Pinecone SDK constructs Index without external credentials
    client_cls = getattr(pinecone, "Pinecone", None)
    assert callable(client_cls)
    real_pc = client_cls(api_key="dummy-local-validation")
    real_idx = real_pc.Index(host="https://example.pinecone.io")
    for op in ("upsert", "query", "update", "fetch", "delete"):
        assert callable(getattr(real_idx, op))

    # Populate MongoDB files collection as durable source of truth
    await db.files.insert_many([
        {
            "file_id": "rec_m1",
            "name": "executive_payroll_q4.xlsx",
            "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "sensitivity_tier": "HIGH_RISK",
            "sensitivity_score": 85,
            "sharing_scope": "external",
            "analysis_status": "COMPLETED",
            "available": True,
        },
        {
            "file_id": "rec_m2",
            "name": "payroll_bonuses_q3.xlsx",
            "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "sensitivity_tier": "SENSITIVE",
            "sensitivity_score": 45,
            "sharing_scope": "internal",
            "analysis_status": "COMPLETED",
            "available": True,
        },
    ])

    # Simulate cold container restart with Pinecone unavailable -> MongoDB fallback restores similarity search
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "")
    recovered_svc = VectorMetadataService(LocalVectorDatabase(persistence_path=tmp_path / "ephemeral_empty.json"))
    assert recovered_svc.local.count() == 0
    hydrated = await recovered_svc.hydrate_from_mongodb(db)
    assert hydrated == 2
    matches = recovered_svc.search_similar("rec_m1", top_k=2)
    assert len(matches) == 1
    assert matches[0]["file_id"] == "rec_m2"


def test_pinecone_auto_create_metadata_preservation_and_reconnection(tmp_path: Path, monkeypatch):
    """Verify serverless auto-create, source/relationship metadata preservation, filtering, secret scrubbing, and reconnection."""
    import sys
    from app.core.config import settings
    from app.metadata.vector import PINECONE_EMBEDDING_DIM

    created_indexes = []
    vectors_store = {}
    state = {"has_index": False, "init_fail": False, "query_fail": False}

    class _ServerlessSpec:
        def __init__(self, cloud, region):
            self.cloud = cloud
            self.region = region

    class _ManagedIndex:
        def upsert(self, vectors, namespace=None):
            for item in vectors:
                vectors_store[item["id"]] = {
                    "values": list(item["values"]),
                    "metadata": dict(item.get("metadata") or {}),
                    "namespace": namespace,
                }

        def fetch(self, ids, namespace=None):
            return {"vectors": {i: vectors_store[i] for i in ids if i in vectors_store}}

        def query(self, vector, top_k=5, include_metadata=True, filter=None, namespace=None):
            if state["query_fail"]:
                raise RuntimeError("transient connection drop pcsk_secret_token_leaked")
            from app.metadata.vector import _matches_metadata_filter
            scored = []
            for vid, data in vectors_store.items():
                if not _matches_metadata_filter(data["metadata"], filter):
                    continue
                sim = sum(a * b for a, b in zip(vector, data["values"]))
                scored.append({"id": vid, "score": sim, "metadata": data["metadata"]})
            scored.sort(key=lambda x: x["score"], reverse=True)
            return {"matches": scored[:top_k]}

        def describe_index_stats(self):
            if state["query_fail"]:
                raise RuntimeError("stats unreachable pcsk_secret_token_leaked")
            return {
                "total_vector_count": len(vectors_store),
                "namespaces": {"saas-metadata": {"vector_count": len(vectors_store)}},
            }

    class _AutoProvisionClient:
        def __init__(self, api_key):
            if state["init_fail"]:
                raise ConnectionError(f"Upstream unavailable for {api_key}")

        def has_index(self, name):
            return state["has_index"]

        def create_index(self, name, dimension, metric, spec):
            created_indexes.append((name, dimension, metric, spec.cloud, spec.region))
            state["has_index"] = True

        def describe_index(self, name):
            return {"dimension": PINECONE_EMBEDDING_DIM, "metric": "cosine"}

        def Index(self, name):
            return _ManagedIndex()

    fake_pinecone = type(sys)("pinecone")
    fake_pinecone.Pinecone = _AutoProvisionClient
    fake_pinecone.ServerlessSpec = _ServerlessSpec
    monkeypatch.setitem(sys.modules, "pinecone", fake_pinecone)
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "pcsk_secret_token_leaked")
    monkeypatch.setattr(settings, "PINECONE_INDEX", "saas-metadata-index")
    monkeypatch.setattr(settings, "PINECONE_CLOUD", "aws")
    monkeypatch.setattr(settings, "PINECONE_REGION", "us-east-1")
    monkeypatch.setattr(settings, "PINECONE_AUTO_CREATE_INDEX", True)

    # 1. Transient init failure -> graceful fallback & secret scrubbing
    state["init_fail"] = True
    svc = VectorMetadataService(
        LocalVectorDatabase(persistence_path=tmp_path / "reconnect.json"),
        reconnect_interval_seconds=0.0,
    )
    assert svc.get_status()["provider"] == "local_vector_db"
    assert svc.get_status()["fallback_active"] is True
    assert svc.get_status()["status"] == "error"
    assert "pcsk_secret_token_leaked" not in str(svc.get_status())

    # 2. Upstream recovers -> automatic reconnection auto-creates serverless index
    state["init_fail"] = False
    items = [
        (
            "gd_1",
            {
                "name": "q4_payroll_master.xlsx",
                "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "source": "google_drive",
                "folder_id": "folder_fin_01",
                "sensitivity_tier": "HIGH_RISK",
                "sensitivity_score": 90,
                "sharing_scope": "external",
                "analysis_status": "COMPLETED",
                "entities_summary": [{"entity_type": "US_SSN", "count": 5}],
                "historical_access_count": 12,
                "historical_download_count": 4,
            },
        ),
        (
            "od_1",
            {
                "name": "q4_payroll_sharepoint.xlsx",
                "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "source": "onedrive",
                "drive_id": "drive_hr_02",
                "sensitivity_tier": "SENSITIVE",
                "sensitivity_score": 45,
                "sharing_scope": "internal",
                "analysis_status": "COMPLETED",
                "entities_summary": [{"entity_type": "EMAIL_ADDRESS", "count": 8}],
                "historical_access_count": 3,
                "historical_download_count": 1,
            },
        ),
    ]
    assert svc.index_files_batch(items) == 2
    assert len(created_indexes) == 1
    assert created_indexes[0] == ("saas-metadata-index", PINECONE_EMBEDDING_DIM, "cosine", "aws", "us-east-1")
    assert svc.get_status()["provider"] == "pinecone"
    assert svc.get_status()["fallback_active"] is False

    # Preserve multi-cloud source, container lineage, and entity types (never raw PII values)
    gd_meta = vectors_store["gd_1"]["metadata"]
    assert gd_meta["source"] == "google_drive"
    assert gd_meta["container_id"] == "folder_fin_01"
    assert gd_meta["entity_types"] == ["US_SSN"]
    assert "raw_text" not in gd_meta

    # Metadata filtering by source & entity_types
    od_matches = svc.query_similar_vectors("payroll xlsx", top_k=5, metadata_filter={"source": "onedrive"})
    assert len(od_matches) == 1
    assert od_matches[0]["file_id"] == "od_1"
    assert od_matches[0]["source"] == "onedrive"
    assert od_matches[0]["container_id"] == "drive_hr_02"

    # 3. Runtime outage degrades provider truthfully to local_vector_db while keeping search alive
    state["query_fail"] = True
    degraded_matches = svc.search_similar("gd_1", top_k=2, metadata_filter={"source": "onedrive"})
    assert len(degraded_matches) == 1
    assert degraded_matches[0]["file_id"] == "od_1"
    degraded_status = svc.get_status()
    assert degraded_status["provider"] == "local_vector_db"
    assert degraded_status["fallback_active"] is True
    assert degraded_status["status"] == "error"
    assert "pcsk_secret_token_leaked" not in str(degraded_status)

    # 4. Probe recovery restores active provider cleanly with vector count
    state["query_fail"] = False
    recovered_status = svc.probe_connection()
    assert recovered_status["provider"] == "pinecone"
    assert recovered_status["status"] == "connected"
    assert recovered_status["verified"] is True
    assert recovered_status["pinecone_vector_count"] == 2


@pytest.mark.asyncio
async def test_similar_files_api_source_filtering(client, db):
    """Verify /api/files/{file_id}/similar preserves source metadata and filters by source."""
    from conftest import create_user, login

    await create_user("sim-admin", role="ADMIN")
    token = (await login(client, "sim-admin"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    await db.files.insert_many([
        {
            "file_id": "sim_target",
            "name": "budget_2026_payroll.xlsx",
            "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "source": "google_drive",
            "folder_id": "fld-1",
            "sensitivity_tier": "HIGH_RISK",
            "sensitivity_score": 80,
            "sharing_scope": "external",
            "analysis_status": "COMPLETED",
            "available": True,
        },
        {
            "file_id": "sim_od",
            "name": "budget_2026_bonus.xlsx",
            "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "source": "onedrive",
            "drive_id": "drv-1",
            "sensitivity_tier": "SENSITIVE",
            "sensitivity_score": 40,
            "sharing_scope": "internal",
            "analysis_status": "COMPLETED",
            "available": True,
        },
        {
            "file_id": "sim_gd",
            "name": "budget_2026_summary.xlsx",
            "mime_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "source": "google_drive",
            "folder_id": "fld-1",
            "sensitivity_tier": "SENSITIVE",
            "sensitivity_score": 35,
            "sharing_scope": "internal",
            "analysis_status": "COMPLETED",
            "available": True,
        },
    ])

    resp = await client.get("/api/files/sim_target/similar?source=onedrive", headers=headers)
    assert resp.status_code == 200, resp.text
    rows = resp.json()
    assert len(rows) == 1
    assert rows[0]["file_id"] == "sim_od"
    assert rows[0]["source"] == "onedrive"
    assert rows[0]["container_id"] == "drv-1"


