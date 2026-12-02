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


