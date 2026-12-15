"""Tests for Phase 1 Base Paper Implementation:
Offline cloud content analysis, unified extraction, vector indexing, and risk integration.
"""

from datetime import datetime, timedelta, timezone
import io
from unittest.mock import AsyncMock, MagicMock
import zipfile

import pytest

from app.metadata.vector import (
    LocalVectorDatabase,
    VectorMetadataService,
    build_metadata_vector_text,
)
from app.privacy.extractors import (
    ContentExtractionError,
    extract_file_content,
)
from app.privacy.schemas import PrivacyFindingModel
from app.services.offline_analysis import run_offline_analysis, get_offline_analysis_summary


@pytest.fixture(autouse=True)
def mock_drive_download(monkeypatch):
    """Ensure tests never invoke real network Google Drive calls."""
    monkeypatch.setattr(
        "app.services.offline_analysis.drive_service.download_file",
        lambda fid: (io.BytesIO(b"Sample document text with test data"), "text/plain"),
    )


def _create_synthetic_docx(text: str) -> bytes:
    """Create a minimal valid DOCX archive in-memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>"
            f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"
            "</w:body>"
            "</w:document>"
        )
        zf.writestr("word/document.xml", xml)
    return buf.getvalue()


def _create_synthetic_xlsx(shared_strings: list[str]) -> bytes:
    """Create a minimal valid XLSX archive in-memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        si_elements = "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
        ss_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{si_elements}</sst>'
        )
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
            "</sheetData>"
            "</worksheet>"
        )
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


class TestContentExtractors:
    def test_extract_plain_text(self):
        sample = b"Confidential memo: Internal audit results 2026."
        text, engine, count = extract_file_content(sample, "memo.txt")
        assert "Internal audit results" in text
        assert engine == "text_extractor"
        assert count == 1

    def test_extract_csv(self):
        sample = b"Name,Email,Department\nAlice,alice@corp.com,Finance\nBob,bob@corp.com,HR"
        text, engine, count = extract_file_content(sample, "employees.csv")
        assert "alice@corp.com" in text
        assert "Finance" in text

    def test_extract_docx(self):
        payload = _create_synthetic_docx("Confidential Strategy Document: Project Titan")
        text, engine, count = extract_file_content(payload, "strategy.docx")
        assert "Project Titan" in text
        assert engine == "docx_extractor"

    def test_extract_xlsx(self):
        payload = _create_synthetic_xlsx(["Customer Name", "CreditCard", "AccountID"])
        text, engine, count = extract_file_content(payload, "ledger.xlsx")
        assert "Customer Name" in text
        assert "CreditCard" in text
        assert engine == "xlsx_extractor"

    def test_extract_xlsx_numeric_cells_for_pii_scanning(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0"?><worksheet '
                'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<sheetData><row r='1'>"
                "<c r='A1' t='n'><v>4111222233334444</v></c>"
                "<c r='A2' t='n'><v>123456789012</v></c>"
                "</row></sheetData></worksheet>",
            )

        text, engine, _ = extract_file_content(buffer.getvalue(), "numeric_ids.xlsx")
        assert "4111222233334444" in text
        assert "123456789012" in text
        assert engine == "xlsx_extractor"

    def test_extract_jsonl_and_refuse_silent_text_truncation(self, monkeypatch):
        from app.core.config import settings
        from app.privacy.extractors import ContentExtractionError

        text, engine, _ = extract_file_content(
            b'{"email":"user@example.com"}\n', "records.jsonl", "application/octet-stream"
        )
        assert "user@example.com" in text
        assert engine == "text_extractor"

        monkeypatch.setattr(settings, "PII_MAX_FILE_TEXT_LENGTH", 8)
        with pytest.raises(ContentExtractionError, match="configured file-analysis limit"):
            extract_file_content(b"prefix 4111222233334444", "long.txt")

    def test_extract_empty_payload(self):
        text, engine, count = extract_file_content(b"", "empty.txt")
        assert text == ""
        assert engine == "empty"


class TestVectorMetadataService:
    def test_vector_metadata_text_generation(self):
        meta = {
            "name": "Q3_financial_audit.xlsx",
            "sensitivity_tier": "HIGH_RISK",
            "sensitivity_score": 85,
            "entities_summary": [{"entity_type": "CREDIT_CARD"}, {"entity_type": "IBAN_CODE"}],
            "sharing_scope": "shared_domain",
            "source": "google_drive",
        }
        vec_text = build_metadata_vector_text(meta)
        assert "financial" in vec_text
        assert "audit" in vec_text
        assert "tier_high_risk" in vec_text
        assert "score_bucket_80" in vec_text
        assert "entity_credit_card" in vec_text
        assert "entity_iban_code" in vec_text
        assert "scope_shared_domain" in vec_text

    def test_local_vector_db_similarity_search(self):
        db = LocalVectorDatabase()
        db.insert("f1", "financial tax audit high_risk credit_card", {"name": "Tax.xlsx", "sensitivity_tier": "HIGH_RISK"})
        db.insert("f2", "financial revenue report sensitive", {"name": "Revenue.xlsx", "sensitivity_tier": "SENSITIVE"})
        db.insert("f3", "vacation holiday schedule safe calendar", {"name": "Holidays.pdf", "sensitivity_tier": "SAFE"})

        service = VectorMetadataService(db)
        results = service.search_similar("f1", top_k=2)

        assert len(results) >= 1
        top_match = results[0]
        assert top_match["file_id"] == "f2"
        assert top_match["similarity"] > 0
        assert top_match["name"] == "Revenue.xlsx"

    def test_vector_service_graceful_fallback(self):
        db = LocalVectorDatabase()
        service = VectorMetadataService(db)
        status = service.get_status()
        assert status["provider"] == "local_vector_db"
        assert status["total_indexed"] == 0


class TestOfflineAnalysisPipeline:
    def test_analysis_heartbeat_distinguishes_live_and_interrupted_jobs(self):
        from app.services.offline_analysis import _job_is_stale

        now = datetime.now(timezone.utc)
        assert not _job_is_stale({"heartbeat_at": now - timedelta(seconds=30)}, now)
        assert _job_is_stale({"heartbeat_at": now - timedelta(seconds=121)}, now)
        assert _job_is_stale({"started_at": now - timedelta(minutes=16)}, now)

    def test_ocr_error_preserves_actionable_reason(self, monkeypatch):
        from app.privacy.ocr import OCRInputError

        def fail_ocr(*args):
            raise OCRInputError("Password-protected PDFs are not supported.")

        monkeypatch.setattr("app.privacy.extractors.extract_document_text", fail_ocr)
        with pytest.raises(ContentExtractionError, match="Password-protected"):
            extract_file_content(b"pdf", "locked.pdf")

    @pytest.mark.asyncio
    async def test_archives_are_reported_as_unscanned_without_download(self, db, monkeypatch):
        await db.files.insert_one({"file_id": "archive", "name": "dataset.zip", "analysis_status": "FAILED", "available": True})
        def unexpected_download(*args):
            raise AssertionError("Archive must not be downloaded")

        monkeypatch.setattr("app.services.offline_analysis.drive_service.download_file", unexpected_download)
        result = await run_offline_analysis(user_id="admin", force_reanalyze=True)
        stored = await db.files.find_one({"file_id": "archive"})
        assert result["skipped"] == 1
        assert stored["analysis_status"] == "UNSUPPORTED"
        assert stored.get("sensitivity_score") is None

    @pytest.mark.asyncio
    async def test_run_offline_analysis_incremental_skipping(self, monkeypatch):
        now = datetime.now(timezone.utc)
        earlier = now - timedelta(hours=2)

        file_unchanged = {
            "file_id": "file-101",
            "name": "Audit.txt",
            "mime_type": "text/plain",
            "analysis_status": "COMPLETED",
            "modified_time": earlier,
            "last_analyzed_at": now,
            "sensitivity_score": 75,
            "sensitivity_tier": "HIGH_RISK",
        }

        mock_db = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.batch_size.return_value = mock_cursor
        mock_cursor.__aiter__.return_value = [file_unchanged]
        mock_db.files.find = MagicMock(return_value=mock_cursor)
        mock_db.files.count_documents = AsyncMock(return_value=1)
        mock_db.files.update_one = AsyncMock()

        monkeypatch.setattr("app.services.offline_analysis.get_database", lambda: mock_db)

        result = await run_offline_analysis(user_id="admin-1")
        assert result["total"] == 1
        assert result["skipped"] == 1
        assert result["processed"] == 0
        assert result["high_risk_count"] == 1
        mock_db.files.update_one.assert_not_called()

    @pytest.mark.asyncio
    async def test_run_offline_analysis_processes_new_file(self, monkeypatch):
        now = datetime.now(timezone.utc)
        file_new = {
            "file_id": "file-202",
            "name": "customers.csv",
            "mime_type": "text/csv",
            "analysis_status": "PENDING",
            "modified_time": now,
            "last_analyzed_at": None,
        }

        mock_db = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.batch_size.return_value = mock_cursor
        mock_cursor.__aiter__.return_value = [file_new]
        mock_db.files.find = MagicMock(return_value=mock_cursor)
        mock_db.files.count_documents = AsyncMock(return_value=1)
        mock_db.files.update_one = AsyncMock()

        content = io.BytesIO(b"Contact: user@company.com with phone +1234567890")
        monkeypatch.setattr("app.services.offline_analysis.get_database", lambda: mock_db)
        monkeypatch.setattr(
            "app.services.offline_analysis.drive_service.download_file",
            lambda fid: (content, "text/csv"),
        )

        mock_finding = PrivacyFindingModel(
            finding_id="f-new-1",
            user_id="admin-1",
            file_id="file-202",
            sensitivity_score=30,
            category="SENSITIVE",
            engine="regex",
            entities=[],
        )
        monkeypatch.setattr(
            "app.services.offline_analysis.analyze_text",
            AsyncMock(return_value=mock_finding),
        )

        result = await run_offline_analysis(user_id="admin-1")
        assert result["total"] == 1
        assert result["processed"] == 1
        assert result["skipped"] == 0
        assert result["sensitive_count"] == 1
        mock_db.files.update_one.assert_called_once()
        update_args = mock_db.files.update_one.call_args[0]
        assert update_args[0] == {"file_id": "file-202"}
        assert update_args[1]["$set"]["analysis_status"] == "COMPLETED"
        assert update_args[1]["$set"]["sensitivity_score"] == 30
        assert update_args[1]["$set"]["sensitivity_tier"] == "SENSITIVE"

    @pytest.mark.asyncio
    async def test_get_offline_analysis_summary(self, monkeypatch):
        mock_db = MagicMock()
        mock_db.files.count_documents = AsyncMock(side_effect=[10, 8, 1, 1, 0, 3, 1])
        last_doc = [{"last_analyzed_at": datetime.now(timezone.utc)}]
        mock_cursor = MagicMock()
        mock_cursor.sort = MagicMock(return_value=mock_cursor)
        mock_cursor.limit = MagicMock(return_value=mock_cursor)
        mock_cursor.to_list = AsyncMock(return_value=last_doc)
        mock_db.files.find = MagicMock(return_value=mock_cursor)

        monkeypatch.setattr("app.services.offline_analysis.get_database", lambda: mock_db)

        summary = await get_offline_analysis_summary()
        assert summary["total"] == 10
        assert summary["completed"] == 8
        assert summary["pending"] == 1
        assert summary["failed"] == 1
        assert summary["sensitive_count"] == 3
        assert summary["high_risk_count"] == 1
        assert summary["last_analysis_time"] is not None
        assert "vector_status" in summary

    @pytest.mark.asyncio
    async def test_retry_failed_jobs_scheduler_and_context_baseline(self, db, monkeypatch):
        from app.services.offline_analysis import periodic_offline_scheduler, retry_failed_analysis_jobs

        now = datetime.now(timezone.utc)
        await db.behavior_profiles.insert_one({
            "user_id": "owner@company.org",
            "last_activity_timestamp": now - timedelta(hours=1),
            "ewma": {w: 1.0 for w in ["30m", "1h", "2h", "8h", "1d", "7d", "30d", "90d"]},
        })
        await db.files.insert_many([
            {
                "file_id": "fail-1",
                "name": "q4_payroll.txt",
                "mime_type": "text/plain",
                "source": "google_drive",
                "owner_email": "owner@company.org",
                "analysis_status": "FAILED",
                "available": True,
                "modified_time": now,
            },
            {
                "file_id": "ok-1",
                "name": "notes.txt",
                "mime_type": "text/plain",
                "source": "google_drive",
                "owner_email": "owner@company.org",
                "analysis_status": "COMPLETED",
                "last_analyzed_at": now + timedelta(minutes=1),
                "modified_time": now,
                "available": True,
            },
        ])
        await db.events.insert_many([
            {
                "event_id": "ev-h1",
                "user_id": "alice@company.org",
                "action": "DOWNLOAD",
                "resource_id": "fail-1",
                "timestamp": now,
            },
            {
                "event_id": "ev-h2",
                "user_id": "alice@company.org",
                "action": "SHARE",
                "resource_id": "fail-1",
                "metadata": {"external_recipients": ["partner@outside.io"], "sharing_scope": "external"},
                "timestamp": now,
            },
        ])

        monkeypatch.setattr(
            "app.services.offline_analysis.drive_service.download_file",
            lambda fid: (io.BytesIO(b"Employee SSN 123-45-6789 password=Secret9!"), "text/plain"),
        )

        # Retry ONLY failed files -> ok-1 untouched, fail-1 reanalyzed with context
        retry_res = await retry_failed_analysis_jobs(user_id="admin-1", background=False)
        assert retry_res["total"] == 1
        assert retry_res["processed"] == 1

        updated = await db.files.find_one({"file_id": "fail-1"})
        assert updated["analysis_status"] == "COMPLETED"
        assert updated["historical_download_count"] == 1
        assert updated["historical_share_count"] == 1
        assert updated["sharing_scope"] == "external"
        assert "partner@outside.io" in updated["external_recipients"]

        baseline_doc = await db.offline_baselines.find_one({"file_id": "fail-1"})
        assert baseline_doc is not None
        assert "123-45-6789" not in str(baseline_doc)

        prof = await db.behavior_profiles.find_one({"user_id": "owner@company.org"})
        assert "fail-1" in (prof.get("offline_sensitive_files") or [])

        # Periodic scheduler processes PENDING files cleanly and exits when stop_event is set
        await db.files.insert_one({
            "file_id": "sched-1",
            "name": "scheduled_brief.txt",
            "mime_type": "text/plain",
            "source": "google_drive",
            "analysis_status": "PENDING",
            "available": True,
            "modified_time": now,
        })
        import asyncio
        stop_ev = asyncio.Event()
        task = asyncio.create_task(periodic_offline_scheduler(interval_seconds=60, stop_event=stop_ev))
        await asyncio.sleep(0.05)
        stop_ev.set()
        await task
        sched_doc = await db.files.find_one({"file_id": "sched-1"})
        assert sched_doc["analysis_status"] == "COMPLETED"
