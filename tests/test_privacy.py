"""Privacy/PII tests: detection, derived-only storage and ownership."""

import pytest

from app.privacy.presidio_analyzer import (
    RegexAnalyzerEngine,
    get_engine_name,
    get_privacy_engine_status,
    reset_analyzer,
)
from app.privacy.ocr import get_ocr_status
from app.privacy.schemas import PrivacyAnalysisRequest
from app.privacy.sensitivity import (
    calculate_sensitivity_score,
    classify_entity_sensitivity,
    determine_risk_category,
)
from app.privacy.service import analyze_text
from conftest import create_user, login


@pytest.mark.asyncio
async def test_file_findings_response_excludes_mongo_object_id(client, db):
    await create_user("finding-admin", role="ADMIN")
    headers = {"Authorization": f"Bearer {(await login(client, 'finding-admin'))['access_token']}"}
    await db.files.insert_one({"file_id": "finding-file", "available": True})
    await db.pii_findings.insert_one({"file_id": "finding-file", "finding_id": "finding-1"})
    response = await client.get("/api/files/finding-file/pii-findings", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()[0]["finding_id"] == "finding-1"
    assert "_id" not in response.json()[0]


def require_local_ocr() -> None:
    """Skip image-recognition tests when Tesseract is not installed locally."""
    status = get_ocr_status()
    if not status.get("available"):
        pytest.skip(status.get("reason", "Tesseract OCR is unavailable"))


@pytest.mark.asyncio
async def test_background_ocr_job_returns_result_and_protects_ownership(client, db):
    import asyncio
    import pymupdf

    await create_user("ocr-job-owner")
    await create_user("ocr-job-other")
    owner_token = (await login(client, "ocr-job-owner"))["access_token"]
    other_token = (await login(client, "ocr-job-other"))["access_token"]
    owner = {"Authorization": f"Bearer {owner_token}"}
    other = {"Authorization": f"Bearer {other_token}"}
    doc = pymupdf.open()
    doc.new_page().insert_text((50, 50), "Contact synthetic@example.com")
    content = doc.tobytes()
    doc.close()
    response = await client.post("/api/privacy/scan-ocr/jobs", headers=owner,
                                 files={"upload": ("sample.pdf", content, "application/pdf")})
    assert response.status_code == 202, response.text
    job_id = response.json()["job_id"]
    path = f"/api/privacy/scan-ocr/jobs/{job_id}"
    assert (await client.get(path, headers=other)).status_code == 404
    for _ in range(200):
        result = (await client.get(path, headers=owner)).json()
        if result["status"] != "RUNNING":
            break
        await asyncio.sleep(0.05)
    assert result["status"] == "COMPLETED", result
    assert result["result"]["finding"]["sensitivity_score"] > 0
    assert "synthetic@example.com" not in str(await db.ocr_jobs.find_one({"job_id": job_id}))


def test_privacy_engine_status_never_claims_availability_without_probe():
    reset_analyzer()
    unprobed = get_privacy_engine_status(initialize=False)
    assert unprobed["available"] is False
    assert unprobed["initialized"] is False
    assert unprobed["status"] == "unavailable"

    probed = get_privacy_engine_status(initialize=True)
    assert probed["available"] is True
    assert probed["initialized"] is True
    assert probed["active"] in {"regex", "presidio"}
    assert probed["status"] in {"regex", "presidio"}
    assert probed["checked_at"]


def test_regex_engine_detects_identifiers():
    engine = RegexAnalyzerEngine()
    results = engine.analyze(
        "email jane@example.com ssn 123-45-6789 password: hunter2 "
        "card 4111 1111 1111 1111 ip 10.0.0.5 phone +91 98765 43210"
    )
    types = {item.entity_type for item in results}
    assert "EMAIL_ADDRESS" in types
    assert "US_SSN" in types
    assert "PASSWORD" in types
    assert "CREDIT_CARD" in types
    assert "IP_ADDRESS" in types
    assert "PHONE_NUMBER" in types


def test_regex_fallback_detects_contextual_person_and_date_without_bare_number_false_positive():
    engine = RegexAnalyzerEngine()
    text = (
        "Hi Sheila Anoma, call +26 28.246 0883 on 18th October 1982. "
        "Account reference 12345-67890 is not a phone number."
    )
    findings = engine.analyze(text)
    by_type = {item.entity_type: text[item.start:item.end] for item in findings}
    assert by_type["PERSON"] == "Sheila Anoma"
    assert by_type["DATE_TIME"] == "18th October 1982"
    assert by_type["PHONE_NUMBER"] == "+26 28.246 0883"
    assert "12345-67890" not in by_type.values()


def test_phone_detector_rejects_short_north_american_country_code_number():
    engine = RegexAnalyzerEngine()
    valid = "Call +1-202-555-0129 or +44 20 7946 0958."
    valid_numbers = [
        valid[item.start:item.end]
        for item in engine.analyze(valid)
        if item.entity_type == "PHONE_NUMBER"
    ]
    assert "+1-202-555-0129" in valid_numbers
    assert "+44 20 7946 0958" in valid_numbers

    invalid = "Reference +1 234 5678 should not be classified as a phone number."
    assert not [
        item for item in engine.analyze(invalid)
        if item.entity_type == "PHONE_NUMBER"
    ]


def test_phone_detector_uses_contact_desk_and_reached_context():
    engine = RegexAnalyzerEngine()
    samples = (
        "Claimant record reached (650) 555-0148.",
        "Regional desk (408) 555-0177 and compliance@example.org.",
    )
    for text in samples:
        assert any(item.entity_type == "PHONE_NUMBER" for item in engine.analyze(text))


def test_crf_sequence_spans_keep_assigned_label_confidence(monkeypatch):
    from app.privacy import crf_person

    class FakeTagger:
        def tag(self, _features):
            return ["O", "B-PHONE_NUMBER", "I-PHONE_NUMBER", "I-PHONE_NUMBER"]

        def marginal(self, label, position):
            assert label in {"O", "B-PHONE_NUMBER", "I-PHONE_NUMBER"}
            return {1: 0.99, 2: 0.96, 3: 0.98}.get(position, 1.0)

    monkeypatch.setattr(crf_person, "_tagger", lambda: FakeTagger())
    spans = crf_person.recognize_pii_spans("Call 202 555 0199")

    assert spans == [("PHONE_NUMBER", 5, 17)]
    assert spans.confidences[("PHONE_NUMBER", 5, 17)] == 0.96


def test_regex_fallback_detects_month_two_digit_year_format():
    engine = RegexAnalyzerEngine()
    text = "The policy was issued in November/90 and reviewed later."
    dates = [
        text[item.start:item.end]
        for item in engine.analyze(text)
        if item.entity_type == "DATE_TIME"
    ]
    assert dates == ["November/90"]


def test_person_regex_is_fallback_only_when_sequence_model_is_available(monkeypatch):
    from app.privacy import presidio_analyzer

    # An available sequence model returning no names should prevent the broad
    # fallback pattern from labeling ordinary prose as a person.
    monkeypatch.setattr(presidio_analyzer, "recognize_pii_spans", lambda _text: [])
    text = "Dear Customer Support, please contact the help desk."
    assert not [
        item for item in RegexAnalyzerEngine().analyze(text)
        if item.entity_type == "PERSON"
    ]

    role_text = (
        "Billing contact Grace Kelly (206) 555-0166. "
        "Helpdesk agent Chloe Diaz +1-617-555-0129."
    )
    role_people = [
        role_text[item.start:item.end]
        for item in RegexAnalyzerEngine().analyze(role_text)
        if item.entity_type == "PERSON"
    ]
    assert role_people == ["Grace Kelly", "Chloe Diaz"]

    # When the optional model is unavailable, keep the contextual fallback.
    monkeypatch.setattr(presidio_analyzer, "recognize_pii_spans", lambda _text: None)
    text = "Hi Sheila Anoma, please call our office."
    people = [
        text[item.start:item.end]
        for item in RegexAnalyzerEngine().analyze(text)
        if item.entity_type == "PERSON"
    ]
    assert people == ["Sheila Anoma"]


def test_regex_person_detection_does_not_treat_section_headings_as_names():
    engine = RegexAnalyzerEngine()
    text = "Date: April 20th, 1941\nLocation: Hamilton Township\nNext Steps: review policy\nName: Avery Sample is assigned."
    people = [text[item.start:item.end] for item in engine.analyze(text) if item.entity_type == "PERSON"]
    assert people == ["Avery Sample"]


def test_regex_engine_is_deterministic_and_ignores_empty():
    engine = RegexAnalyzerEngine()
    assert engine.analyze("") == []
    first = engine.analyze("a@b.com")
    second = engine.analyze("a@b.com")
    assert [(i.entity_type, i.start, i.end) for i in first] == [
        (i.entity_type, i.start, i.end) for i in second
    ]


def test_auto_engine_respects_small_container_budget(monkeypatch):
    from app.privacy import presidio_analyzer as engine

    monkeypatch.setattr(engine.settings, "PII_ENGINE", "auto")
    monkeypatch.setattr(engine, "_container_memory_limit", lambda: 512 * 1024 ** 2)
    assert engine._create_engine().engine_name == "regex"
    assert "MemoryBudget" in engine._analyzer_error


def test_sensitivity_scoring():
    assert classify_entity_sensitivity("PASSWORD") == "HIGH"
    assert classify_entity_sensitivity("CREDIT_CARD") == "HIGH"
    assert classify_entity_sensitivity("EMAIL_ADDRESS") == "MODERATE"
    assert classify_entity_sensitivity("PHONE_NUMBER") == "MODERATE"
    assert classify_entity_sensitivity("PERSON") == "LOW"
    assert classify_entity_sensitivity("IP_ADDRESS") == "LOW"
    assert classify_entity_sensitivity("WHATEVER") == "UNKNOWN"
    assert calculate_sensitivity_score(0, 0, 0) == 0
    # Single high-sensitivity entity (e.g., 1 CREDIT_CARD) gives S = 10*1 = 10 (SAFE), not 60.
    assert calculate_sensitivity_score(1, 0, 0) == 10
    assert determine_risk_category(calculate_sensitivity_score(1, 0, 0)) == "SAFE"
    # Reaching HIGH_RISK (S >= 60) requires e.g. 6 HIGH entities or equivalent weighted total.
    assert calculate_sensitivity_score(6, 0, 0) == 60
    assert determine_risk_category(60) == "HIGH_RISK"
    assert calculate_sensitivity_score(10, 10, 10) == 100
    assert determine_risk_category(10) == "SAFE"
    assert determine_risk_category(30) == "SENSITIVE"
    assert determine_risk_category(60) == "HIGH_RISK"


@pytest.mark.asyncio
async def test_analyze_text_stores_only_derived_metadata(db):
    reset_analyzer()
    request = PrivacyAnalysisRequest(
        text="Contact jane@example.com about ssn 123-45-6789",
        file_id="file-1",
    )
    finding = await analyze_text(request, "owner-1")
    assert finding.user_id == "owner-1"
    assert finding.engine == get_engine_name()
    assert finding.sensitivity_score > 0
    assert finding.file_id == "file-1"
    assert not hasattr(finding, "text")

    stored = await db.pii_findings.find_one({"finding_id": finding.finding_id})
    assert stored is not None
    assert "jane@example.com" not in str(stored)
    assert "123-45-6789" not in str(stored)


@pytest.mark.asyncio
async def test_privacy_api_requires_authentication(client):
    response = await client.post("/api/privacy/analyze", json={"text": "a@b.com"})
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_privacy_api_assigns_server_side_owner(client, db):
    await create_user("privacy-user")
    token = (await login(client, "privacy-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = await client.post(
        "/api/privacy/analyze",
        json={"text": "password: letmein123 ssn 123-45-6789", "file_id": "f-1"},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["user_id"] == "privacy-user"
    assert body["category"] in {"SENSITIVE", "HIGH_RISK"}

    findings = await client.get("/api/privacy/findings", headers=headers)
    assert findings.status_code == 200
    assert [f["finding_id"] for f in findings.json()] == [body["finding_id"]]


@pytest.mark.asyncio
async def test_privacy_findings_are_isolated_between_users(client, db):
    await create_user("alice")
    await create_user("bob")
    alice_headers = {"Authorization": f"Bearer {(await login(client, 'alice'))['access_token']}"}
    bob_headers = {"Authorization": f"Bearer {(await login(client, 'bob'))['access_token']}"}

    created = await client.post(
        "/api/privacy/analyze", json={"text": "a@b.com"}, headers=alice_headers
    )
    assert created.status_code == 201
    finding_id = created.json()["finding_id"]

    bob_list = await client.get("/api/privacy/findings", headers=bob_headers)
    assert bob_list.status_code == 200
    assert bob_list.json() == []

    bob_direct = await client.get(f"/api/privacy/findings/{finding_id}", headers=bob_headers)
    assert bob_direct.status_code == 403


@pytest.mark.asyncio
async def test_only_admin_can_target_another_user(client, db):
    await create_user("admin-one", role="ADMIN")
    await create_user("target-one")
    await create_user("plain-one")
    admin_token = (await login(client, "admin-one"))["access_token"]
    user_token = (await login(client, "plain-one"))["access_token"]

    denied = await client.post(
        "/api/privacy/analyze?target_user_id=target-one",
        json={"text": "a@b.com"},
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert denied.status_code == 403

    allowed = await client.post(
        "/api/privacy/analyze?target_user_id=target-one",
        json={"text": "a@b.com"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert allowed.status_code == 201
    assert allowed.json()["user_id"] == "target-one"


@pytest.mark.asyncio
async def test_ocr_status_endpoint(client, db):
    await create_user("ocr-tester")
    token = (await login(client, "ocr-tester"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    resp = await client.get("/api/privacy/ocr-status", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "available" in data
    assert data["engine"] == "tesseract"
    assert "max_file_bytes" in data


@pytest.mark.asyncio
async def test_ocr_scan_end_to_end_with_pii_and_risk(client, db):
    import io
    from PIL import Image, ImageDraw

    require_local_ocr()

    await create_user("ocr-pipeline-user")
    token = (await login(client, "ocr-pipeline-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    img = Image.new("RGB", (600, 120), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((10, 40), "CONFIDENTIAL: patient.record@hospital.org SSN 123-45-6789", fill=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    image_bytes = buf.getvalue()

    files = {"upload": ("scanned_id.png", image_bytes, "image/png")}
    response = await client.post("/api/privacy/scan-ocr", files=files, headers=headers)
    assert response.status_code == 201, response.text
    data = response.json()

    assert "finding" in data
    finding = data["finding"]
    assert finding["user_id"] == "ocr-pipeline-user"
    assert finding["ocr_engine"] == "tesseract"
    assert finding["page_count"] == 1
    assert finding["file_type"] == "png"
    assert finding["sensitivity_score"] > 0
    entity_types = [e["entity_type"] for e in finding.get("entities", [])]
    assert any(e in entity_types for e in ("US_SSN", "EMAIL_ADDRESS"))

    # Verify risk assessment was executed
    assert "risk_assessment" in data
    if data["risk_assessment"]:
        assert "combined_score" in data["risk_assessment"]
        assert "risk_category" in data["risk_assessment"]

    # Verify original text/image is not stored in DB
    stored_finding = await db.pii_findings.find_one({"finding_id": finding["finding_id"]})
    assert stored_finding is not None
    assert "patient.record@hospital.org" not in str(stored_finding)
    assert "123-45-6789" not in str(stored_finding)

    # Verify metadata event was recorded
    event = await db.events.find_one({"event_id": finding["event_id"]})
    assert event is not None
    assert event["event_type"] == "privacy.file_scanned"
    assert event["metadata"]["scan_source"] == "ocr_upload"


@pytest.mark.asyncio
async def test_text_based_pdf_scan(client, db):
    import pymupdf

    await create_user("pdf-text-user")
    token = (await login(client, "pdf-text-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((50, 50), "Jane Doe Resume\nEmail: jane.resume@company.org\nSSN: 123-45-6789")
    pdf_bytes = doc.tobytes()
    doc.close()

    files = {"upload": ("candidate_resume.pdf", pdf_bytes, "application/pdf")}
    response = await client.post("/api/privacy/scan-ocr", files=files, headers=headers)
    assert response.status_code == 201, response.text
    data = response.json()

    assert data["finding"]["file_type"] == "pdf"
    assert data["finding"]["page_count"] == 1
    assert data["finding"]["sensitivity_score"] > 0
    entities = [e["entity_type"] for e in data["finding"]["entities"]]
    assert "US_SSN" in entities or "EMAIL_ADDRESS" in entities

    # Zero raw text storage
    stored = await db.pii_findings.find_one({"finding_id": data["finding"]["finding_id"]})
    assert "jane.resume@company.org" not in str(stored)
    assert "123-45-6789" not in str(stored)


@pytest.mark.asyncio
async def test_scanned_image_only_pdf_scan(client, db):
    import io
    import pymupdf
    from PIL import Image, ImageDraw

    require_local_ocr()

    await create_user("pdf-scanned-user")
    token = (await login(client, "pdf-scanned-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    img = Image.new("RGB", (600, 150), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((20, 50), "SCANNED INVOICE ID 123-45-6789 vendor@audit.test", fill=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")

    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_image(page.rect, stream=buf.getvalue())
    pdf_bytes = doc.tobytes()
    doc.close()

    files = {"upload": ("scanned_invoice.pdf", pdf_bytes, "application/pdf")}
    response = await client.post("/api/privacy/scan-ocr", files=files, headers=headers)
    assert response.status_code == 201, response.text
    data = response.json()

    assert data["finding"]["file_type"] == "pdf"
    assert data["finding"]["page_count"] == 1
    assert data["finding"]["sensitivity_score"] > 0


@pytest.mark.asyncio
async def test_ocr_sensitivity_score_matches_exact_entity_weights(client, db):
    """Verify OCR sensitivity score strictly equals min(10*H + 5*M + 1*L, 100)."""
    import io
    from PIL import Image, ImageDraw

    require_local_ocr()

    await create_user("ocr-exact-user")
    token = (await login(client, "ocr-exact-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1 Credit Card alone -> H=1, M=0, L=0 -> score 10 (SAFE, NOT 60)
    img_single = Image.new("RGB", (650, 120), color=(255, 255, 255))
    draw1 = ImageDraw.Draw(img_single)
    draw1.text((20, 45), "4111-2222-3333-4444", fill=(0, 0, 0))
    buf1 = io.BytesIO()
    img_single.save(buf1, format="PNG")

    resp1 = await client.post(
        "/api/privacy/scan-ocr",
        files={"upload": ("single_card.png", buf1.getvalue(), "image/png")},
        headers=headers,
    )
    assert resp1.status_code == 201, resp1.text
    f1 = resp1.json()["finding"]
    expected_1 = min(10 * f1["high_count"] + 5 * f1["moderate_count"] + 1 * f1["low_count"], 100)
    assert f1["sensitivity_score"] == expected_1
    assert "CREDIT_CARD" in [e["entity_type"] for e in f1["entities"]]
    assert f1["high_count"] == 1
    assert f1["sensitivity_score"] == 10
    assert f1["category"] == "SAFE"

    # Multiple high-risk entities -> score computed strictly from actual entity counts
    img_multi = Image.new("RGB", (750, 260), color=(255, 255, 255))
    draw2 = ImageDraw.Draw(img_multi)
    draw2.text(
        (20, 30),
        "SSN 123-45-6789\nSSN 987-65-4321\nSSN 456-78-9012\n"
        "Card 4111-1111-1111-1111\nCard 5500-0000-0000-0004\n"
        "Aadhaar 2345 6789 0123",
        fill=(0, 0, 0),
    )
    buf2 = io.BytesIO()
    img_multi.save(buf2, format="PNG")

    resp2 = await client.post(
        "/api/privacy/scan-ocr",
        files={"upload": ("multi_pii.png", buf2.getvalue(), "image/png")},
        headers=headers,
    )
    assert resp2.status_code == 201, resp2.text
    f2 = resp2.json()["finding"]
    expected_2 = min(10 * f2["high_count"] + 5 * f2["moderate_count"] + 1 * f2["low_count"], 100)
    assert f2["sensitivity_score"] == expected_2
    assert f2["high_count"] >= 4


@pytest.mark.asyncio
async def test_mixed_pdf_scan(client, db):
    import io
    import pymupdf
    from PIL import Image, ImageDraw

    require_local_ocr()

    await create_user("pdf-mixed-user")
    token = (await login(client, "pdf-mixed-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    img = Image.new("RGB", (600, 150), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((20, 50), "SCANNED ATTACHMENT SSN 123-45-6789", fill=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")

    doc = pymupdf.open()
    # Page 1: Native text
    p1 = doc.new_page()
    p1.insert_text((50, 50), "Page 1: Digital Cover Letter\nContact: hiring.lead@corp.net")
    # Page 2: Scanned image
    p2 = doc.new_page()
    p2.insert_image(p2.rect, stream=buf.getvalue())
    pdf_bytes = doc.tobytes()
    doc.close()

    files = {"upload": ("mixed_application.pdf", pdf_bytes, "application/pdf")}
    response = await client.post("/api/privacy/scan-ocr", files=files, headers=headers)
    assert response.status_code == 201, response.text
    data = response.json()

    assert data["finding"]["file_type"] == "pdf"
    assert data["finding"]["page_count"] == 2
    assert data["finding"]["sensitivity_score"] > 0


@pytest.mark.asyncio
async def test_corrupted_pdf_rejected(client, db):
    await create_user("pdf-corrupt-user")
    token = (await login(client, "pdf-corrupt-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    corrupted_bytes = b"%PDF-1.4\nthis is invalid corrupted binary content\n%%EOF"
    files = {"upload": ("broken.pdf", corrupted_bytes, "application/pdf")}
    response = await client.post("/api/privacy/scan-ocr", files=files, headers=headers)
    assert response.status_code == 422
    assert "corrupted" in response.json()["detail"].lower()


