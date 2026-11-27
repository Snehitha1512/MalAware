import json

import pymupdf
import pytest

from app.config import Settings
from app.model_service import ModelService
from app.pdf_analysis import PdfModel, SCHEMA, entropy, extract_pdf
from app.pipeline import Pipeline, pdf_path, report_path
from app.store import Store
from conftest import make_pe, wait_done


def make_pdf(path, *, encrypted=False, javascript=False, embedded=False):
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Static PDF test")
    doc.set_metadata({"title": "Static test", "author": "MalAware test"})
    if javascript:
        doc.xref_set_key(doc.pdf_catalog(), "OpenAction", "<< /S /JavaScript /JS (1) >>")
    if embedded:
        doc.embfile_add("note.txt", b"attachment")
    options = {"encryption": pymupdf.PDF_ENCRYPT_AES_256,
               "user_pw": "secret", "owner_pw": "owner"} if encrypted else {}
    doc.save(path, **options)
    doc.close()


def test_extracts_valid_pdf_without_treating_indicators_as_a_verdict(tmp_path):
    path = tmp_path / "sample.pdf"
    make_pdf(path, javascript=True, embedded=True)
    result = extract_pdf(path)
    assert result["file_info"]["pages"] == 1
    assert list(result["features"]) == SCHEMA
    assert result["indicators"]["javascript"]
    assert result["indicators"]["open_action"]
    assert result["indicators"]["embedded_files"]
    assert result["entropy"]["file"] > 0


def test_corrupted_pdf_fails_with_readable_error(tmp_path):
    path = tmp_path / "broken.pdf"
    path.write_bytes(b"%PDF-1.7\nnot a complete PDF")
    with pytest.raises(ValueError, match="malformed or corrupted"):
        extract_pdf(path)


def test_encrypted_pdf_is_rejected_without_password(tmp_path):
    path = tmp_path / "locked.pdf"
    make_pdf(path, encrypted=True)
    with pytest.raises(ValueError, match="Password-protected"):
        extract_pdf(path)


def test_entropy_handles_empty_and_uniform_streams():
    assert entropy(b"") == 0
    assert entropy(b"aaaa") == 0


def test_pdf_pipeline_persists_result_and_generates_existing_report(tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "storage"))
    monkeypatch.setenv("PIPELINE_SECONDS", "0")
    settings = Settings()
    store = Store(settings)
    path = tmp_path / "input.pdf"
    make_pdf(path)
    scan_id = store.create(file_name="sample.pdf", source="pdf", sha256="a" * 64,
                           size_bytes=path.stat().st_size)
    stored_sample = settings.samples_dir / f"{scan_id}.bin"
    stored_sample.parent.mkdir(parents=True, exist_ok=True)
    stored_sample.write_bytes(path.read_bytes())
    pipeline = Pipeline(settings, store, ModelService(settings.model_dir), PdfModel(settings.model_dir))
    pipeline._run(scan_id)

    row = store.get(scan_id)
    report = json.loads(report_path(settings, scan_id).read_text(encoding="utf-8"))
    assert row["status"] == "Completed"
    assert row["analysis_json"]
    assert report["source"] == "pdf" and report["mode"] == "pdf_static"
    assert report["file_info"]["pages"] == 1
    assert pdf_path(settings, scan_id).read_bytes().startswith(b"%PDF")
    assert not stored_sample.exists()


def test_existing_exe_pipeline_still_produces_static_report(tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "storage"))
    monkeypatch.setenv("PIPELINE_SECONDS", "0")
    settings = Settings()
    store = Store(settings)
    scan_id = store.create(file_name="harmless.exe", source="exe", sha256="b" * 64,
                           size_bytes=len(make_pe()))
    stored_sample = settings.samples_dir / f"{scan_id}.bin"
    stored_sample.parent.mkdir(parents=True, exist_ok=True)
    stored_sample.write_bytes(make_pe())
    pipeline = Pipeline(settings, store, ModelService(settings.model_dir), PdfModel(settings.model_dir))
    pipeline._run(scan_id)
    row = store.get(scan_id)
    report = json.loads(report_path(settings, scan_id).read_text(encoding="utf-8"))
    assert row["status"] == "Completed"
    assert report["mode"] == "static" and report["prediction"] is None


def test_pdf_upload_api_returns_analysis_and_pdf_report(client, tmp_path):
    path = tmp_path / "upload.pdf"
    make_pdf(path)
    response = client.post("/api/scans", files={"file": ("upload.pdf", path.read_bytes(), "application/pdf")})
    assert response.status_code == 201
    scan = response.json()
    assert scan["source"] == "pdf"
    done = wait_done(client, scan["id"])
    assert done["status"] == "Completed"
    report = client.get(f"/api/scans/{scan['id']}/report").json()
    assert report["mode"] == "pdf_static"
    assert report["pdf_analysis"]["file_info"]["pages"] == 1
    assert client.get(f"/api/scans/{scan['id']}/report.pdf").content.startswith(b"%PDF")


def test_pdf_upload_validates_signature_and_size(client):
    empty = client.post("/api/scans", files={"file": ("empty.pdf", b"")})
    assert empty.status_code == 400
    bad_signature = client.post("/api/scans", files={"file": ("fake.pdf", b"not a PDF")})
    assert bad_signature.status_code == 415
    client.app.state.settings.max_pdf_mb = 0
    too_large = client.post("/api/scans", files={"file": ("large.pdf", b"%PDF-1.7 oversized")})
    assert too_large.status_code == 413
