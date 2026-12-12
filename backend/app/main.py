"""MalAware API.

Run:  uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
Docs: http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from . import analysis
from .config import STAGES, get_settings
from .model_service import ModelService
from .pdf_report import build_pdf
from .pipeline import Pipeline, calls_path, pdf_path, report_path
from .pdf_analysis import PdfModel
from .store import Store

SCAN_ID = re.compile(r"^MA-\d{4}-\d{4,}$")
PREVIEW_CALLS = 14


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    s.samples_dir.mkdir(parents=True, exist_ok=True)
    s.reports_dir.mkdir(parents=True, exist_ok=True)
    app.state.settings = s
    app.state.store = Store(s)
    app.state.store.fail_interrupted()
    app.state.model = ModelService(s.model_dir)
    app.state.pdf_model = PdfModel(s.model_dir)
    app.state.pipeline = Pipeline(s, app.state.store, app.state.model, app.state.pdf_model)
    yield


app = FastAPI(title="MalAware API", version="2.0.0", lifespan=lifespan,
              description="Research prototype. Static uploads are parsed; dynamic execution is an explicit VMware guest mode.")
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=get_settings().cors_origin_regex,
    allow_methods=["*"], allow_headers=["*"],
)


# --------------------------------------------------------------------------- helpers
def _row_or_404(scan_id: str) -> dict:
    if not SCAN_ID.match(scan_id):
        raise HTTPException(404, "Scan not found.")
    row = app.state.store.get(scan_id)
    if not row:
        raise HTTPException(404, "Scan not found.")
    return row


def _serialize(row: dict, *, detail: bool = False) -> dict:
    s = app.state.settings
    out = {
        "id": row["id"], "file": row["file_name"], "hash": row["sha256"],
        "size_bytes": row["size_bytes"], "created_at": row["created_at"],
        "completed_at": row["completed_at"], "status": row["status"], "verdict": row["verdict"],
        "score": row["score"], "source": row["source"], "error": row["error"],
        "stage_index": row["stage_index"],
    }
    if not detail:
        return out

    secs = s.stage_seconds()
    idx, status = row["stage_index"], row["status"]
    stages = []
    stage_rows = STAGES
    if row["source"] == "pdf":
        stage_rows = [
            ("received", "File received", "Stored for static inspection", 0),
            ("validation", "PDF validation", "Checking PDF signature and parsing document structure", 0),
            ("preparation", "Static inspection", "Preparing the feature extraction pass", 0),
            ("execution", "Feature extraction", "Inspecting objects and streams; no content is executed", 0),
            ("extraction", "Indicator analysis", "Counting structural indicators and stream statistics", 0),
            ("report", "Report generation", "Building the PDF analysis report", 0),
            ("completed", "Completed", "Report ready", 0),
        ]
    elif row["source"] == "api_text":
        # Text uploads are not executed.  Keep their timeline truthful and do
        # not expose the VMware-only execution/extraction stages.
        stage_rows = [
            ("received", "File received", "File stored safely", 0),
            ("validation", "Sequence validation", "Checking the file format and API-call list", 0),
            ("classification", "Model classification", "Classifying the ordered API-call sequence", 0),
            ("report", "Report generation", "Building the analysis report and PDF", 0),
            ("completed", "Completed", "Report ready", 0),
        ]
    for i, (key, label, running, _) in enumerate(stage_rows):
        if status == "Completed" or i < idx:
            state = "Completed"
        elif i == idx:
            state = "Failed" if status == "Failed" else ("Running" if status == "Running" else "Waiting")
        else:
            state = "Waiting"
        stages.append({"key": key, "label": label, "detail": running, "state": state,
                       "seconds": 0 if row["source"] in ("pdf", "api_text") else secs[i]})
    out["stages"] = stages

    # Live API-call feed: reveal calls gradually during the extraction stage.
    extracted, preview = 0, []
    if idx >= 3 and calls_path(s, row["id"]).exists():
        names = json.loads(calls_path(s, row["id"]).read_text(encoding="utf-8"))
        if status == "Completed" or idx > 3 or secs[3] <= 0:
            extracted = len(names)
        else:
            frac = min(1.0, (time.time() - (row["stage_started"] or time.time())) / secs[3])
            extracted = math.ceil(frac * len(names))
        preview = names[max(0, extracted - PREVIEW_CALLS): extracted]
    out["calls_extracted"] = extracted
    out["calls_preview"] = preview
    out["elapsed_s"] = round(time.time() - _epoch(row["created_at"]), 1) if status in ("Queued", "Running") else None
    out["total_seconds"] = (0 if row["source"] in ("pdf", "api_text") else
                            max(round(sum(secs), 1), s.vmrun_timeout_seconds)
                            if row["source"] == "dynamic_exe" else round(sum(secs), 1))
    return out


def _epoch(iso: str) -> float:
    from datetime import datetime
    return datetime.fromisoformat(iso).timestamp()


async def _save_upload(file: UploadFile, limit: int) -> tuple[Path, str, int]:
    """Stream the upload to a temp file inside storage while hashing; enforce the size limit."""
    s = app.state.settings
    tmp = s.samples_dir / f"upload-{time.time_ns()}.tmp"
    digest, size = hashlib.sha256(), 0
    try:
        with tmp.open("wb") as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"File is larger than the {limit // 1024 // 1024} MB limit.")
                digest.update(chunk)
                out.write(chunk)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    finally:
        await file.close()
    if size == 0:
        tmp.unlink(missing_ok=True)
        raise HTTPException(400, "The uploaded file is empty.")
    return tmp, digest.hexdigest(), size


def _clean_name(name: str | None, default: str) -> str:
    n = Path((name or default).replace("\\", "/")).name
    return re.sub(r"[^\w.\- ()\[\]]", "_", n)[:120] or default


def _start(file_name: str, source: str, tmp: Path, sha: str, size: int) -> dict:
    s = app.state.settings
    scan_id = app.state.store.create(file_name=file_name, source=source, sha256=sha, size_bytes=size)
    # Stored under a neutral name and extension: the sample is never executable on disk.
    tmp.replace(s.samples_dir / f"{scan_id}.bin")
    app.state.pipeline.submit(scan_id)
    return _serialize(app.state.store.get(scan_id), detail=True)


# ------------------------------------------------------------------------------ routes
@app.get("/api/health")
def health():
    return {"status": "ok", "model_loaded": True,
            "pdf_model_loaded": app.state.pdf_model.model is not None,
            "pipeline_seconds": app.state.settings.pipeline_seconds,
            "dynamic_analysis_available": (
                app.state.settings.dynamic_analysis_enabled
                and app.state.settings.vmrun_transfer_script.is_file()
            )}


@app.post("/api/scans", status_code=201)
async def create_exe_scan(file: UploadFile = File(...)):
    """Upload a Windows executable (.exe). It is stored and parsed, never run."""
    name = _clean_name(file.filename, "upload.exe")
    ext = Path(name).suffix.lower()
    if ext not in (".exe", ".pdf"):
        raise HTTPException(415, "Only valid .exe or .pdf files can be analysed here.")
    s = app.state.settings
    tmp, sha, size = await _save_upload(file, s.max_pdf_bytes if ext == ".pdf" else s.max_upload_bytes)
    signature = tmp.read_bytes()[:5]
    if ext == ".pdf":
        if signature != b"%PDF-":
            tmp.unlink(missing_ok=True)
            raise HTTPException(415, "The file content is not a PDF document.")
        source = "pdf"
    else:
        # Keep the established EXE flow: PE parsing reports a readable validation
        # failure in the scan timeline for a malformed executable.
        source = "exe"
    return _start(name, source, tmp, sha, size)


@app.post("/api/scans/dynamic", status_code=201)
async def create_dynamic_exe_scan(request: Request, file: UploadFile = File(...)):
    """Explicitly execute an uploaded .exe in the configured local VMware guest."""
    client_host = request.client.host if request.client else ""
    try:
        is_local = ipaddress.ip_address(client_host).is_loopback
    except ValueError:
        is_local = False
    if not is_local:
        raise HTTPException(403, "VMware dynamic analysis can only be started from this computer.")
    s = app.state.settings
    if not s.dynamic_analysis_enabled:
        raise HTTPException(503, "Dynamic analysis is disabled. Enable it in backend/.env and restart the backend.")
    if not s.vmrun_transfer_script.is_file():
        raise HTTPException(503, "The configured VMware transfer helper is missing.")
    name = _clean_name(file.filename, "upload.exe")
    if Path(name).suffix.lower() != ".exe":
        raise HTTPException(415, "Dynamic sandbox analysis accepts Windows .exe files only.")
    tmp, sha, size = await _save_upload(file, s.max_upload_bytes)
    if tmp.read_bytes()[:2] != b"MZ":
        tmp.unlink(missing_ok=True)
        raise HTTPException(415, "The uploaded file does not have a Windows executable (MZ) header.")
    return _start(name, "dynamic_exe", tmp, sha, size)


@app.post("/api/scans/sequence", status_code=201)
async def create_sequence_scan(file: UploadFile = File(...)):
    """Upload a text file of ordered API calls; it is classified by the trained model."""
    s = app.state.settings
    name = _clean_name(file.filename, "api_calls.txt")
    if not name.lower().endswith((".txt", ".csv", ".log")):
        raise HTTPException(415, "Upload a .txt, .csv or .log file containing API calls.")
    tmp, sha, size = await _save_upload(file, s.max_text_kb * 1024)
    try:
        analysis.parse_api_file(tmp.read_bytes())  # fail fast with a readable message
    except ValueError as exc:
        tmp.unlink(missing_ok=True)
        raise HTTPException(422, str(exc))
    return _start(name, "api_text", tmp, sha, size)


@app.get("/api/scans")
def list_scans():
    return {"items": [_serialize(r) for r in app.state.store.list()]}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    return _serialize(_row_or_404(scan_id), detail=True)


@app.get("/api/scans/{scan_id}/report")
def get_report(scan_id: str):
    row = _row_or_404(scan_id)
    if row["status"] != "Completed":
        raise HTTPException(409, "The report is not ready yet.")
    path = report_path(app.state.settings, scan_id)
    if not path.exists():
        raise HTTPException(404, "Report file is missing.")
    return json.loads(path.read_text(encoding="utf-8"))


@app.get("/api/scans/{scan_id}/report.pdf")
def get_report_pdf(scan_id: str):
    row = _row_or_404(scan_id)
    if row["status"] != "Completed":
        raise HTTPException(409, "The report is not ready yet.")
    s = app.state.settings
    pdf = pdf_path(s, scan_id)
    if not pdf.exists():  # regenerate if it was deleted
        build_pdf(json.loads(report_path(s, scan_id).read_text(encoding="utf-8")), pdf)
    return FileResponse(pdf, media_type="application/pdf",
                        filename=f"MalAware-Report-{scan_id}.pdf")


@app.get("/api/dashboard/stats")
def dashboard_stats():
    return app.state.store.stats()


@app.get("/api/model/info")
def model_info():
    info = app.state.model.info()
    metrics_path = app.state.settings.model_dir / "pdf_static_metrics.json"
    info["pdf_static"] = {"loaded": app.state.pdf_model.model is not None,
                          "metrics": json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else None}
    return info
