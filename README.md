# MalAware

React frontend + FastAPI backend. Two ways to analyse a file:

| Input | What happens |
|---|---|
| **Executable (.exe)** | Validated, its PE structure and imported API functions are read (the file is **never run**), and a report is produced. In this static mode the verdict is fixed by `STATIC_EXE_VERDICT` (default `Benign`); it is not computed from the file. |
| **PDF document (.pdf)** | Signature-checked, parsed with PyMuPDF, and inspected for structure, metadata, active elements and entropy. Content is never executed. A PDF-specific Random Forest is trained from the supplied labeled feature CSV. |
| **API-call text file** (.txt / .csv / .log) | The ordered API calls are classified by your trained two-stage Transformer (benign vs malware, then malware family). This is real model inference. |

Both go through the same progress page (6 stages, live API-call feed, ~1m 36s total duration), then **redirect automatically to the report page**, which has a **Generate PDF** button.
PDF structural scans skip the behavioral wait stages and show static-inspection stages.

## Run it (Windows, PowerShell)

Needs **64-bit Python 3.12 or 3.15** and **Node.js 22 LTS**. Python 3.12 remains the conservative option; the PDF model dependency is pinned to scikit-learn 1.9.1 for Python 3.15 wheel support.

Window 1 (backend; the first run downloads PyTorch, a few minutes):
```powershell
cd MalAware
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\run-backend.ps1
```
Check http://127.0.0.1:8000/api/health shows `"status":"ok"`.

Window 2 (frontend):
```powershell
cd MalAware
.\run-frontend.ps1
```
Open **http://localhost:8443** (this project's Vite port is 8443, not 5173).

Manual equivalent of the scripts:
```powershell
cd backend; py -3.12 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt; copy .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8000
# second window
cd frontend; npm install; npm run dev
```

## Try it
* **New Analysis → API-call text file**, upload one of `backend/sample_sequences/`:
  `sample_malware_1.txt` / `_2` (classified Malicious + family) and `sample_benign_1.txt` / `_2` (Benign).
  These come from the held-out part of your dataset, not the training split.
* Or write your own: one API name per line (`NtCreateFile`, `LdrLoadDll`, ...), at least 10 calls.
  A CSV with `API_001 ... API_100` columns (like your dataset) also works; the first row is used.
* **New Analysis → Executable (.exe)**: upload any Windows `.exe`. A file that is not a real PE fails at the Validation stage.
* **New Analysis → PDF document**: upload a PDF. Files above `MAX_PDF_MB` (default 50 MB), malformed PDFs and encrypted PDFs are rejected or fail safely during parsing. PDF samples are removed from sample storage after analysis; only the hash and report summary are retained.

## PDF classifier
The PDF model is independent of the API-call Transformer. Its fixed 41-column numeric schema is the ordered feature set in `backend/app/pdf_analysis.py` and in `backend/models/pdf_static_metrics.json`. The preprocessing pipeline imputes missing numeric values and the Random Forest. Training and held-out evaluation use a stratified 80/20 split (seed 42); metrics are saved next to the model. Those scores describe this CSV split only.

Train or reproduce the model with a compatible CSV (`Label`: 0 benign, 1 malicious):
```powershell
cd backend
pip install -r requirements.txt
python scripts/train_pdf_model.py "C:\path\to\rit-pdfmal-2026.csv"
```
PDF model availability and its evaluation summary are included in `/api/model/info`.

## Model facts (measured on the saved weights with `scripts/verify_models.py`)
* Binary held-out accuracy 91.1% (n=682); malware family test accuracy 83.7% (n=3067).
* The saved weights come from a slightly different run than the numbers printed in the notebook (91.2% / 81.7%), so the app reports the measured ones (`backend/models/metrics.json`).
* Weak family classes (F1 < 0.6): adware, dropper, other, pua, ransomware, worm. The report flags these as low-reliability hints.
* Only the first 100 API calls are used (the training data had 100 columns).
* A sequence is "Inconclusive" only when its malware probability is within 0.5 ± 0.10. Short and unfamiliar traces are still scored; their call count and unknown-token ratio remain visible in the report.

## Settings (`backend/.env`, all optional)
`PIPELINE_SECONDS` (95.5), `STATIC_EXE_VERDICT`, `MAX_UPLOAD_MB`, `MALWARE_THRESHOLD`, `INCONCLUSIVE_BAND`. See `.env.example`.

## Tests
```powershell
cd backend
pip install -r requirements-dev.txt
pytest
python scripts/verify_models.py --binary path\binary_dataset_balanced.csv --family-test path\test_seed42.csv
```

## API
`POST /api/scans` (EXE or PDF, identified by extension and PDF signature) · `POST /api/scans/sequence` (text) · `GET /api/scans` · `GET /api/scans/{id}` (stage, live calls) · `GET /api/scans/{id}/report` · `GET /api/scans/{id}/report.pdf` · `GET /api/dashboard/stats` · `GET /api/model/info`. Interactive docs at `/docs`.

## Important
This is a research prototype. The `.exe` verdict in static mode is not a real analysis result: do not use it to decide whether a file is safe. A real behavioural sandbox (e.g. CAPE) would replace the static step; the model side is already ready for its API-call output.
