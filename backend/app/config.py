"""Central configuration. Every value can be overridden in backend/.env."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

# The seven stages the progress page shows (index = stage_index in the database).
# (key, label, running-text, seconds). Default stage seconds total 107s (~1m 47s):
# Sandbox behavioural execution is 60s (1 min); other stages are increased by 10s.
STAGES = [
    ("received", "File received", "File stored safely", 0.0),
    ("validation", "Validation", "Checking file type and structure", 11.0),
    ("preparation", "Sandbox preparation", "Preparing the isolated analysis environment", 11.5),
    ("execution", "Behavioural execution", "Observing behaviour in isolation", 60.0),
    ("extraction", "API-call extraction", "Capturing and ordering observed function calls", 12.5),
    ("report", "Report generation", "Building the analysis report and PDF", 12.0),
    ("completed", "Completed", "Report ready", 0.0),
]


class Settings:
    """Reads the environment when instantiated, so tests can override it."""

    def __init__(self) -> None:
        env = os.getenv

        self.model_dir = Path(env("MODEL_DIR", str(BASE_DIR / "models")))
        self.storage_dir = Path(env("STORAGE_DIR", str(BASE_DIR / "storage")))

        # Vite in this project serves on port 8443 (see frontend/vite.config.ts).
        self.cors_origin_regex = env(
            "CORS_ORIGIN_REGEX", r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
        )
        self.max_upload_mb = int(env("MAX_UPLOAD_MB", "50"))
        self.max_text_kb = int(env("MAX_TEXT_KB", "2048"))
        self.max_pdf_mb = int(env("MAX_PDF_MB", "50"))

        # Total length of the progress page run. Stage seconds are scaled to fit.
        # Set to 0 in tests to run instantly.
        self.pipeline_seconds = float(env("PIPELINE_SECONDS", "107"))

        # Verdict reported for an uploaded .exe in static mode (the file is parsed,
        # never executed, and no model is run on it).
        self.static_exe_verdict = env("STATIC_EXE_VERDICT", "Benign")

        # Dynamic execution is opt-in and runs only through the local VMware helper.
        self.dynamic_analysis_enabled = env("DYNAMIC_ANALYSIS_ENABLED", "false").lower() == "true"
        self.vmrun_transfer_script = Path(env(
            "VMRUN_TRANSFER_SCRIPT", str(BASE_DIR.parent / "sandbox-tools" / "vmrun-transfer.ps1")
        ))
        self.powershell_executable = env("POWERSHELL_EXECUTABLE", "powershell.exe")
        self.vmrun_timeout_seconds = int(env("VMRUN_TIMEOUT_SECONDS", "240"))

        # --- Model decision rules (text-file route) ------------------------
        # The notebook trains on the first 100 API calls (API_001..API_100), so
        # the backend also feeds at most 100 calls. Do not raise this: positions
        # 100-127 of the positional embedding were never trained.
        self.max_api_calls = 100
        self.malware_threshold = float(env("MALWARE_THRESHOLD", "0.5"))
        self.inconclusive_band = float(env("INCONCLUSIVE_BAND", "0.10"))
        self.min_api_calls = int(env("MIN_API_CALLS", "10"))
        self.max_unknown_ratio = float(env("MAX_UNKNOWN_RATIO", "0.5"))

        self.report_call_limit = int(env("REPORT_CALL_LIMIT", "2000"))

    @property
    def db_path(self) -> Path:
        return self.storage_dir / "malaware.db"

    @property
    def samples_dir(self) -> Path:
        return self.storage_dir / "samples"

    @property
    def reports_dir(self) -> Path:
        return self.storage_dir / "reports"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def max_pdf_bytes(self) -> int:
        return self.max_pdf_mb * 1024 * 1024

    def stage_seconds(self) -> list[float]:
        """Stage durations scaled so the whole run takes `pipeline_seconds`."""
        base = [s[3] for s in STAGES]
        total = sum(base)
        scale = (self.pipeline_seconds / total) if total else 0.0
        return [round(b * scale, 3) for b in base]


def get_settings() -> Settings:
    return Settings()
