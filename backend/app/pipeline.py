"""Background worker for scan processing.

EXE scans retain a readable staged timeline. API-call text uploads follow a
fast path: validate, classify, and generate their report without display delays.
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import analysis
from .config import STAGES, Settings
from .model_service import ModelService
from .pdf_report import build_pdf
from .pdf_analysis import extract_pdf
from .store import Store, now_iso

VALID_VERDICTS = {"Benign", "Malicious", "Inconclusive"}


def calls_path(settings: Settings, scan_id: str) -> Path:
    return settings.reports_dir / f"{scan_id}.calls.json"


def report_path(settings: Settings, scan_id: str) -> Path:
    return settings.reports_dir / f"{scan_id}.json"


def pdf_path(settings: Settings, scan_id: str) -> Path:
    return settings.reports_dir / f"{scan_id}.pdf"


class Pipeline:
    def __init__(self, settings: Settings, store: Store, model: ModelService, pdf_model=None):
        self.s, self.store, self.model, self.pdf_model = settings, store, model, pdf_model
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="scan")
        self._dynamic_lock = threading.Lock()
        settings.reports_dir.mkdir(parents=True, exist_ok=True)

    def submit(self, scan_id: str) -> None:
        self.pool.submit(self._run, scan_id)

    # ------------------------------------------------------------------ helpers
    def _enter(self, scan_id: str, stage: int) -> float:
        self.store.update(scan_id, status="Running", stage_index=stage, stage_started=time.time())
        return time.monotonic()

    def _hold(self, stage: int, t0: float, *, pdf: bool = False) -> None:
        if pdf:
            return
        wait = self.s.stage_seconds()[stage] - (time.monotonic() - t0)
        if wait > 0:
            time.sleep(wait)

    def _capture_dynamic_sequence(self, row: dict, sample: Path) -> Path:
        """Run the local VMware transfer helper and return this scan's sequence file."""
        if not self.s.dynamic_analysis_enabled:
            raise ValueError("Dynamic analysis is disabled. Set DYNAMIC_ANALYSIS_ENABLED=true in backend/.env and restart the backend.")
        script = self.s.vmrun_transfer_script
        if not script.is_file():
            raise ValueError(f"VMware transfer helper not found: {script}")

        # A single VM cannot safely process simultaneous samples. Queue dynamic scans here.
        with self._dynamic_lock:
            command = [
                self.s.powershell_executable, "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-File", str(script),
                "-SamplePath", str(sample), "-OriginalName", row["file_name"],
                "-RunId", row["id"],
            ]
            try:
                result = subprocess.run(
                    command, capture_output=True, text=True, timeout=self.s.vmrun_timeout_seconds,
                    cwd=str(script.parent), check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise ValueError(
                    f"VMware analysis exceeded {self.s.vmrun_timeout_seconds} seconds. "
                    "Check the guest VM and VMware Tools before retrying."
                ) from exc
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or "No diagnostic was returned.").strip()
                raise ValueError(f"VMware analysis failed: {detail[-700:]}")

        stem = Path(row["file_name"]).stem
        safe_stem = re.sub(r"[^A-Za-z0-9_.-]", "_", stem)
        sequence = script.parent / "Extracted" / f"{safe_stem}__{row['id']}_api_sequence.txt"
        if not sequence.is_file():
            raise ValueError("The VMware helper finished but did not return an API sequence file.")
        try:
            tokens, _ = analysis.parse_api_file(sequence.read_bytes())
        except ValueError as exc:
            if "No API calls found" in str(exc):
                raw_log = sequence.with_name(sequence.name.replace("_api_sequence.txt", "_frida_trace.log"))
                handler_count = 0
                if raw_log.is_file():
                    handler_count = sum("handler at" in line for line in raw_log.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines())
                raise ValueError(
                    f"Frida captured 0 API calls ({handler_count} hooks prepared). "
                    f"Raw trace log: {raw_log}"
                ) from exc
            raise ValueError(f"Frida captured no usable API calls: {exc}") from exc
        if not tokens:
            raise ValueError("Frida returned an empty API sequence; this sample was not classified.")
        return sequence

    # ---------------------------------------------------------------------- run
    def _run(self, scan_id: str) -> None:
        stage = 0
        row = None
        try:
            row = self.store.get(scan_id)
            sample = self.s.samples_dir / f"{scan_id}.bin"
            is_exe = row["source"] == "exe"
            is_dynamic = row["source"] == "dynamic_exe"
            is_pdf = row["source"] == "pdf"
            is_api_text = row["source"] == "api_text"
            text_prediction = None

            # 1. Validation (real: the PE is parsed / the text is parsed)
            stage = 1
            t0 = self._enter(scan_id, stage)
            if is_exe or is_dynamic:
                pe_info = analysis.inspect_pe(sample)
            elif is_pdf:
                pdf_info = extract_pdf(sample)
            else:
                tokens, fmt = analysis.parse_api_file(sample.read_bytes())
            self._hold(stage, t0, pdf=is_pdf or is_api_text)

            # API-call text files already contain the observed sequence.  They
            # do not need a VMware execution or an extraction step, and should
            # not be delayed by the display-only timing used for EXE scans.
            if is_api_text:
                calls = [{"api": token, "dll": ""} for token in tokens]

                stage = 2
                self._enter(scan_id, stage)
                text_prediction = self.model.predict(tokens, settings=self.s)

                stage = 3
                self._enter(scan_id, stage)
                calls_path(self.s, scan_id).write_text(
                    json.dumps([c["api"] for c in calls[: self.s.report_call_limit]]), encoding="utf-8"
                )
                report = self._build_report(row, calls, None, (tokens, fmt), None,
                                            prediction=text_prediction)
                report_path(self.s, scan_id).write_text(json.dumps(report), encoding="utf-8")
                build_pdf(report, pdf_path(self.s, scan_id))
                self.store.update(
                    scan_id, status="Completed", stage_index=4, stage_started=time.time(),
                    verdict=report["verdict"], score=report["score"], completed_at=now_iso(),
                )
                return

            # 2. Behavioural execution. Dynamic scans transfer to the guest and
            # capture Frida output here; other input modes simply retain the shared timeline.
            stage = 2
            t0 = self._enter(scan_id, stage)
            if is_dynamic:
                sequence_path = self._capture_dynamic_sequence(row, sample)
            self._hold(stage, t0, pdf=is_pdf)

            # 3. API-call extraction
            stage = 3
            t0 = self._enter(scan_id, stage)
            if is_exe:
                calls = [{"api": i["api"], "dll": i["dll"]} for i in pe_info["imports"]]
            elif is_dynamic:
                tokens, fmt = analysis.parse_api_file(sequence_path.read_bytes())
                calls = [{"api": token, "dll": "Frida trace"} for token in tokens]
            elif is_pdf:
                calls = []
            else:
                calls = [{"api": t, "dll": ""} for t in tokens]
            calls_path(self.s, scan_id).write_text(
                json.dumps([c["api"] for c in calls[: self.s.report_call_limit]]), encoding="utf-8"
            )
            self._hold(stage, t0, pdf=is_pdf)

            # 4. Report generation (model inference + JSON + PDF)
            stage = 4
            t0 = self._enter(scan_id, stage)
            report = self._build_report(row, calls, pe_info if is_exe or is_dynamic else None,
                                        None if is_exe or is_pdf else (tokens, fmt),
                                        pdf_info if is_pdf else None)
            report_path(self.s, scan_id).write_text(json.dumps(report), encoding="utf-8")
            build_pdf(report, pdf_path(self.s, scan_id))
            self._hold(stage, t0, pdf=is_pdf)

            self.store.update(
                scan_id, status="Completed", stage_index=5, stage_started=time.time(),
                verdict=report["verdict"], score=report["score"], completed_at=now_iso(),
                analysis_json=json.dumps(report.get("pdf_analysis")) if is_pdf else None,
            )
            if is_pdf:
                sample.unlink(missing_ok=True)
        except Exception as exc:  # shown to the user on the progress page
            traceback.print_exc()
            msg = str(exc) if isinstance(exc, ValueError) else f"Analysis failed: {exc}"
            self.store.update(scan_id, status="Failed", stage_index=stage, error=msg[:500])
            if row and row["source"] == "pdf":
                (self.s.samples_dir / f"{scan_id}.bin").unlink(missing_ok=True)

    # ------------------------------------------------------------------- report
    def _build_report(self, row: dict, calls: list[dict], pe_info: dict | None,
                      text: tuple[list[str], str] | None, pdf_info: dict | None = None,
                      prediction: dict[str, Any] | None = None) -> dict[str, Any]:
        s = self.s
        report: dict[str, Any] = {
            "id": row["id"], "file_name": row["file_name"], "source": row["source"],
            "sha256": row["sha256"], "size_bytes": row["size_bytes"],
            "created_at": row["created_at"], "completed_at": now_iso(),
            "api_call_total": len(calls),
            "api_calls": analysis.build_call_rows(calls, s.report_call_limit),
            "prediction": None,
        }
        if pdf_info is not None:
            pred = self.pdf_model.predict(pdf_info["features"])
            report.update(mode="pdf_static", mode_label="PDF static structure analysis",
                          verdict=pred["verdict"], score=pred.get("malware_probability"),
                          summary=(pred.get("reason") or "PDF structure was inspected without executing document content."),
                          prediction=pred, file_info={"type": "PDF document", **pdf_info["file_info"]},
                          pdf_analysis={k: v for k, v in pdf_info.items() if k != "features"})
        elif row["source"] == "dynamic_exe":
            tokens, fmt = text
            pred = self.model.predict(tokens, settings=s)
            fam = pred.get("family")
            summary = {
                "Malicious": "The observed API-call sequence is classified as malicious"
                             + (f", most similar to the '{fam['label']}' family." if fam else "."),
                "Benign": "The observed API-call sequence is classified as benign.",
                "Inconclusive": pred.get("reason") or "The observed sequence could not be classified reliably.",
            }[pred["verdict"]]
            report.update(
                mode="dynamic", mode_label="Dynamic VMware sandbox analysis",
                verdict=pred["verdict"], score=pred.get("malware_probability"),
                summary=summary, prediction=pred,
                file_info={"type": pe_info["type"], "machine": pe_info["machine"],
                           "import_count": pe_info["import_count"], "format": fmt,
                           "captured_api_calls": len(tokens)},
            )
        elif pe_info is not None:
            verdict = s.static_exe_verdict if s.static_exe_verdict in VALID_VERDICTS else "Benign"
            report.update(
                mode="static", mode_label="Static inspection (file not executed)",
                verdict=verdict, score=None,
                summary=("Static inspection of the executable's structure and imported API functions "
                         "completed. No indicators were flagged in this analysis mode."),
                file_info={k: pe_info[k] for k in ("type", "machine", "entry_point", "image_base",
                                                   "import_count", "dlls", "sections")},
            )
        else:
            tokens, fmt = text
            pred = prediction or self.model.predict(tokens, settings=s)
            fam = pred.get("family")
            summary = {
                "Malicious": "The ordered API-call sequence is classified as malicious"
                             + (f", most similar to the '{fam['label']}' family." if fam else "."),
                "Benign": "The ordered API-call sequence is classified as benign.",
                "Inconclusive": pred.get("reason") or "The sequence could not be classified reliably.",
            }[pred["verdict"]]
            report.update(
                mode="sequence", mode_label="API-call sequence classification",
                verdict=pred["verdict"], score=pred.get("malware_probability"),
                summary=summary, prediction=pred,
                file_info={"type": "API-call text file", "format": fmt, "lines": len(tokens)},
            )
        return report
