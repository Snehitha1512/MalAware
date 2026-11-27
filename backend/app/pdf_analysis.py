"""Static PDF feature extraction and the separately trained PDF classifier.

The model schema is the ordered set of numeric columns in the supplied RIT CSV
(excluding Label). Raw metadata strings are report-only and never enter the model.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import joblib

SCHEMA = [
    "pdfsize", "metadata size", "pages", "xref length", "title length", "isEncrypted",
    "embedded files", "images", "contains_text", "pdf_ver", "obj", "endobj", "stream",
    "endstream", "trailer", "xref", "startxref", "page_command", "Encrypt", "ObjStm",
    "JS", "JavaScript", "AA", "OpenAction", "Acroform", "JBIG2Decode", "RichMedia",
    "Launch", "EmbeddedFile", "XFA", "Colors", "URI", "BaseEncoding", "Encoding",
    "ProcSet", "Registry", "Resources", "www", "server", "Root", "BitsPerComponent",
]
TOKENS = {name: re.compile(rb"(?<![A-Za-z0-9])" + re.escape(name.encode("ascii")) + rb"(?![A-Za-z0-9])")
          for name in SCHEMA if name not in {"pdfsize", "metadata size", "pages", "xref length", "title length", "isEncrypted", "embedded files", "images", "contains_text", "pdf_ver"}}
TOKENS["page_command"] = re.compile(rb"(?<![A-Za-z0-9])Page(?![A-Za-z0-9])")
TOKENS["Acroform"] = re.compile(rb"(?<![A-Za-z0-9])AcroForm(?![A-Za-z0-9])")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _count(raw: bytes, name: str) -> int:
    name = {"AcroForm": "Acroform"}.get(name, name)
    rx = TOKENS.get(name)
    return len(rx.findall(raw)) if rx else 0


def extract_pdf(path: Path) -> dict[str, Any]:
    """Parse without executing actions; reject encrypted/invalid documents safely."""
    try:
        import pymupdf as fitz
    except ImportError as exc:
        raise RuntimeError("PyMuPDF is required for PDF analysis. Install backend requirements.") from exc
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError("The uploaded file is not a PDF document.")
    try:
        doc = fitz.open(stream=raw, filetype="pdf")
    except Exception as exc:
        raise ValueError("The PDF is malformed or corrupted and could not be parsed.") from exc
    try:
        encrypted = bool(doc.is_encrypted)
        if encrypted:
            raise ValueError("Password-protected PDFs are not supported.")
        metadata = doc.metadata or {}
        streams: list[bytes] = []
        object_count = max(0, doc.xref_length() - 1)
        image_count = 0
        for page in doc:
            try:
                image_count += len(page.get_images(full=True))
            except Exception:
                pass
        for xref in range(1, doc.xref_length()):
            try:
                obj = doc.xref_object(xref, compressed=False).encode("latin-1", "ignore")
                if b"stream" in obj:
                    try:
                        stream = doc.xref_stream(xref)
                        if stream is not None:
                            streams.append(stream)
                    except Exception:
                        pass
            except Exception:
                continue
        metadata_text = " ".join(str(v or "") for v in metadata.values())
        version = float((re.search(rb"%PDF-(\d+\.\d+)", raw) or [None, b"1.0"])[1])
        lex = {k: _count(raw, k) for k in TOKENS}
        embedded_count = len(doc.embfile_names())
        metadata_size = 0
        try:
            info_type, info_ref = doc.xref_get_key(-1, "Info")
            if info_type == "xref":
                metadata_size = len(doc.xref_object(int(info_ref.split()[0]), compressed=False).encode("latin-1", "ignore"))
        except Exception:
            metadata_size = len(metadata_text.encode("utf-8"))
        props = {
            # The supplied corpus records file size in KiB (not bytes).
            "pdfsize": round(len(raw) / 1024), "metadata size": metadata_size,
            "pages": len(doc), "xref length": doc.xref_length(),
            "title length": len(str(metadata.get("title") or "")), "isEncrypted": int(encrypted),
            "embedded files": embedded_count, "images": image_count,
            "contains_text": int(any(bool(p.get_text().strip()) for p in doc)), "pdf_ver": version,
            **lex,
        }
        features = {name: int(props.get(name, 0) or 0) for name in SCHEMA}
        features["pdf_ver"] = float(props["pdf_ver"])
        stream_sizes = [len(s) for s in streams]
        stream_entropies = [entropy(s) for s in streams]
        indicators = {
            "javascript": bool(lex.get("JavaScript", 0) or lex.get("JS", 0)),
            "open_action": bool(lex.get("OpenAction", 0)), "additional_actions": bool(lex.get("AA", 0)),
            "launch": bool(lex.get("Launch", 0)), "embedded_files": embedded_count > 0,
            "uri": bool(lex.get("URI", 0)), "acroform": bool(_count(raw, "AcroForm")),
            "xfa": bool(_count(raw, "XFA")),
        }
        return {
            "features": features,
            "file_info": {"type": "PDF document", "pages": len(doc), "pdf_version": f"{version:.1f}",
                          "encrypted": encrypted},
            "metadata": {k: (str(v) if v else None) for k, v in metadata.items()},
            "indicators": indicators,
            "structure": {"object_count": object_count, "stream_count": len(streams),
                          "compressed_stream_count": sum(1 for x in range(1, doc.xref_length()) if _has_flate(doc, x)),
                          "embedded_file_count": embedded_count, "javascript_object_count": lex.get("JavaScript", 0)+lex.get("JS", 0),
                          "action_object_count": sum(lex.get(k, 0) for k in ("OpenAction", "AA", "Launch", "URI")),
                          "total_stream_size": sum(stream_sizes), "average_stream_size": sum(stream_sizes)/len(stream_sizes) if streams else 0},
            "entropy": {"file": entropy(raw), "streams": sum(stream_entropies)/len(stream_entropies) if streams else 0,
                        "average_stream": sum(stream_entropies)/len(stream_entropies) if streams else 0,
                        "maximum_stream": max(stream_entropies, default=0), "minimum_stream": min(stream_entropies, default=0)},
        }
    finally:
        doc.close()


def _has_flate(doc, xref: int) -> bool:
    try:
        return b"/FlateDecode" in doc.xref_object(xref, compressed=False).encode("latin-1", "ignore")
    except Exception:
        return False


class PdfModel:
    def __init__(self, model_dir: Path):
        self.path = model_dir / "pdf_static_rf.joblib"
        self.model = joblib.load(self.path) if self.path.exists() else None

    def predict(self, features: dict[str, float]) -> dict[str, Any]:
        if self.model is None:
            return {"verdict": "Inconclusive", "confidence": None,
                    "reason": "PDF classifier is not trained. Train it with the labelled PDF dataset."}
        import pandas as pd
        row = pd.DataFrame([[features.get(k, 0) for k in SCHEMA]], columns=SCHEMA)
        probabilities = self.model.predict_proba(row)[0]
        classes = list(self.model.classes_)
        malware = float(probabilities[classes.index(1)])
        return {"verdict": "Malicious" if malware >= 0.5 else "Benign",
                "confidence": max(malware, 1-malware), "malware_probability": malware,
                "benign_probability": 1-malware, "reason": None}
