"""Two-stage Transformer inference that reproduces the training notebook exactly.

Everything in the "NOTEBOOK-EXACT" sections is copied from
`used_core_down_sampling__in_train_dataset.ipynb` (token cleaning, vocabulary
lookup, padding, model architecture). Do not "improve" these: the saved weights
only make sense with identical preprocessing.
"""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

import numpy as np
import torch
from torch import nn

# ----------------------------------------------------------------------------
# NOTEBOOK-EXACT: constants, token cleaning, encoding, architecture
# ----------------------------------------------------------------------------
PAD, UNK = 0, 1
MAX_LEN = 128  # positional-embedding size used when the weights were trained
DATA_SEQ_LEN = 100  # the datasets only contain API_001..API_100


def clean_token(x: Any) -> str | None:
    if x is None:
        return None
    if isinstance(x, float) and np.isnan(x):
        return None
    s = str(x).strip()
    if not s or s.lower() in {"end", "nan", "none"}:
        return None
    return s


def encode_sequences(sequences: list[list[str]], vocab: dict[str, int], max_len: int = MAX_LEN):
    arr = np.full((len(sequences), max_len), PAD, dtype=np.int64)
    for i, seq in enumerate(sequences):
        ids = [vocab.get(tok, UNK) for tok in seq[:max_len]]
        if ids:
            arr[i, : len(ids)] = ids
    return arr


class APITransformer(nn.Module):
    def __init__(
        self,
        vocab_size: int,
        n_classes: int,
        max_len: int = MAX_LEN,
        d_model: int = 96,
        nhead: int = 4,
        layers: int = 2,
        dropout: float = 0.2,
    ):
        super().__init__()
        self.token_emb = nn.Embedding(vocab_size, d_model, padding_idx=PAD)
        self.pos_emb = nn.Embedding(max_len, d_model)
        enc = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=nhead,
            dim_feedforward=256,
            dropout=dropout,
            batch_first=True,
            norm_first=True,
        )
        # enable_nested_tensor=False only silences a warning; it does not change outputs.
        self.encoder = nn.TransformerEncoder(enc, num_layers=layers, enable_nested_tensor=False)
        self.norm = nn.LayerNorm(d_model)
        self.classifier = nn.Sequential(nn.Dropout(dropout), nn.Linear(d_model, n_classes))

    def forward(self, x):
        pad_mask = x.eq(PAD)
        pos = torch.arange(x.size(1), device=x.device).unsqueeze(0)
        z = self.token_emb(x) + self.pos_emb(pos)
        z = self.encoder(z, src_key_padding_mask=pad_mask)
        valid = (~pad_mask).unsqueeze(-1)
        pooled = (z * valid).sum(1) / valid.sum(1).clamp(min=1)
        return self.classifier(self.norm(pooled))


# ----------------------------------------------------------------------------
# Held-out metrics are measured on the SAVED weights by scripts/verify_models.py
# and stored in models/metrics.json (the notebook printout came from a slightly
# different run, so it is not used here).
# ----------------------------------------------------------------------------
LOW_F1 = 0.6  # families below this held-out F1 are flagged as weak hints


def parse_api_text(text: str) -> list[str]:
    """Turn pasted text (one call per line, or comma/space/pipe separated) into tokens."""
    parts = re.split(r"[,\s|;]+", text.strip())
    return [t for t in (clean_token(p) for p in parts) if t is not None]


class ModelService:
    def __init__(self, model_dir: Path):
        self.model_dir = Path(model_dir)
        self._lock = threading.Lock()
        torch.set_num_threads(max(1, min(4, torch.get_num_threads())))

        self.binary_vocab = self._load_json("binary_vocab.json")
        self.family_vocab = self._load_json("family_vocab.json")
        raw = self._load_json("class_mapping.json")
        self.class_mapping = {int(k): v for k, v in raw.items()}

        self.metrics = self._load_metrics()
        self.low_reliability_families = sorted(
            k for k, v in self.metrics.get("family_test", {}).get("per_class", {}).items()
            if v["f1"] < LOW_F1
        )

        self.binary_model = self._load_model("binary_model.pt", len(self.binary_vocab), 2)
        self.family_model = self._load_model(
            "family_model.pt", len(self.family_vocab), len(self.class_mapping)
        )

    # -- loading ---------------------------------------------------------------
    def _load_json(self, name: str) -> dict:
        path = self.model_dir / name
        if not path.exists():
            raise FileNotFoundError(f"Missing model artifact: {path}")
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def _load_metrics(self) -> dict:
        path = self.model_dir / "metrics.json"
        if path.exists():
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        return {}

    def _load_model(self, name: str, vocab_size: int, n_classes: int) -> APITransformer:
        path = self.model_dir / name
        if not path.exists():
            raise FileNotFoundError(f"Missing model artifact: {path}")
        model = APITransformer(vocab_size, n_classes)
        state = torch.load(path, map_location="cpu", weights_only=True)
        model.load_state_dict(state)  # strict: raises if shapes/keys differ
        model.eval()
        return model

    # -- inference -------------------------------------------------------------
    @staticmethod
    def _probs(model: APITransformer, ids: np.ndarray) -> np.ndarray:
        with torch.no_grad():
            logits = model(torch.tensor(ids, dtype=torch.long))
            return torch.softmax(logits, dim=-1).cpu().numpy()

    def predict_ids(self, sequences: list[list[str]]) -> tuple[np.ndarray, np.ndarray]:
        """Batch helper used by the verification script. Returns (binary_probs, family_probs)."""
        with self._lock:
            b = self._probs(self.binary_model, encode_sequences(sequences, self.binary_vocab))
            f = self._probs(self.family_model, encode_sequences(sequences, self.family_vocab))
        return b, f

    def predict(self, api_calls: list[str], *, settings) -> dict[str, Any]:
        """Full decision for one sample. `api_calls` = ordered API names from the sandbox."""
        tokens = [t for t in (clean_token(c) for c in api_calls) if t is not None]
        total = len(tokens)
        used = tokens[: settings.max_api_calls]

        unknown = sum(1 for t in used if t not in self.binary_vocab)
        unknown_ratio = (unknown / len(used)) if used else 1.0
        unknown_names = sorted({t for t in used if t not in self.binary_vocab})[:25]

        result: dict[str, Any] = {
            "input": {
                "api_calls_total": total,
                "api_calls_used": len(used),
                "max_api_calls": settings.max_api_calls,
                "unknown_tokens": unknown,
                "unknown_ratio": round(unknown_ratio, 4),
                "unknown_examples": unknown_names,
            },
            "thresholds": {
                "malware_threshold": settings.malware_threshold,
                "inconclusive_band": settings.inconclusive_band,
                "min_api_calls": settings.min_api_calls,
                "max_unknown_ratio": settings.max_unknown_ratio,
            },
        }

        # Refuse to score traces that cannot give a meaningful answer.
        if total < settings.min_api_calls:
            result.update(
                verdict="Inconclusive",
                malware_probability=None,
                benign_probability=None,
                family=None,
                reason=(
                    f"Only {total} API calls were captured (minimum {settings.min_api_calls}). "
                    "The sample may not have executed properly in the sandbox."
                ),
            )
            return result
        if unknown_ratio > settings.max_unknown_ratio:
            result.update(
                verdict="Inconclusive",
                malware_probability=None,
                benign_probability=None,
                family=None,
                reason=(
                    f"{unknown_ratio:.0%} of the captured API names are not in the model's training "
                    "vocabulary, so this trace looks unlike the training data."
                ),
            )
            return result

        with self._lock:
            b = self._probs(self.binary_model, encode_sequences([used], self.binary_vocab))[0]
        p_benign, p_mal = float(b[0]), float(b[1])  # class 0 = benign, 1 = malware

        lo = settings.malware_threshold - settings.inconclusive_band
        hi = settings.malware_threshold + settings.inconclusive_band
        if p_mal >= hi:
            verdict, reason = "Malicious", None
        elif p_mal <= lo:
            verdict, reason = "Benign", None
        else:
            verdict = "Inconclusive"
            reason = (
                f"Malware probability {p_mal:.0%} is too close to the decision threshold "
                f"({settings.malware_threshold:.0%} ± {settings.inconclusive_band:.0%})."
            )

        family = None
        if verdict == "Malicious":
            with self._lock:
                f = self._probs(self.family_model, encode_sequences([used], self.family_vocab))[0]
            order = np.argsort(-f)
            top = [
                {"label": self.class_mapping[int(i)], "probability": round(float(f[i]), 4)}
                for i in order[:3]
            ]
            label = top[0]["label"]
            family = {
                "label": label,
                "confidence": top[0]["probability"],
                "top": top,
                "low_reliability": label in self.low_reliability_families or top[0]["probability"] < 0.5,
                "note": (
                    "Family prediction is a weak hint: this class scored an F1 below 0.6 on held-out data."
                    if label in self.low_reliability_families
                    else (
                        "Family confidence is below 50%."
                        if top[0]["probability"] < 0.5
                        else None
                    )
                ),
            }

        result.update(
            verdict=verdict,
            malware_probability=round(p_mal, 4),
            benign_probability=round(p_benign, 4),
            family=family,
            reason=reason,
        )
        return result

    def info(self) -> dict[str, Any]:
        return {
            "architecture": "Transformer encoder (2 layers, d_model 96, 4 heads) over API-call tokens",
            "pipeline": [
                "Ordered API calls from sandbox",
                "Token cleaning + train-only vocabulary",
                "Transformer encoder + mean pooling",
                "Stage 1: benign vs malware",
                "Stage 2: malware family (only when Stage 1 = malware)",
            ],
            "max_api_calls": DATA_SEQ_LEN,
            "binary_vocab_size": len(self.binary_vocab),
            "family_vocab_size": len(self.family_vocab),
            "families": [self.class_mapping[i] for i in sorted(self.class_mapping)],
            "metrics": self.metrics,
            "low_reliability_families": self.low_reliability_families,
            "limitations": [
                "Trained on a fixed public API-trace dataset; traces from your own sandbox may differ.",
                f"Weak held-out families (F1 < {LOW_F1}): " + ", ".join(self.low_reliability_families) + ".",
                "A research classifier, not an antivirus verdict.",
            ],
        }
