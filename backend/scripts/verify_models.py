"""Re-run the notebook's held-out evaluations against the saved model files.

Usage (from the backend folder, venv active):
    python scripts/verify_models.py --binary path/binary_dataset_balanced.csv \
        --family-test path/test_seed42.csv

Expected (from the notebook): binary accuracy 0.9120, family test accuracy 0.8171.
If these match, the backend's preprocessing and weights are identical to training.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.config import get_settings  # noqa: E402
from app.model_service import ModelService, clean_token  # noqa: E402

MAX_LEN = 128


def api_cols(df):
    cols = [c for c in df.columns if re.fullmatch(r"API_\d+", str(c))]
    return sorted(cols, key=lambda c: int(c.split("_")[1]))


def sequences(df):
    cols = api_cols(df)
    out = []
    for row in df[cols].itertuples(index=False, name=None):
        out.append([t for v in row if (t := clean_token(v)) is not None][:MAX_LEN])
    return out


def batched(svc, seqs, which, bs=512):
    probs = []
    for i in range(0, len(seqs), bs):
        b, f = svc.predict_ids(seqs[i : i + bs])
        probs.append(b if which == "binary" else f)
    return np.vstack(probs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--family-test", required=True)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    svc = ModelService(get_settings().model_dir)

    # Stage 1: same stratified 80/20 split as the notebook (random_state=42).
    mal = pd.read_csv(a.binary, low_memory=False)
    labels = pd.to_numeric(mal["binary_label"]).to_numpy(dtype=int)
    seqs = sequences(mal)
    idx = np.arange(len(labels))
    _, test_idx = train_test_split(
        idx, test_size=0.2, random_state=a.seed, stratify=labels
    )
    probs = batched(svc, [seqs[i] for i in test_idx], "binary")
    y_bin, p_bin = labels[test_idx], probs.argmax(1)
    acc = accuracy_score(y_bin, p_bin)
    print(f"Binary held-out accuracy : {acc:.4f}   (notebook printout: 0.9120, n={len(test_idx)})")
    rep_bin = classification_report(
        y_bin, p_bin, target_names=["benign", "malware"], output_dict=True, zero_division=0
    )

    # Stage 2: the fixed test file.
    fam = pd.read_csv(a.family_test, low_memory=False)
    fam["malware_type"] = fam["malware_type"].astype("string").str.strip().str.lower()
    inv = {v: k for k, v in svc.class_mapping.items()}
    y = fam["malware_type"].map(inv).to_numpy(dtype=int)
    probs = batched(svc, sequences(fam), "family")
    p_fam = probs.argmax(1)
    acc = accuracy_score(y, p_fam)
    print(f"Family test accuracy     : {acc:.4f}   (notebook printout: 0.8171, n={len(y)})")
    names = [svc.class_mapping[i] for i in range(len(svc.class_mapping))]
    rep_fam = classification_report(
        y, p_fam, labels=list(range(len(names))), target_names=names,
        output_dict=True, zero_division=0,
    )

    # Persist the numbers measured on the SAVED weights; the API/UI reads this file.
    def cls(r):
        return {"precision": round(r["precision"], 4), "recall": round(r["recall"], 4),
                "f1": round(r["f1-score"], 4), "support": int(r["support"])}

    metrics = {
        "note": "Measured by scripts/verify_models.py on the saved weights in this folder.",
        "binary": {"accuracy": round(float(accuracy_score(y_bin, p_bin)), 4),
                   "n": int(len(y_bin)),
                   "benign": cls(rep_bin["benign"]), "malware": cls(rep_bin["malware"])},
        "family_test": {"accuracy": round(float(acc), 4), "n": int(len(y)),
                        "macro_f1": round(rep_fam["macro avg"]["f1-score"], 4),
                        "per_class": {n: cls(rep_fam[n]) for n in names}},
    }
    out = get_settings().model_dir / "metrics.json"
    out.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
