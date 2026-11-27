"""Train/evaluate the PDF Random Forest from a labelled feature CSV.

Usage: python scripts/train_pdf_model.py path/to/rit-pdfmal-2026.csv
The CSV must use the documented static schema and a binary Label column (0 benign, 1 malicious).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (accuracy_score, average_precision_score, classification_report,
                             confusion_matrix, precision_score, recall_score, roc_auc_score, f1_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.pdf_analysis import SCHEMA


def main(csv_path: str) -> None:
    df = pd.read_csv(csv_path)
    missing = [c for c in [*SCHEMA, "Label"] if c not in df.columns]
    if missing:
        raise SystemExit(f"Dataset is missing required columns: {missing}")
    if set(df["Label"].dropna().unique()) - {0, 1}:
        raise SystemExit("Label must use 0=benign and 1=malicious.")
    x = df[SCHEMA].apply(pd.to_numeric, errors="coerce")
    y = df["Label"].astype(int)
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, random_state=42, stratify=y)
    model = Pipeline([("imputer", SimpleImputer(strategy="median")),
                      ("classifier", RandomForestClassifier(n_estimators=300, class_weight="balanced",
                       random_state=42, n_jobs=-1, min_samples_leaf=2))])
    model.fit(x_train, y_train)
    p = model.predict_proba(x_test)[:, list(model.classes_).index(1)]
    pred = (p >= 0.5).astype(int)
    metrics = {"model": "RandomForestClassifier with median SimpleImputer",
               "sklearn_version": sklearn.__version__, "label_mapping": {"0": "Benign", "1": "Malicious"},
               "dataset_rows": len(df), "train_rows": len(x_train), "test_rows": len(x_test),
               "class_counts": {str(k): int(v) for k, v in y.value_counts().sort_index().items()},
               "accuracy": float(accuracy_score(y_test, pred)),
               "precision": float(precision_score(y_test, pred)), "recall": float(recall_score(y_test, pred)),
               "f1": float(f1_score(y_test, pred)), "roc_auc": float(roc_auc_score(y_test, p)),
               "pr_auc": float(average_precision_score(y_test, p)),
               "confusion_matrix_labels_0_1": confusion_matrix(y_test, pred, labels=[0, 1]).tolist(),
               "classification_report": classification_report(y_test, pred, output_dict=True),
               "schema": SCHEMA, "seed": 42}
    ROOT.joinpath("models").mkdir(exist_ok=True)
    joblib.dump(model, ROOT / "models" / "pdf_static_rf.joblib")
    (ROOT / "models" / "pdf_static_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in metrics.items() if k != "classification_report"}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/train_pdf_model.py <labelled-pdf-feature.csv>")
    main(sys.argv[1])
