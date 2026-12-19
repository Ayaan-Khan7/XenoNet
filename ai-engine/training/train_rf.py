"""Train the flow classifier (Random Forest) on CIC-IDS2017.

    cd ai-engine
    .venv\\Scripts\\python.exe -m training.train_rf                 # defaults below
    .venv\\Scripts\\python.exe -m training.train_rf --help

Outputs
    models/flow_rf.joblib          model bundle used by the AI engine
    reports/flow_rf_report.json    metrics (machine-readable, shown in the dashboard)
    reports/flow_rf_report.md      the same, human-readable

HOW IT IS EVALUATED (and what the numbers do NOT mean)
  * duplicates are removed BEFORE splitting, so identical rows can't be in both sets;
  * stratified 80/20 split: every class appears in train and test in the same proportions;
  * metrics are per class (precision, recall, F1) plus macro-F1, because accuracy is
    meaningless when ~80% of the data is BENIGN;
  * these scores describe performance on CIC-IDS2017's lab network. Traffic measured by
    the XenoNet agent on YOUR network differs (different tools, timeouts, hosts), so
    real-world accuracy is unknown until the cross-domain test in Milestone 6.
"""
import argparse
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

from app.core.config import SERVICE_DIR
from app.ml.spec import flow_feature_names, robust_reference, spec_version
from training import cic_ids2017

MODEL_PATH = SERVICE_DIR / "models" / "flow_rf.joblib"
REPORT_DIR = SERVICE_DIR / "reports"

# Default exclusions, and why:
#   destination_port – in CIC-IDS2017 each attack hit fixed ports of fixed lab servers, so a
#   model can "detect" attacks just by memorising port numbers. That shortcut fails on other
#   networks, so by default the model must learn from traffic behaviour instead.
DEFAULT_EXCLUDE = ["destination_port"]


def cap_per_class(df: pd.DataFrame, max_benign: int, max_attack: int, seed: int) -> pd.DataFrame:
    parts = []
    for label, g in df.groupby("label"):
        cap = max_benign if label == "BENIGN" else max_attack
        parts.append(g.sample(n=cap, random_state=seed) if len(g) > cap else g)
    return pd.concat(parts, ignore_index=True)


def main(argv=None) -> dict:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw", type=Path, default=SERVICE_DIR / "data" / "raw", help="folder with the CIC-IDS2017 CSVs")
    ap.add_argument("--exclude", default=",".join(DEFAULT_EXCLUDE), help="comma-separated features to leave out ('' = none)")
    ap.add_argument("--max-benign", type=int, default=400_000, help="cap BENIGN rows (keeps training fast and memory-safe)")
    ap.add_argument("--max-per-class", type=int, default=120_000, help="cap rows per attack family")
    ap.add_argument("--trees", type=int, default=150)
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", type=Path, default=MODEL_PATH)
    ap.add_argument("--report-dir", type=Path, default=REPORT_DIR)
    args = ap.parse_args(argv)
    # Windows consoles default to cp1252, which can't print the report's dashes and ellipses.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    t0 = time.time()
    print(f"Loading CIC-IDS2017 from {args.raw} …")
    df = cic_ids2017.load(args.raw)
    full_counts = df["label"].value_counts().to_dict()

    exclude = [e.strip() for e in args.exclude.split(",") if e.strip()]
    unknown = set(exclude) - set(flow_feature_names())
    if unknown:
        raise SystemExit(f"--exclude: unknown features {sorted(unknown)}")
    features = [f for f in flow_feature_names() if f not in exclude]

    df = cap_per_class(df, args.max_benign, args.max_per_class, args.seed)
    print(f"Training rows after per-class caps: {len(df):,}")
    print(df["label"].value_counts().to_string())

    X = df[features].to_numpy(dtype=np.float64)
    y = df["label"].to_numpy()
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=args.test_size, stratify=y, random_state=args.seed)

    print(f"Fitting Random Forest ({args.trees} trees) on {len(X_tr):,} rows …")
    model = RandomForestClassifier(
        n_estimators=args.trees,
        min_samples_leaf=2,
        class_weight="balanced_subsample",  # rare attacks matter as much as common ones
        n_jobs=-1,
        random_state=args.seed,
    )
    model.fit(X_tr, y_tr)

    y_pred = model.predict(X_te)
    classes = list(model.classes_)
    report = classification_report(y_te, y_pred, labels=classes, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_te, y_pred, labels=classes)
    importances = sorted(zip(features, model.feature_importances_), key=lambda t: t[1], reverse=True)
    benign = X_tr[y_tr == "BENIGN"]
    rng = np.random.default_rng(args.seed)
    benign_sample = benign[rng.choice(len(benign), size=min(len(benign), 50_000), replace=False)]

    metrics = {
        "macroF1": round(float(f1_score(y_te, y_pred, average="macro")), 4),
        "weightedF1": round(float(f1_score(y_te, y_pred, average="weighted")), 4),
        "accuracy": round(float(report["accuracy"]), 4),
        "perClass": {
            c: {"precision": round(report[c]["precision"], 4), "recall": round(report[c]["recall"], 4),
                "f1": round(report[c]["f1-score"], 4), "support": int(report[c]["support"])}
            for c in classes
        },
        "confusionMatrix": {"labels": classes, "matrix": cm.tolist()},
    }
    meta = {
        "model": "flow_rf",
        "algorithm": "RandomForestClassifier",
        "trainedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": "CIC-IDS2017 (MachineLearningCSV)",
        "featureSpecVersion": spec_version(),
        "features": features,
        "excludedFeatures": exclude,
        "classes": classes,
        "rows": {"afterCleaning": full_counts, "train": int(len(X_tr)), "test": int(len(X_te))},
        "params": {"trees": args.trees, "minSamplesLeaf": 2, "classWeight": "balanced_subsample",
                   "maxBenign": args.max_benign, "maxPerClass": args.max_per_class, "testSize": args.test_size, "seed": args.seed},
        "metrics": metrics,
        "featureImportances": [{"feature": f, "importance": round(float(i), 5)} for f, i in importances],
        "environment": {"python": platform.python_version(), "sklearn": sklearn.__version__},
        "trainingSeconds": round(time.time() - t0, 1),
        "caveat": "Scores are on held-out CIC-IDS2017 data (lab network). Accuracy on traffic measured by the "
                  "XenoNet agent is unverified until the Milestone 6 cross-domain evaluation.",
    }
    bundle = {"meta": meta, "model": model, "benignReference": robust_reference(benign_sample, features),
              "importances": {f: float(i) for f, i in importances}}

    # Write atomically, so the running AI engine never loads a half-written file.
    args.out.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.out.with_suffix(".tmp")
    joblib.dump(bundle, tmp, compress=3)
    os.replace(tmp, args.out)

    args.report_dir.mkdir(parents=True, exist_ok=True)
    (args.report_dir / "flow_rf_report.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (args.report_dir / "flow_rf_report.md").write_text(markdown_report(meta), encoding="utf-8")
    print(markdown_report(meta))
    print(f"Saved {args.out} ({args.out.stat().st_size / 1e6:.1f} MB) in {meta['trainingSeconds']} s")
    return meta


def markdown_report(meta: dict) -> str:
    m = meta["metrics"]
    lines = [
        "# Flow classifier (Random Forest) – evaluation report", "",
        f"Trained {meta['trainedAt']} on {meta['dataset']}; {meta['rows']['train']:,} train / {meta['rows']['test']:,} test rows.",
        f"Features: {len(meta['features'])} (excluded: {', '.join(meta['excludedFeatures']) or 'none'}).", "",
        f"**Macro F1 {m['macroF1']}** · weighted F1 {m['weightedF1']} · accuracy {m['accuracy']}", "",
        f"> {meta['caveat']}", "",
        "| Class | Precision | Recall | F1 | Test rows |", "|---|---|---|---|---|",
    ]
    for c, v in m["perClass"].items():
        lines.append(f"| {c} | {v['precision']:.3f} | {v['recall']:.3f} | {v['f1']:.3f} | {v['support']:,} |")
    lines += ["", "## Confusion matrix (rows = true, columns = predicted)", "",
              "| | " + " | ".join(m["confusionMatrix"]["labels"]) + " |",
              "|---" * (len(m["confusionMatrix"]["labels"]) + 1) + "|"]
    for label, row in zip(m["confusionMatrix"]["labels"], m["confusionMatrix"]["matrix"]):
        lines.append(f"| **{label}** | " + " | ".join(f"{v:,}" for v in row) + " |")
    lines += ["", "## Top 10 features by importance", ""]
    lines += [f"{i + 1}. `{f['feature']}` – {f['importance']:.3f}" for i, f in enumerate(meta["featureImportances"][:10])]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
