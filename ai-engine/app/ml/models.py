"""Model registry and inference.

SECURITY: model files are joblib (pickle) files. Loading a pickle can run code,
so the engine only ever loads files from its own models/ folder, which only the
training script (or the engine itself, for the baseline) writes. Never copy model
files from untrusted sources into models/.
"""
import logging
import os
import json
import threading
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.config import settings
from app.ml.spec import deviations, host_feature_names, robust_reference, spec_version, vectorize

log = logging.getLogger("ai.models")

FLOW_RF = "flow_rf.joblib"
HOST_IFOREST = "host_iforest.joblib"
MIN_BASELINE_WINDOWS = 100


class _Registry:
    """Loads bundles lazily and reloads them when the file changes (e.g. after retraining)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, dict]] = {}

    def get(self, filename: str) -> dict | None:
        path = settings.models_dir / filename
        if not path.exists():
            return None
        mtime = path.stat().st_mtime
        with self._lock:
            cached = self._cache.get(filename)
            if cached and cached[0] == mtime:
                return cached[1]
            bundle = joblib.load(path)
            self._cache[filename] = (mtime, bundle)
            log.info("loaded model %s", filename)
            return bundle

    def status(self) -> dict:
        out = {}
        for key, fn in (("flowClassifier", FLOW_RF), ("hostBaseline", HOST_IFOREST)):
            try:
                b = self.get(fn)
                out[key] = {"available": True, **b["meta"]} if b else {"available": False}
            except Exception as exc:  # corrupt / incompatible file
                out[key] = {"available": False, "error": f"could not load {fn}: {exc}"}
        out["flowClassifier"]["labEvaluation"] = lab_evaluation_summary(out["flowClassifier"].get("trainedAt"))
        return out


def lab_evaluation_summary(model_trained_at: str | None) -> dict | None:
    """The latest Milestone 6 lab evaluation (reports/lab_eval_latest.json), if any."""
    path = settings.reports_dir / "lab_eval_latest.json"
    if not path.exists():
        return None
    try:
        r = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"error": f"could not read {path.name}: {exc}"}
    return {
        "runId": r["runId"], "evaluatedAt": r["evaluatedAt"], "threshold": r["threshold"],
        "modelTrainedAt": r["model"]["trainedAt"],
        "matchesCurrentModel": r["model"]["trainedAt"] == model_trained_at,  # stale after retraining
        "flows": r["flows"], "summary": r["summary"], "perLabel": r["perLabel"],
        "cicComparison": r["cicComparison"], "notes": r["notes"],
    }


registry = _Registry()


class ModelUnavailable(Exception):
    pass


# ── Flow classifier (Random Forest, CIC-IDS2017) ──

def predict_flows(flows: list[dict], top_features: int = 5) -> list[dict]:
    bundle = registry.get(FLOW_RF)
    if not bundle:
        raise ModelUnavailable("flow classifier not trained yet (run: python -m training.train_rf)")
    feats = bundle["meta"]["features"]
    X = vectorize([f["features"] for f in flows], feats)
    proba = bundle["model"].predict_proba(X)
    classes = list(bundle["model"].classes_)
    results = []
    for i, f in enumerate(flows):
        order = np.argsort(proba[i])[::-1]
        label = classes[order[0]]
        results.append({
            "id": f["id"],
            "label": label,
            "confidence": round(float(proba[i][order[0]]), 4),
            "probabilities": {classes[k]: round(float(proba[i][k]), 4) for k in order[:3] if proba[i][k] > 0},
            "missingFeatures": [n for n in feats if n not in f["features"]],
            # Why: the most important features where this flow is far from typical BENIGN traffic.
            "explanation": deviations(X[i], feats, bundle["benignReference"], bundle["importances"], top_features)
            if label != "BENIGN" else [],
        })
    return results


# ── Host baseline (Isolation Forest on this network's own normal behaviour) ──

def _transform(X: np.ndarray) -> np.ndarray:
    # Counts and byte totals are heavy-tailed: log scale keeps one huge download
    # from dominating every split.
    return np.log1p(np.clip(X, 0, None))


def train_baseline(windows: list[dict], meta: dict, percentile: float = 99.5) -> dict:
    if len(windows) < MIN_BASELINE_WINDOWS:
        raise ValueError(f"need at least {MIN_BASELINE_WINDOWS} host windows for a baseline, got {len(windows)}")
    feats = host_feature_names()
    X = vectorize([w["features"] for w in windows], feats)
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=-1)
    model.fit(_transform(X))
    scores = -model.score_samples(_transform(X))  # higher = more unusual
    threshold = float(np.percentile(scores, percentile))
    bundle = {
        "meta": {
            "model": "host_iforest",
            "algorithm": "IsolationForest",
            "trainedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "featureSpecVersion": spec_version(),
            "features": feats,
            "windows": len(windows),
            "hosts": len({w.get("hostIp") for w in windows}),
            "thresholdPercentile": percentile,
            "threshold": round(threshold, 5),
            **meta,  # source, period, requested by – recorded for transparency
        },
        "model": model,
        "reference": robust_reference(X, feats),
        "maxima": {n: float(v) for n, v in zip(feats, X.max(axis=0))},
        "baselineScores": np.sort(scores)[:: max(1, len(scores) // 5000)].tolist(),
    }
    path = settings.models_dir / HOST_IFOREST
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    joblib.dump(bundle, tmp, compress=3)
    os.replace(tmp, path)
    return bundle["meta"]


def beyond_range(x: np.ndarray, feats: list[str], maxima: dict, reference: dict) -> list[dict]:
    """Features far above anything seen in the baseline.

    Why this exists: an Isolation Forest only splits inside the range of values it
    saw in training. A feature that was always 0 in normal traffic (e.g. failed
    outgoing connections) is never used for a split, and a value 100x above the
    training maximum is isolated no faster than the most extreme normal window.
    So "200 failed connections" can look only mildly unusual to the forest. This
    check covers exactly that blind spot.
    margin = the larger of 3 x IQR, half the baseline maximum, or 10 (so a couple
    of extra connections on a quiet feature are not flagged).
    """
    out = []
    for j, name in enumerate(feats):
        top = maxima[name]
        margin = max(3 * reference[name][1], 0.5 * top, 10.0)
        if x[j] > top + margin:
            out.append({"feature": name, "value": float(x[j]), "baselineMax": top})
    return out


def score_windows(windows: list[dict], top_features: int = 5) -> list[dict]:
    bundle = registry.get(HOST_IFOREST)
    if not bundle:
        raise ModelUnavailable("host baseline not trained yet")
    feats = bundle["meta"]["features"]
    X = vectorize([w["features"] for w in windows], feats)
    scores = -bundle["model"].score_samples(_transform(X))
    base = np.asarray(bundle["baselineScores"])
    out = []
    for i, w in enumerate(windows):
        s = float(scores[i])
        # "At least as unusual as N% of the baseline windows" – easy to interpret.
        rarer_than = float(np.searchsorted(base, s, side="right") / len(base) * 100)
        reasons = []
        if s > bundle["meta"]["threshold"]:
            reasons.append("isolation_forest")
        beyond = beyond_range(X[i], feats, bundle["maxima"], bundle["reference"]) if "maxima" in bundle else []
        if beyond:
            reasons.append("beyond_baseline_range")
        anomalous = bool(reasons)
        out.append({
            "id": w["id"],
            "score": round(s, 4),
            "threshold": bundle["meta"]["threshold"],
            "percentile": round(rarer_than, 2),
            "isAnomaly": anomalous,
            "reasons": reasons,
            "beyondRange": beyond,
            "explanation": deviations(X[i], feats, bundle["reference"], None, top_features) if anomalous else [],
        })
    return out
