"""The shared feature specification (shared/feature_spec.json).

The agent computes these features; models are trained and queried with them.
A model bundle stores the exact feature list it was trained on, and inference
always builds vectors in THAT order, so a model can never be fed shuffled or
missing columns silently.
"""
import json
from functools import lru_cache

import numpy as np

from app.core.config import settings


@lru_cache(maxsize=1)
def load_spec() -> dict:
    return json.loads(settings.feature_spec_path.read_text(encoding="utf-8"))


def flow_feature_names() -> list[str]:
    return [f["name"] for f in load_spec()["flow_features"]]


def cic_column_map() -> dict[str, str]:
    """CIC-IDS2017 CSV column name -> XenoNet feature name."""
    return {f["cic_name"]: f["name"] for f in load_spec()["flow_features"]}


def host_feature_names() -> list[str]:
    return [f["name"] for f in load_spec()["host_window_features"]["features"]]


def spec_version() -> str:
    return load_spec()["version"]


def vectorize(records: list[dict], feature_names: list[str]) -> np.ndarray:
    """Dicts of features -> float matrix in the model's column order.

    Missing features become 0 (the spec's convention for "no packets"); the API
    layer reports which ones were missing so the caller can see it.
    """
    out = np.zeros((len(records), len(feature_names)), dtype=np.float64)
    for i, rec in enumerate(records):
        for j, name in enumerate(feature_names):
            v = rec.get(name, 0.0)
            out[i, j] = v if v is not None and np.isfinite(v) else 0.0
    return out


def robust_reference(X: np.ndarray, feature_names: list[str]) -> dict[str, list[float]]:
    """Median and IQR per feature (robust to outliers), used to explain predictions."""
    med = np.median(X, axis=0)
    q1, q3 = np.percentile(X, [25, 75], axis=0)
    return {n: [float(m), float(i)] for n, m, i in zip(feature_names, med, q3 - q1)}


def deviations(x: np.ndarray, feature_names: list[str], reference: dict, weights: dict | None = None, top: int = 5) -> list[dict]:
    """Features where this sample differs most from the reference ("typical normal").

    score = |value - median| / scale, where scale = IQR (or a small floor so a
    feature that is always 0 in normal traffic still registers when it isn't).
    Optionally weighted by model feature importance.
    """
    rows = []
    for j, name in enumerate(feature_names):
        med, iqr = reference[name]
        scale = iqr if iqr > 0 else max(abs(med) * 0.1, 1.0)
        z = (x[j] - med) / scale
        w = (weights or {}).get(name, 1.0)
        rows.append({"feature": name, "value": float(x[j]), "typical": med, "deviation": round(float(z), 2),
                     "score": abs(z) * w})
    rows.sort(key=lambda r: r["score"], reverse=True)
    return [{k: v for k, v in r.items() if k != "score"} for r in rows[:top] if r["score"] > 0]
