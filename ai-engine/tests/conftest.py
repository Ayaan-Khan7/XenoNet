import os
import sys
from pathlib import Path

os.environ.setdefault("XENONET_INTERNAL_TOKEN", "test-internal-token-123456")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import pytest  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.ml.spec import load_spec  # noqa: E402

TOKEN = {"x-xenonet-internal-token": "test-internal-token-123456"}


@pytest.fixture(autouse=True)
def isolated_models_dir(tmp_path, monkeypatch):
    """Every test gets its own empty models/ folder."""
    monkeypatch.setattr(settings, "models_dir", tmp_path / "models")
    monkeypatch.setattr(settings, "reports_dir", tmp_path / "reports")
    return tmp_path / "models"


def synthetic_cic_csv(path: Path, rows_per_class: int = 300, seed: int = 0) -> Path:
    """A SMALL, SYNTHETIC file in the CIC-IDS2017 CSV format, for tests only.

    It mimics the real file's quirks: leading spaces in column names, an extra
    unused column, Infinity/NaN values, exact duplicates, and the broken dash
    in "Web Attack – XSS".
    """
    rng = np.random.default_rng(seed)
    cic_cols = [f["cic_name"] for f in load_spec()["flow_features"]]
    rows, labels = [], []

    def make(label, **over):
        r = {c: float(rng.integers(0, 5)) for c in cic_cols}
        r.update(over)
        rows.append(r)
        labels.append(label)

    for _ in range(rows_per_class):
        # normal web sessions: long, many packets, large payloads
        make("BENIGN", **{"Flow Duration": rng.uniform(1e5, 5e6), "Total Fwd Packets": rng.integers(5, 40),
                          "Total Backward Packets": rng.integers(5, 60), "Total Length of Fwd Packets": rng.uniform(500, 5e4),
                          "SYN Flag Count": 0, "RST Flag Count": 0, "Destination Port": 443})
        # port scan probes: tiny, 1 packet each way, SYN + RST
        make("PortScan", **{"Flow Duration": rng.uniform(10, 200), "Total Fwd Packets": 1, "Total Backward Packets": 1,
                            "Total Length of Fwd Packets": 0, "SYN Flag Count": 1, "RST Flag Count": 1,
                            "Destination Port": int(rng.integers(1, 65535))})
        make("Web Attack \x96 XSS", **{"Flow Duration": rng.uniform(5e6, 6e6), "Total Fwd Packets": rng.integers(80, 100),
                                        "Total Length of Fwd Packets": rng.uniform(2e5, 3e5), "Destination Port": 80})
    df = pd.DataFrame(rows)
    df["Fwd Header Length.1"] = 0  # an extra column present in the real files
    df["Label"] = labels
    df.loc[0, "Flow Bytes/s"] = np.inf  # zero-duration quirk
    df.loc[1, "Flow Packets/s"] = np.nan
    df = pd.concat([df, df.iloc[:5]], ignore_index=True)  # exact duplicates
    df.columns = [" " + c if c != "Label" else " Label" for c in df.columns]  # leading spaces
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False, encoding="latin-1")
    return path
