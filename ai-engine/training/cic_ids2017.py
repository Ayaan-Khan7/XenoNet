"""Loads and cleans the CIC-IDS2017 dataset (the "MachineLearningCSV" files).

Get it from the Canadian Institute for Cybersecurity:
    https://www.unb.ca/cic/datasets/ids-2017.html  ->  MachineLearningCSV.zip
Unzip so the 8 CSV files (e.g. "Monday-WorkingHours.pcap_ISCX.csv") sit in
    ai-engine/data/raw/
(the GeneratedLabelledFlows / TrafficLabelling CSVs work too).

Known problems in this dataset that we fix here:
  * column names have leading spaces (" Destination Port")
  * "Flow Bytes/s" and "Flow Packets/s" contain Infinity / NaN (zero-duration flows)
  * the "Web Attack – …" labels have a broken dash character in some copies
  * many exact duplicate rows (which would leak between train and test sets)
"""
import re
from pathlib import Path

import numpy as np
import pandas as pd

from app.ml.spec import cic_column_map

# 15 original labels -> attack families (rare variants of the same attack are merged).
FAMILY = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
    "Web Attack Brute Force": "WebAttack", "Web Attack XSS": "WebAttack", "Web Attack Sql Injection": "WebAttack",
    "Bot": "Bot",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
}


def normalize_label(raw: str) -> str:
    s = str(raw).strip()
    s = re.sub(r"[^\x20-\x7E]+", " ", s)  # broken dash / non-ASCII -> space
    s = re.sub(r"\s*-\s*(?=Brute|XSS|Sql)", " ", s)  # "Web Attack - XSS" -> "Web Attack XSS"
    s = re.sub(r"\s+", " ", s).strip()
    if s not in FAMILY:
        raise ValueError(f"unknown CIC-IDS2017 label: {raw!r}")
    return FAMILY[s]


def find_csvs(raw_dir: Path) -> list[Path]:
    files = sorted(p for p in raw_dir.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(
            f"No CSV files in {raw_dir}. Download MachineLearningCSV.zip from "
            "https://www.unb.ca/cic/datasets/ids-2017.html and unzip the CSVs into that folder."
        )
    return files


def load(raw_dir: Path, log=print) -> pd.DataFrame:
    """Returns a DataFrame with XenoNet feature columns + 'label' (family) + 'day' (file)."""
    colmap = cic_column_map()
    frames = []
    for path in find_csvs(raw_dir):
        header = pd.read_csv(path, nrows=0, encoding="latin-1").columns
        stripped = {c: c.strip() for c in header}
        wanted = [c for c in header if stripped[c] in colmap or stripped[c] == "Label"]
        missing = set(colmap) - {stripped[c] for c in wanted}
        if missing:
            raise ValueError(f"{path.name} lacks columns: {sorted(missing)}")
        df = pd.read_csv(path, usecols=wanted, encoding="latin-1", low_memory=False)
        df.columns = [stripped[c] for c in df.columns]
        df = df.rename(columns=colmap)
        df["label"] = df.pop("Label").map(normalize_label)
        df["day"] = path.stem.split("-")[0]
        log(f"  {path.name}: {len(df):,} rows")
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    return clean(df, log)


def clean(df: pd.DataFrame, log=print) -> pd.DataFrame:
    feats = [c for c in df.columns if c not in ("label", "day")]
    before = len(df)
    df[feats] = df[feats].apply(pd.to_numeric, errors="coerce").astype("float64")
    df[feats] = df[feats].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=feats)
    after_nan = len(df)
    # Duplicates: identical feature vectors with the same label. Kept once, so
    # the same row can't land in both train and test (inflated scores).
    df = df.drop_duplicates(subset=feats + ["label"])
    log(f"  cleaned: {before:,} rows -> dropped {before - after_nan:,} with NaN/Infinity, "
        f"{after_nan - len(df):,} duplicates -> {len(df):,} rows")
    return df.reset_index(drop=True)
