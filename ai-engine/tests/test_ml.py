"""AI engine: dataset cleaning, RF training/inference, host baseline, API security."""
import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.ml import models
from app.ml.spec import flow_feature_names, host_feature_names
from conftest import TOKEN, synthetic_cic_csv
from training import cic_ids2017, train_rf

client = TestClient(app)


# ── dataset loading ──

def test_labels_are_normalized_to_families():
    assert cic_ids2017.normalize_label("Web Attack \x96 Brute Force") == "WebAttack"
    assert cic_ids2017.normalize_label("Web Attack – Sql Injection") == "WebAttack"
    assert cic_ids2017.normalize_label(" DoS slowloris") == "DoS"
    assert cic_ids2017.normalize_label("SSH-Patator") == "BruteForce"
    with pytest.raises(ValueError):
        cic_ids2017.normalize_label("Totally New Attack")


def test_loader_fixes_dataset_quirks(tmp_path):
    synthetic_cic_csv(tmp_path / "raw" / "Tuesday-WorkingHours.pcap_ISCX.csv", rows_per_class=50)
    df = cic_ids2017.load(tmp_path / "raw", log=lambda *_: None)
    assert set(flow_feature_names()) <= set(df.columns)
    assert sorted(df["label"].unique()) == ["BENIGN", "PortScan", "WebAttack"]
    assert np.isfinite(df[flow_feature_names()].to_numpy()).all(), "Infinity/NaN rows dropped"
    assert len(df) == 150 - 2, "2 bad rows dropped; the 5 exact duplicates removed"
    assert df["day"].iloc[0] == "Tuesday"


def test_loader_explains_missing_data(tmp_path):
    with pytest.raises(FileNotFoundError, match="unb.ca"):
        cic_ids2017.load(tmp_path / "empty")


# ── flow classifier ──

@pytest.fixture
def trained_rf(tmp_path, isolated_models_dir):
    synthetic_cic_csv(tmp_path / "raw" / "Friday.csv", rows_per_class=300)
    meta = train_rf.main(["--raw", str(tmp_path / "raw"), "--trees", "20", "--out", str(isolated_models_dir / "flow_rf.joblib"),
                          "--report-dir", str(tmp_path / "reports")])
    return meta, tmp_path


def test_training_writes_bundle_and_honest_report(trained_rf):
    meta, tmp = trained_rf
    assert "destination_port" not in meta["features"], "port shortcut excluded by default"
    assert meta["excludedFeatures"] == ["destination_port"]
    assert set(meta["metrics"]["perClass"]) == {"BENIGN", "PortScan", "WebAttack"}
    assert meta["metrics"]["macroF1"] > 0.9  # synthetic classes are easy to separate
    assert meta["rows"]["test"] == pytest.approx(0.2 * (meta["rows"]["train"] + meta["rows"]["test"]), abs=2)
    report = (tmp / "reports" / "flow_rf_report.md").read_text(encoding="utf-8")
    assert "Confusion matrix" in report and "unverified until the Milestone 6" in report


def test_flow_prediction_with_explanation(trained_rf):
    scan = {"flow_duration": 50, "total_fwd_packets": 1, "total_bwd_packets": 1, "total_fwd_bytes": 0,
            "syn_flag_count": 1, "rst_flag_count": 1}
    web = {"flow_duration": 2e6, "total_fwd_packets": 20, "total_bwd_packets": 30, "total_fwd_bytes": 2e4,
           "syn_flag_count": 0, "rst_flag_count": 0}
    res = models.predict_flows([{"id": "a", "features": scan}, {"id": "b", "features": web}])
    assert res[0]["label"] == "PortScan" and res[0]["confidence"] > 0.5
    assert res[0]["explanation"], "attacks come with an explanation"
    assert {"feature", "value", "typical", "deviation"} <= set(res[0]["explanation"][0])
    assert res[1]["label"] == "BENIGN" and res[1]["explanation"] == []
    assert "fin_flag_count" in res[0]["missingFeatures"]  # reported, not silently assumed


def test_prediction_without_model_is_a_clear_409():
    r = client.post("/predict/flows", json={"flows": [{"id": "x", "features": {}}]}, headers=TOKEN)
    assert r.status_code == 409 and "not trained" in r.json()["detail"]


# ── host baseline ──

def _window(i, rng, **over):
    f = {n: float(rng.poisson(3)) for n in host_feature_names()}
    f.update({"unique_dst_ports": float(rng.integers(1, 4)), "failed_conn_out": 0.0, "bytes_out": float(rng.integers(1e3, 5e4))})
    f.update(over)
    return {"id": str(i), "hostIp": f"10.0.0.{i % 5 if isinstance(i, int) else 99}", "features": f}


def test_baseline_training_and_scoring():
    rng = np.random.default_rng(1)
    normal = [_window(i, rng) for i in range(400)]
    r = client.post("/models/host-baseline/train", headers=TOKEN, json={
        "windows": normal, "source": "simulation", "periodStart": "2026-12-18T10:00:00Z",
        "periodEnd": "2026-12-18T11:00:00Z", "requestedBy": "a@xenonet.test"})
    assert r.status_code == 200, r.text
    meta = r.json()["model"]
    assert meta["windows"] == 400 and meta["source"] == "simulation" and meta["hosts"] == 5

    scan = _window("scan", rng, unique_dst_ports=500.0, failed_conn_out=497.0, flows_out=500.0)
    body = client.post("/predict/host-windows", headers=TOKEN, json={"windows": [scan, _window("ok", rng)]}).json()
    assert body["modelTrainedAt"] == meta["trainedAt"], "responses name the model version"
    res = body["results"]
    assert res[0]["isAnomaly"] and res[0]["percentile"] >= 99.5
    assert set(res[0]["reasons"]) <= {"isolation_forest", "beyond_baseline_range"} and res[0]["reasons"]
    top = {e["feature"] for e in res[0]["explanation"][:3]}
    assert top & {"unique_dst_ports", "failed_conn_out", "flows_out"}
    assert not res[1]["isAnomaly"] and res[1]["explanation"] == []

    status = client.get("/models", headers=TOKEN).json()
    assert status["hostBaseline"]["available"] and not status["flowClassifier"]["available"]


def test_range_check_catches_what_isolation_forest_cannot():
    """Normal traffic never has failed connections, so the forest can't split on that
    feature; a host with 198 failures must still be flagged, with the reason given."""
    rng = np.random.default_rng(3)
    normal = [_window(i, rng) for i in range(150)]
    models.train_baseline(normal, {"source": "simulation"})
    sneaky = _window("x", rng, failed_conn_out=198.0)  # everything else normal
    r = models.score_windows([sneaky, _window("ok", rng, failed_conn_out=3.0)])
    assert r[0]["isAnomaly"] and "beyond_baseline_range" in r[0]["reasons"]
    assert r[0]["beyondRange"][0]["feature"] == "failed_conn_out" and r[0]["beyondRange"][0]["baselineMax"] == 0
    assert not r[1]["isAnomaly"], "3 failures stays below the margin of 10"


def test_baseline_needs_enough_data():
    rng = np.random.default_rng(2)
    r = client.post("/models/host-baseline/train", headers=TOKEN, json={
        "windows": [_window(i, rng) for i in range(10)], "source": "live", "periodStart": "a", "periodEnd": "b"})
    assert r.status_code == 400 and "at least 100" in r.json()["detail"]


# ── API security / validation ──

def test_endpoints_require_internal_token():
    assert client.get("/models").status_code == 401
    for path in ("/predict/flows", "/predict/host-windows", "/models/host-baseline/train"):
        assert client.post(path, json={}).status_code == 401


def test_input_limits():
    too_many = {f"f{i}": 1.0 for i in range(101)}
    r = client.post("/predict/flows", headers=TOKEN, json={"flows": [{"id": "x", "features": too_many}]})
    assert r.status_code == 422
    r = client.post("/models/host-baseline/train", headers=TOKEN,
                    json={"windows": [], "source": "rm -rf", "periodStart": "a", "periodEnd": "b"})
    assert r.status_code == 422


# ── Milestone 6: cross-domain lab evaluation ──

def _lab_case(t0=1_700_000_000.0):
    from datetime import datetime, timezone
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: E731
    att, tgt = "192.168.56.1", "192.168.56.101"
    manifest = {"kind": "xenonet-lab-manifest", "runId": "lab-test", "attacker": att, "target": tgt, "phases": [
        {"scenario": "normal_web", "label": "BENIGN", "start": iso(t0), "end": iso(t0 + 10), "error": None},
        {"scenario": "portscan", "label": "PortScan", "start": iso(t0 + 20), "end": iso(t0 + 30), "error": None},
    ]}
    scan = {"flow_duration": 50, "total_fwd_packets": 1, "total_bwd_packets": 1, "total_fwd_bytes": 0,
            "syn_flag_count": 1, "rst_flag_count": 1}
    web = {"flow_duration": 2e6, "total_fwd_packets": 20, "total_bwd_packets": 30, "total_fwd_bytes": 2e4,
           "syn_flag_count": 0, "rst_flag_count": 0}
    flows, n = [], 0

    def add(t, src, dst, port, feats):
        nonlocal n
        n += 1
        flows.append({"flowId": f"f{n}", "startTs": iso(t), "srcIp": src, "dstIp": dst, "dstPort": port,
                      "protocol": "TCP", "features": feats})

    for i in range(30):
        add(t0 + i * 0.3, att, tgt, 80, web)                    # normal phase -> BENIGN
        add(t0 + 20 + i * 0.3, att, tgt, i + 1, scan)           # scan phase, attacker<->target -> PortScan
    for i in range(5):
        add(t0 + 21 + i, att, "192.168.56.50", 443, web)         # other host during the scan -> BENIGN
    for i in range(3):
        add(t0 + 15 + i, att, tgt, 80, web)                     # quiet gap -> left out
    return manifest, flows


def test_lab_labels_follow_the_manifest():
    from training.evaluate_lab import label_flows

    manifest, flows = _lab_case()
    labelled, skipped = label_flows(flows, manifest)
    counts = {}
    for _, lbl in labelled:
        counts[lbl] = counts.get(lbl, 0) + 1
    assert counts == {"BENIGN": 35, "PortScan": 30}
    assert skipped == {"startedBetweenPhases": 3}


def test_lab_evaluation_report_and_status(trained_rf):
    import json
    from training import evaluate_lab

    manifest, flows = _lab_case()
    r = evaluate_lab.evaluate(flows, manifest, threshold=0.7)
    assert r["flows"] == {"scored": 65, "startedBetweenPhases": 3}
    assert r["perLabel"]["PortScan"]["recall"] == 1.0
    assert r["perLabel"]["BENIGN"]["falsePositiveRate"] == 0.0
    assert r["cicComparison"]["PortScan"]["cicRecall"] is not None
    md = evaluate_lab.write_reports(r)
    assert "Macro attack recall" in md.read_text(encoding="utf-8") and "Caveats" in md.read_text(encoding="utf-8")

    status = client.get("/models", headers=TOKEN).json()
    lab = status["flowClassifier"]["labEvaluation"]
    assert lab["runId"] == "lab-test" and lab["matchesCurrentModel"] is True
    assert lab["summary"]["benignFalsePositiveRate"] == 0.0

    # the threshold matters: at 1.01 nothing can be flagged
    assert evaluate_lab.evaluate(flows, manifest, threshold=1.01)["perLabel"]["PortScan"]["recall"] == 0.0
    # a stale report (older model) is marked as such
    latest = evaluate_lab.settings.reports_dir / "lab_eval_latest.json"
    data = json.loads(latest.read_text())
    data["model"]["trainedAt"] = "2000-01-01T00:00:00+00:00"
    latest.write_text(json.dumps(data))
    assert client.get("/models", headers=TOKEN).json()["flowClassifier"]["labEvaluation"]["matchesCurrentModel"] is False


def test_lab_evaluation_without_model_or_matching_flows(trained_rf):
    from training import evaluate_lab

    manifest, flows = _lab_case()
    with pytest.raises(ValueError, match="right capture/manifest"):
        evaluate_lab.evaluate([{**f, "startTs": "2001-01-01T00:00:00Z"} for f in flows], manifest)
