"""Cross-domain evaluation: the CIC-IDS2017 model on traffic XenoNet measured in YOUR lab.

    python -m training.evaluate_lab --flows <run>.flows.jsonl --manifest <run>.manifest.json

Ground truth comes from the lab manifest: a flow between the attacker and the
target that STARTED during an attack phase gets that phase's label; flows in
normal phases are BENIGN. Flows that started in the quiet gaps between phases
are left out (reported, not scored) because their label is not known for sure.

Predictions use the same rule as the live backend: an attack label only counts
if its probability is >= the confidence threshold (default 0.7), else BENIGN.

Writes reports/lab_eval_<runId>.{json,md} and reports/lab_eval_latest.json
(the AI engine shows the latest one next to the model's CIC scores).
"""
import argparse
import json
import shutil
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import settings
from app.ml import models

LATEST = "lab_eval_latest.json"


def _ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def load_jsonl(path: Path) -> tuple[dict, list[dict], list[dict]]:
    header, flows, windows = {}, [], []
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            t = r.pop("type", None)
            if t == "header":
                header = r
            elif t == "flow":
                flows.append(r)
            elif t == "hostWindow":
                windows.append(r)
    return header, flows, windows


def label_flows(flows: list[dict], manifest: dict, grace: float = 1.0) -> tuple[list[tuple[dict, str]], dict]:
    """Returns [(flow, trueLabel)] for scorable flows, plus counts of what was left out."""
    phases = [(_ts(p["start"]), _ts(p["end"]) + grace, p["label"]) for p in manifest["phases"]]
    pair = {manifest["attacker"], manifest["target"]}
    labelled, skipped = [], Counter()
    for f in flows:
        start = _ts(f["startTs"])
        phase = next((p for p in phases if p[0] <= start <= p[1]), None)
        if phase is None:
            skipped["startedBetweenPhases"] += 1
            continue
        involved = {f["srcIp"], f["dstIp"]} == pair
        if phase[2] != "BENIGN" and not involved:
            labelled.append((f, "BENIGN"))  # other traffic during an attack phase is not the attack
        else:
            labelled.append((f, phase[2]))
    return labelled, dict(skipped)


def evaluate(flows: list[dict], manifest: dict, threshold: float = 0.7) -> dict:
    bundle = models.registry.get(models.FLOW_RF)
    if not bundle:
        raise models.ModelUnavailable("flow classifier not trained yet (run: python -m training.train_rf)")
    labelled, skipped = label_flows(flows, manifest)
    if not labelled:
        raise ValueError("no flows fall inside the manifest's phases – is this the right capture/manifest pair?")

    preds = []
    for i in range(0, len(labelled), 5000):
        chunk = labelled[i:i + 5000]
        preds += models.predict_flows([{"id": f["flowId"], "features": f["features"]} for f, _ in chunk], top_features=0)

    rows = []
    for (f, truth), p in zip(labelled, preds):
        raw = p["label"]
        final = raw if raw != "BENIGN" and p["confidence"] >= threshold else "BENIGN"
        rows.append({"truth": truth, "pred": final, "raw": raw, "conf": p["confidence"],
                     "dstPort": f["dstPort"], "protocol": f.get("protocol")})

    by_truth: dict[str, list] = defaultdict(list)
    for r in rows:
        by_truth[r["truth"]].append(r)
    per_label = {}
    for label, rs in sorted(by_truth.items()):
        n = len(rs)
        same = sum(r["pred"] == label for r in rs)
        any_attack = sum(r["pred"] != "BENIGN" for r in rs)
        per_label[label] = {
            "flows": n,
            "predicted": dict(Counter(r["pred"] for r in rs).most_common()),
            # BENIGN: share wrongly flagged. Attacks: share found with the right family / as any attack.
            **({"falsePositiveRate": round(any_attack / n, 4)} if label == "BENIGN" else
               {"recall": round(same / n, 4), "detectedAsAnyAttack": round(any_attack / n, 4)}),
            "meanConfidenceOfTop": round(sum(r["conf"] for r in rs) / n, 4),
        }
    predicted_attack = [r for r in rows if r["pred"] != "BENIGN"]
    precision = round(sum(r["pred"] == r["truth"] for r in predicted_attack) / len(predicted_attack), 4) if predicted_attack else None

    labels = sorted({r["truth"] for r in rows} | {r["pred"] for r in rows})
    matrix = [[sum(1 for r in rows if r["truth"] == t and r["pred"] == p) for p in labels] for t in labels]
    attack_labels = [lbl for lbl in per_label if lbl != "BENIGN"]
    cic = bundle["meta"]["metrics"]["perClass"]
    return {
        "kind": "xenonet-lab-evaluation", "version": 1,
        "runId": manifest["runId"], "evaluatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": {"trainedAt": bundle["meta"]["trainedAt"], "dataset": bundle["meta"]["dataset"],
                  "excludedFeatures": bundle["meta"]["excludedFeatures"]},
        "threshold": threshold,
        "lab": {"attacker": manifest["attacker"], "target": manifest["target"],
                "phases": [{k: p[k] for k in ("scenario", "label", "start", "end", "error")} for p in manifest["phases"]]},
        "flows": {"scored": len(rows), **skipped},
        "perLabel": per_label,
        "summary": {
            "attackRecall": {lbl: per_label[lbl]["recall"] for lbl in attack_labels},
            "macroAttackRecall": round(sum(per_label[lbl]["recall"] for lbl in attack_labels) / len(attack_labels), 4)
            if attack_labels else None,
            "benignFalsePositiveRate": per_label.get("BENIGN", {}).get("falsePositiveRate"),
            "precisionOfAlerts": precision,
        },
        "cicComparison": {lbl: {"cicRecall": cic[lbl]["recall"] if lbl in cic else None,
                                "labRecall": per_label[lbl].get("recall", None)} for lbl in attack_labels},
        "confusionMatrix": {"labels": labels, "matrix": matrix},
        "notes": [
            "One attacker and one target, short Python-generated scenarios: a small sample, not a benchmark.",
            "The lab tools differ from CIC-IDS2017's (nmap, Patator, Hulk...), so some differences are expected "
            "even before network effects.",
            "Attack flows are labelled by time window and host pair; a few flows in an attack phase may be "
            "benign protocol housekeeping.",
        ],
    }


def markdown(r: dict) -> str:
    s = r["summary"]
    pct = lambda v: "–" if v is None else f"{v * 100:.1f}%"  # noqa: E731
    out = [f"# Lab evaluation {r['runId']}", "",
           f"Flow classifier trained {r['model']['trainedAt']} on {r['model']['dataset']}; "
           f"evaluated {r['evaluatedAt']} on traffic recorded by XenoNet between {r['lab']['attacker']} and "
           f"{r['lab']['target']}. Attack labels count only at confidence ≥ {r['threshold']}.", "",
           f"- Flows scored: {r['flows']['scored']} (left out, started between phases: "
           f"{r['flows'].get('startedBetweenPhases', 0)})",
           f"- Macro attack recall: **{pct(s['macroAttackRecall'])}**",
           f"- Benign flows wrongly flagged: **{pct(s['benignFalsePositiveRate'])}**",
           f"- Alerts that were correct (precision): {pct(s['precisionOfAlerts'])}", "",
           "| Label | Flows | Lab result | CIC-IDS2017 recall | Predicted as |", "|---|---|---|---|---|"]
    for lbl, v in r["perLabel"].items():
        res = f"{pct(v['falsePositiveRate'])} false positives" if lbl == "BENIGN" else f"{pct(v['recall'])} recall"
        cic = "" if lbl == "BENIGN" else pct(r["cicComparison"][lbl]["cicRecall"])
        out.append(f"| {lbl} | {v['flows']} | {res} | {cic} | " + ", ".join(f"{k} {n}" for k, n in v["predicted"].items()) + " |")
    out += ["", "## Phases", "", "| Scenario | Label | Start | End | Error |", "|---|---|---|---|---|"]
    out += [f"| {p['scenario']} | {p['label']} | {p['start']} | {p['end']} | {p['error'] or ''} |" for p in r["lab"]["phases"]]
    out += ["", "## Caveats", ""] + [f"- {n}" for n in r["notes"]]
    return "\n".join(out) + "\n"


def write_reports(result: dict, report_dir: Path | None = None) -> Path:
    report_dir = report_dir or settings.reports_dir
    report_dir.mkdir(parents=True, exist_ok=True)
    base = report_dir / f"lab_eval_{result['runId']}"
    base.with_suffix(".json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    base.with_suffix(".md").write_text(markdown(result), encoding="utf-8")
    shutil.copyfile(base.with_suffix(".json"), report_dir / LATEST)
    return base.with_suffix(".md")


def main(argv=None) -> dict:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--flows", type=Path, required=True, help="output of: python -m xenonet_agent.lab flows <pcap>")
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--threshold", type=float, default=0.7)
    ap.add_argument("--report-dir", type=Path, default=None, help="default: ai-engine/reports")
    a = ap.parse_args(argv)
    # Windows consoles default to cp1252, which can't print the report's ≥ and – signs.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    manifest = json.loads(a.manifest.read_text(encoding="utf-8"))
    if manifest.get("kind") != "xenonet-lab-manifest":
        raise SystemExit(f"{a.manifest} is not a XenoNet lab manifest")
    _, flows, _ = load_jsonl(a.flows)
    result = evaluate(flows, manifest, a.threshold)
    md = write_reports(result, a.report_dir)
    print(markdown(result))
    print(f"Report: {md}")
    return result


if __name__ == "__main__":
    main()
