"""Runs a lab plan: record traffic, run scenarios one after another, write the manifest.

The manifest is the GROUND TRUTH: for every phase it records the label, the exact
start/end time and which hosts took part. Phases never overlap and are separated
by quiet gaps, so a flow's label follows from when it started.
"""
import json
import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from xenonet_agent import system_info
from xenonet_agent.lab.guard import check_lab_target
from xenonet_agent.lab.recorder import HeaderOnlyRecorder
from xenonet_agent.lab.scenarios import SCENARIOS, LabOptions

log = logging.getLogger("agent.lab")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def run_plan(target: str, plan: list[str], options: LabOptions, lab_networks: list, out_dir: Path,
             gap_seconds: float = 10.0, record: bool = True, stop: threading.Event | None = None) -> dict:
    unknown = [p for p in plan if p not in SCENARIOS]
    if unknown:
        raise ValueError(f"unknown scenario(s): {', '.join(unknown)}; choose from {', '.join(SCENARIOS)}")
    info = check_lab_target(target, lab_networks)
    if record:
        ok, reason = system_info.can_capture()
        if not ok:
            raise RuntimeError(f"cannot record: {reason}")

    stop = stop or threading.Event()
    run_id = datetime.now(timezone.utc).strftime("lab-%Y%m%dT%H%M%SZ")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    pcap = out_dir / f"{run_id}.pcap"
    recorder = HeaderOnlyRecorder(info["iface"], info["target"], pcap) if record else None

    manifest = {
        "runId": run_id, "createdAt": _iso(time.time()), "kind": "xenonet-lab-manifest", "version": 1,
        "attacker": info["localIp"], "target": info["target"], "network": info["network"], "iface": info["iface"],
        "pcap": pcap.name if record else None, "gapSeconds": gap_seconds, "phases": [],
    }
    if recorder:
        recorder.start()
        time.sleep(1.0)  # let the sniffer attach before the first packet
    try:
        for i, name in enumerate(plan):
            if stop.is_set():
                break
            sc = SCENARIOS[name]
            log.info("Phase %d/%d: %s (%s)", i + 1, len(plan), name, sc.label)
            print(f"  [{i + 1}/{len(plan)}] {name:<15} label={sc.label:<10}", end="", flush=True)
            start = time.time()
            try:
                details = sc.run(info["target"], options, stop)
                error = None
            except Exception as exc:  # record the failure; keep the timeline honest
                details, error = {}, str(exc)
            end = time.time()
            print(f" {end - start:6.1f}s  {error or json.dumps(details)[:90]}")
            manifest["phases"].append({
                "index": i, "scenario": name, "label": sc.label, "start": _iso(start), "end": _iso(end),
                "details": details, "error": error,
            })
            stop.wait(gap_seconds)
    finally:
        if recorder:
            time.sleep(2.0)  # catch the last FIN/RST packets
            manifest["packetsRecorded"] = recorder.stop()
        manifest["finishedAt"] = _iso(time.time())
        path = out_dir / f"{run_id}.manifest.json"
        path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        manifest["manifestPath"] = str(path)
    return manifest
