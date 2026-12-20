"""XenoNet lab command line.

    python -m xenonet_agent.lab check 192.168.56.101
    python -m xenonet_agent.lab run   192.168.56.101 [--plan default] [--normal-seconds 120] ...
    python -m xenonet_agent.lab flows lab\\captures\\lab-....pcap

`run` asks for confirmation unless --yes is given.
"""
import argparse
import json
import logging
import os
import sys
from pathlib import Path

from xenonet_agent.config import ROOT_DIR, settings
from xenonet_agent.lab.guard import LIMITS, LabTargetRejected, check_lab_target
from xenonet_agent.lab.offline import pcap_to_records, write_jsonl
from xenonet_agent.lab.runner import run_plan
from xenonet_agent.lab.scenarios import DEFAULT_PLAN, SCENARIOS, LabOptions

CAPTURES = ROOT_DIR / "lab" / "captures"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m xenonet_agent.lab", description="XenoNet VirtualBox lab tooling")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="check that an address is an allowed lab target")
    c.add_argument("target")

    r = sub.add_parser("run", help="record labelled lab traffic against your lab VM")
    r.add_argument("target")
    r.add_argument("--plan", default="default",
                   help=f"'default' or a comma list of: {', '.join(SCENARIOS)}  (default: {','.join(DEFAULT_PLAN)})")
    r.add_argument("--normal-seconds", type=float, default=120)
    r.add_argument("--scan-ports", default="1-1024")
    r.add_argument("--ssh-user", default=settings.lab_ssh_user, help="default: XENONET_LAB_SSH_USER from .env")
    r.add_argument("--ssh-attempts", type=int, default=40)
    r.add_argument("--flood-seconds", type=float, default=30)
    r.add_argument("--flood-rate", type=int, default=150)
    r.add_argument("--gap", type=float, default=10, help="quiet seconds between phases")
    r.add_argument("--out", type=Path, default=CAPTURES)
    r.add_argument("--yes", action="store_true", help="don't ask for confirmation")

    f = sub.add_parser("flows", help="convert a lab pcap into flows + host windows (JSON lines) for evaluation")
    f.add_argument("pcap", type=Path)
    f.add_argument("--out", type=Path, help="default: <pcap>.flows.jsonl")

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")

    if a.cmd == "check":
        try:
            info = check_lab_target(a.target, settings.lab_networks)
        except LabTargetRejected as exc:
            print(f"REJECTED: {exc}")
            return 2
        print(f"OK: {info['target']} is in lab network {info['network']} via '{info['iface']}' (this machine: {info['localIp']})")
        return 0

    if a.cmd == "run":
        plan = DEFAULT_PLAN if a.plan == "default" else [x.strip() for x in a.plan.split(",") if x.strip()]
        try:
            info = check_lab_target(a.target, settings.lab_networks)
        except LabTargetRejected as exc:
            print(f"REJECTED: {exc}")
            return 2
        key = settings.lab_ssh_key
        if key and not os.path.isabs(key):
            key = str(ROOT_DIR / key)
        if key and not os.path.isfile(key):
            print(f"Note: XENONET_LAB_SSH_KEY points to {key}, which does not exist; it is ignored.")
            key = ""
        opts = LabOptions(ssh_user=a.ssh_user, ssh_password=settings.lab_ssh_password.get_secret_value(), ssh_key=key,
                          normal_seconds=a.normal_seconds, scan_ports=a.scan_ports, ssh_attempts=a.ssh_attempts,
                          flood_seconds=a.flood_seconds, flood_rate=a.flood_rate)
        print(f"Lab target {info['target']} ({info['network']}, interface '{info['iface']}')")
        print("Plan: " + " -> ".join(f"{n} [{SCENARIOS[n].label}]" for n in plan if n in SCENARIOS))
        if not (opts.ssh_key or opts.ssh_password) and "normal_ssh" in plan:
            print("Note: neither XENONET_LAB_SSH_KEY nor XENONET_LAB_SSH_PASSWORD is set in .env, so the normal_ssh phase will be skipped.")
        print(f"Limits: <= {LIMITS['max_ports']} ports, <= {LIMITS['max_ssh_attempts']} SSH attempts, "
              f"HTTP flood <= {LIMITS['max_flood_seconds']} s at <= {LIMITS['max_flood_rate']} req/s")
        if not a.yes and input("This sends test attack traffic to the lab VM above. Continue? [y/N] ").strip().lower() != "y":
            print("Cancelled.")
            return 1
        m = run_plan(a.target, plan, opts, settings.lab_networks, a.out, gap_seconds=a.gap)
        print(f"\nRecorded {m.get('packetsRecorded', 0)} packets (headers only).")
        print(f"  capture : {a.out / m['pcap']}")
        print(f"  manifest: {m['manifestPath']}")
        print(f"Next: python -m xenonet_agent.lab flows \"{a.out / m['pcap']}\"")
        return 0

    if a.cmd == "flows":
        result = pcap_to_records(a.pcap, settings)
        out = a.out or a.pcap.with_suffix(".flows.jsonl")
        write_jsonl(result, out)
        print(f"{result['packets']} packets -> {len(result['flows'])} flows, {len(result['hostWindows'])} host windows")
        print(f"  written to {out}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
