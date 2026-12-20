# XenoNet VirtualBox lab (Milestone 6)

The flow classifier is trained on **CIC-IDS2017**, traffic recorded in 2017 in a
Canadian university lab with its own tools. Its test scores say how well it does on
*that* traffic. The question that matters is different: **how well does it do on
traffic XenoNet itself measures?** This lab answers it with a small, honest experiment.

```
 Windows PC (XenoNet)                         Lab VM (Ubuntu Server)
 192.168.56.1  ── VirtualBox host-only ──►   192.168.56.101
 runs the scenarios, records headers          nginx (web) + OpenSSH
                 ▲                                │
                 └── only this private, virtual network; nothing leaves your PC
```

1. The PC runs labelled **scenarios** against the VM, one after another, and records the
   traffic (packet headers only).
2. A **manifest** records exactly when each scenario ran: the ground truth.
3. The capture goes through XenoNet's normal flow code, and each flow is scored by the model.
4. The report compares the result with the model's CIC-IDS2017 scores.

## Safety rules (enforced in code)

* Targets must be an IP inside `XENONET_LAB_CIDRS` (default `192.168.56.0/24`), on a network
  **directly attached** to this PC, and never the PC itself. Hostnames are refused.
* Every scenario has hard caps (`agent/xenonet_agent/lab/guard.py`): at most 1024 ports, 60 SSH
  attempts, and an HTTP flood of at most 60 s at 300 requests/s.
* The failed-login scenario only uses random **wrong** passwords; it never knows the real one.
* `run` asks for confirmation and prints the plan first.
* Only run this against a VM **you** created. Never point `XENONET_LAB_CIDRS` at a shared or real network.

## 1. Install VirtualBox

Download VirtualBox 7 for Windows from https://www.virtualbox.org/wiki/Downloads and install
it. The installer adds a **host-only network**: an adapter called *VirtualBox Host-Only Ethernet
Adapter* with address **192.168.56.1**. Check it in PowerShell:

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '192.168.56.*'
```

## 2. Create the VM

Download **Ubuntu Server 24.04 LTS** (https://ubuntu.com/download/server), then in VirtualBox:

| Setting | Value |
|---|---|
| Memory / CPUs / disk | 2048 MB / 1–2 / 15 GB |
| Adapter 1 | **NAT**: internet access for installing packages |
| Adapter 2 | **Host-only Adapter**: *VirtualBox Host-Only Ethernet Adapter* |

> **If the installer stops at "Begin: Loading essential drivers…"**: Windows' own hypervisor is holding
> VT-x (Core Isolation / Memory Integrity, WSL2 or Hyper-V), so VirtualBox runs in its slower Hyper-V mode
> (the VM log says `Attempting fall back to NEM: VT-x is not available`). Power the VM off, set it to
> **1 CPU** (`VBoxManage modifyvm xenonet-lab --cpus 1`) and start it again. Booting and installing
> are slow in this mode but work. If the kernel then panics with *"IO-APIC + timer doesn't work"*, add the
> kernel option `no_timer_check` (at the installer's boot menu press `e`, append it to the `linux` line,
> then Ctrl+X; after installing, add it to `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub` and run
> `sudo update-grub`).

During the Ubuntu install, tick **Install OpenSSH server**. After the first boot, log in and run
`ip -4 addr` to find the VM's `192.168.56.x` address (usually `192.168.56.101`). If adapter 2 has no
address, run `sudo dhclient` or check that the adapter is attached.

## 3. Set up the target (inside the VM)

From Windows PowerShell, in the `xenonet` folder (use your own VM username):

```powershell
scp lab\vm\setup-target.sh youruser@192.168.56.101:
ssh youruser@192.168.56.101 "sudo bash setup-target.sh"
```

The script installs nginx and creates the account `labuser` with a random password. It allows
password login for that account **only from 192.168.56.0/24**, then prints the password. Add the two
printed lines to `xenonet\.env`:

```
XENONET_LAB_SSH_USER=labuser
XENONET_LAB_SSH_PASSWORD=<printed password>   # lab-only test value
```

**Key instead of password (preferred).** Create a lab-only key (`ssh-keygen -t ed25519 -N "" -f
agent\state\lab_ssh\id_ed25519`; `agent/state/` is git-ignored) and run the script with
`LAB_SSH_PUBKEY="<contents of id_ed25519.pub>"`. labuser then accepts that key, its random password is
never shown (failed-login attempts still fail realistically), and `.env` gets
`XENONET_LAB_SSH_KEY=agent/state/lab_ssh/id_ed25519` instead of a password.

The same thing can be done with no manual steps at all: VirtualBox's unattended install
(`VBoxManage unattended install … --script-template <file>`) with an autoinstall template that adds
`ssh: {install-server: true, authorized-keys: [<public key>]}` and, under `user-data:`, writes
`setup-target.sh` with `write_files` and runs it with `runcmd` on first boot.

## 4. Check and run (Windows)

```powershell
cd agent
.\.venv\Scripts\python.exe -m xenonet_agent.lab check 192.168.56.101
.\.venv\Scripts\python.exe -m xenonet_agent.lab run 192.168.56.101
```

The default plan takes about 13 minutes:

| Phase | Label | What happens |
|---|---|---|
| normal_web ×4 | BENIGN | browsing the VM's pages with pauses (2 min each) |
| normal_ssh | BENIGN | a few real SSH sessions with `labuser` (2 min) |
| portscan | PortScan | TCP connect scan of ports 1–1024 |
| ssh_bruteforce | BruteForce | 40 SSH logins with wrong passwords |
| http_flood | DoS | 30 s of short HTTP requests at 150/s, a new connection each |

Phases never overlap and have 10 s of quiet between them. Options: `--plan portscan,normal_web`,
`--normal-seconds 300`, `--gap 15`; see `--help`. Output goes to `lab\captures\` (git-ignored):

* `lab-<time>.pcap` holds packet **headers only**. Payloads are removed before writing; every
  XenoNet feature comes from header fields, so the flows are identical (tested).
* `lab-<time>.manifest.json` is the ground truth: each phase's label, start and end, and the
  hosts involved.

## 5. Convert and evaluate

```powershell
# agent: capture -> flows, with the same code the live agent uses
.\.venv\Scripts\python.exe -m xenonet_agent.lab flows ..\lab\captures\lab-<time>.pcap

# ai-engine: score with the trained flow classifier (train it first, see README)
cd ..\ai-engine
.\.venv\Scripts\python.exe -m training.evaluate_lab `
    --flows ..\lab\captures\lab-<time>.flows.jsonl `
    --manifest ..\lab\captures\lab-<time>.manifest.json
```

This writes `ai-engine\reports\lab_eval_<run>.md/.json`. The **Threat Detection** page shows the
latest result on the flow-classifier card, and side by side with the CIC scores under
*Per-class results*. If you retrain the model, the page marks the lab result as belonging to
an older model.

How flows are labelled: a flow between the PC and the VM that **started** during an attack
phase gets that phase's label. Flows in normal phases are BENIGN. Flows that started in the quiet
gaps are left out and counted in the report. An attack label only counts at confidence ≥ 0.7,
the same rule the live backend uses.

## 6. Watch it live (optional)

To see detections appear in the app while the scenarios run, capture on the host-only adapter:

```
XENONET_AGENT_MODE=live
XENONET_CAPTURE_IFACE=<adapter name, e.g. "Ethernet 2"; see Get-NetAdapter>
```

Restart the agent, open **Live Monitoring** or **Threat Detection**, and run the plan in a
second terminal. To use the host baseline on this network, train it while only normal phases
run, e.g. `--plan normal_web,normal_ssh --normal-seconds 900`.

## Reading the results honestly

* The sample is **small**: one attacker, one target, a few minutes per scenario. It is evidence,
  not a benchmark. Run it more than once before drawing conclusions.
* The lab scenarios are simple Python generators, not CIC's tools (nmap, Patator, Hulk...). A
  low score can mean the model doesn't generalise, or that the traffic differs. Both are worth
  knowing; the report shows what each class was predicted as.
* Models trained on one IDS dataset often score much lower on traffic from a different network.
  That is the reason to measure instead of assuming.

## Troubleshooting

| Problem | Fix |
|---|---|
| `check` says *not on a network attached to this machine* | The host-only adapter is down or has another address; see step 1 |
| `cannot record: ...` | Npcap missing, or installed as admin-only: run the terminal as administrator |
| normal_ssh skipped | `XENONET_LAB_SSH_PASSWORD` is not set in `.env` |
| SSH phases show many `connectionErrors` | sshd's `MaxStartups` dropped connections; that's fine, the flows are still recorded |
| `0 flows` from `flows` | Make sure you passed the `.pcap` from `lab\captures` and that `packetsRecorded` in the manifest is > 0 |

To undo the VM changes: `sudo rm /etc/ssh/sshd_config.d/10-xenonet-lab.conf && sudo userdel -r labuser`,
or delete the VM.
