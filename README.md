# XenoNet

**See what's happening on your network, spot unusual behaviour, investigate it, and respond safely.**

XenoNet is a network security and troubleshooting platform for a home or lab network. A small agent watches
the traffic on your PC, machine-learning models flag anything unusual, related alerts are grouped into
incidents, and a built-in investigator explains each one using only the evidence it actually recorded. When
needed, an administrator can approve a short, automatically-expiring firewall block of a lab machine.

> **Honesty first:** XenoNet never shows made-up data. Anything simulated or replayed is labelled as such on
> every page and in every report. The [known limits](#known-limits) are listed below.

---

## What it does

| | Feature | In short |
|---|---|---|
| 📡 | **Live monitoring** | Captures traffic (metadata only, never content) and shows throughput, connections, failed connections and latency in real time. |
| 🗺️ | **Network map** | A live map of the devices you talk to, the gateway and the internet. |
| 💻 | **Device inventory** | Every device seen on your network, with online/offline history. |
| 🩺 | **Diagnostics** | One-click checks: connectivity, ping, traceroute, DNS, HTTP(S), TCP port, interfaces. They tell you *where* a problem is. |
| 🧠 | **Threat detection** | Two ML models: one learns what's *normal for your network*, the other recognises known attack types. |
| 🚨 | **Incidents** | Hundreds of alerts about one event become **one** incident, with severity, assignment, notes and a timeline. |
| 🔎 | **AI investigation** | A written explanation of each incident where every sentence cites stored evidence; unsupported claims are removed automatically. |
| 🛡️ | **Containment & automation** | Rules that react to incidents, and admin-approved, time-limited firewall blocks of lab machines. |
| 📄 | **Reports** | Security summaries and per-incident reports, as Markdown or PDF. |
| 👥 | **Users & audit log** | Viewer / analyst / admin roles, and a permanent record of every important action. |

## How it works

```
  Your network
       │  packets
       ▼
 ┌────────────┐   flows    ┌────────────┐   features   ┌────────────┐
 │   Agent    │ ─────────► │  Backend   │ ───────────► │ AI engine  │
 │  (Python)  │            │ (Node.js)  │ ◄─────────── │  (Python)  │
 └────────────┘            └─────┬──────┘  detections  └────────────┘
  capture · diagnostics          │  stores everything in MongoDB
  firewall (lab only)            ▼
                          ┌────────────┐
                          │  Website   │  dashboards, incidents, reports
                          │  (React)   │
                          └────────────┘
```

1. The **agent** captures packets on your PC and groups them into *flows* (one conversation between two
   addresses). It never stores what's inside the packets.
2. The **backend** stores the flows and asks the **AI engine** to score them.
3. Anything unusual becomes a **detection**; related detections are grouped into an **incident**.
4. You investigate it on the **website**, run diagnostics, ask questions, and, if it's a lab machine,
   request a temporary block that an admin must approve.

## Quick start

You'll need Windows 11 with **Node.js 22+**, **Python 3.12+** and **MongoDB 8** (running as a Windows service).
For live capture, also install **Npcap** (tick *WinPcap API-compatible mode*).

```powershell
git clone https://github.com/Ayaan-Khan7/XenoNet.git
cd XenoNet

# 1. Create the .env file with fresh random secrets
powershell -ExecutionPolicy Bypass -File scripts\setup-env.ps1

# 2. Install dependencies
cd backend;   npm install; cd ..
cd frontend;  npm install; cd ..
cd ai-engine; python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt; cd ..
cd agent;     python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt; cd ..

# 3. Start everything
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```

Your browser opens **http://localhost:5000**. On the first visit you create the administrator account.

The agent starts in **simulation mode**: it generates clearly-labelled fake traffic, including the occasional
port scan, so you can try every feature without touching a real network. For a guided tour, see
[`docs/demo.md`](docs/demo.md).

### Watching your real network

Set `XENONET_AGENT_MODE=live` in `.env` and restart. After 15–20 minutes of normal use, go to
**Threat Detection → Train baseline** so XenoNet learns what "normal" looks like on *your* network.

### Ways to run it

| Goal | Command |
|---|---|
| Run it (production mode) | `scripts\start.ps1`, then stop it with `scripts\stop.ps1` |
| Start automatically at login | `scripts\autostart.ps1` (`-Remove` to turn off) |
| Share a temporary public link | `scripts\tunnel.ps1` (`-Stop` to end it) |
| Develop (live reload, one window per service) | `scripts\dev-start.ps1`, then open http://localhost:5173 |

All scripts are run as `powershell -ExecutionPolicy Bypass -File scripts\<name>.ps1`. Firewall blocks need
the agent to run as Administrator, so `start.ps1` shows one Windows prompt. Details are in
[`docs/deploy.md`](docs/deploy.md).

## Safety by design

XenoNet watches networks and can block a machine, so it is careful by default:

- **Read-only unless you approve.** The only action that changes the network is blocking a lab machine. It
  needs an admin's approval, is limited to the lab network (never your PC, your router or the internet),
  and expires automatically, enforced twice.
- **No command execution.** Diagnostics and firewall changes use fixed, validated commands. There is no
  way to run arbitrary commands.
- **Private by default.** Only connection metadata is stored, never content. Everything listens on your PC
  only, and the first admin account can only be created on the PC itself.
- **Accountable.** Roles (viewer, analyst, admin), hashed passwords, rate-limited logins, and an append-only
  audit log of every important action.
- **No invented AI answers.** Every statement in an investigation must cite stored evidence; numbers,
  addresses or test results that aren't in that evidence are removed before you see them.

More in [`docs/security.md`](docs/security.md).

## Known limits

- **The attack classifier doesn't generalise.** Trained on the public CIC-IDS2017 dataset, it scores 99.8%
  on that dataset, but caught **0%** of the attacks in our own VirtualBox lab. It learned the 2017 test
  network, not attacks in general. On your own network, rely on the **baseline model**, which learns from
  your traffic. Full numbers: [cross-domain result](docs/features.md#cross-domain-result).
- **The investigation writer is a placeholder.** It uses fixed rules, not a language model, and is labelled
  "mock" everywhere. A real model can be plugged in later; the evidence and grounding checks stay the same.
- **A laptop sees its own traffic.** On Wi-Fi you see your PC's connections plus broadcasts, not other
  devices' private traffic. The VirtualBox lab gives a network you can fully observe.

## What has been tested

Everything below was run for real on a Windows 11 PC, not just in automated tests:

- ✅ Live capture on Wi-Fi, all seven diagnostics, device discovery
- ✅ A full attack run against an Ubuntu lab VM (port scan, SSH brute force, HTTP flood), scored by the classifier
- ✅ A real Windows Firewall block of the lab VM: applied, VM cut off, removed automatically on expiry
- ✅ Production mode, auto-start at login, and access over the internet through a Cloudflare tunnel
- ✅ Incidents, AI investigation, containment workflow and reports, in simulation mode

Not yet tested end to end: a *live* incident leading to a real block in one run, and a custom-domain tunnel.

**Automated tests:** 206 in total (backend 76, AI engine 32, agent 98):

```powershell
cd backend;   npm test
cd ai-engine; .\.venv\Scripts\python.exe -m pytest tests
cd agent;     .\.venv\Scripts\python.exe -m pytest tests
```

## Tech stack

| Part | Built with | Folder |
|---|---|---|
| Website | React, Vite, Tailwind CSS, Recharts, Socket.IO | `frontend/` |
| Backend | Node.js, Express, MongoDB (Mongoose), Socket.IO | `backend/` |
| AI engine | Python, FastAPI, scikit-learn (Random Forest, Isolation Forest), pandas, NumPy | `ai-engine/` |
| Agent | Python, Scapy + Npcap, psutil, FastAPI | `agent/` |

## Documentation

| Document | What's inside |
|---|---|
| [`docs/features.md`](docs/features.md) | How every feature works in detail, with its API |
| [`docs/demo.md`](docs/demo.md) | A step-by-step demo in simulation mode |
| [`docs/architecture.md`](docs/architecture.md) | Services, data flow, and how a packet becomes a report |
| [`docs/security.md`](docs/security.md) | Threat model and every safety control |
| [`docs/lab.md`](docs/lab.md) | Setting up the VirtualBox lab and running attack scenarios |
| [`docs/deploy.md`](docs/deploy.md) | Production mode, auto-start, remote access, updating |

## Credits

UI design inspired by [Homarr](https://github.com/homarr-labs/homarr) (Apache-2.0); see [`NOTICE`](NOTICE).
Attack data: [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), Canadian Institute for Cybersecurity.
