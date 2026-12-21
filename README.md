# XenoNet

**Network security monitoring, investigation and automated troubleshooting for a home or lab network.**

XenoNet captures network traffic (or replays a recording, or simulates it), turns it into flows, and detects unusual
behaviour with two machine-learning models. It groups detections into incidents, explains each incident from stored
evidence with a grounded report, and can contain a lab host with an administrator-approved, time-limited firewall
block. Reports summarise all of it.

> **Status: all ten milestones are built and tested** (see [What is verified](#what-is-verified-and-what-is-not)).
> Honest limits up front:
> - The **attack classifier** (Random Forest) scores 99.8% accuracy on CIC-IDS2017's own test data but caught
>   **0%** of the attacks recorded in our VirtualBox lab (it labelled every flow normal). On your own network, rely
>   on the **host baseline** (Isolation Forest), which learns normal from your traffic. See
>   [`ai-engine/reports/`](ai-engine/reports/) and *Cross-domain result* below.
> - The **investigation writer is a mock** (fixed rules, not an AI model). It is labelled as such everywhere, and
>   the grounding check applies to any future real model.
> - **Real firewall blocks** need the agent running as Administrator. Tested for real once (2026-12-21): a 3-minute
>   block of the lab VM created the two `XenoNet-*` rules, cut the VM off, and was removed automatically 12 s after
>   expiry. The full app path (incident → approval → block) is tested with a fake agent.
>
> XenoNet never shows fake data. Simulated and replayed data is labelled as such on every page and report.

## Architecture

```
 Agent (Python, Scapy)  ──batched HTTP──►  Backend (Node/Express :5000)  ◄──REST + Socket.IO──  Frontend (React :5173)
   capture · flows · diagnostics            auth · incidents · policy · LLM       Tailwind · Recharts
   guarded lab enforcement                         │            │
   control API 127.0.0.1:8100  ◄── fixed actions ──┘            ├──► AI engine (FastAPI :8000) RF + Isolation Forest
                                                                 └──► MongoDB :27017
```

| Service | Folder | Port | Role |
|---|---|---|---|
| Frontend | `frontend/` | 5173 | React + Vite + Tailwind dashboard |
| Backend | `backend/` | 5000 | Single writer to MongoDB; auth, RBAC, audit, orchestration, Socket.IO |
| AI engine | `ai-engine/` | 8000 (localhost) | Stateless ML inference + offline training scripts |
| Agent | `agent/` | 8100 (localhost) | Packet capture, flow features, diagnostics, guarded lab restrictions |
| MongoDB | — | 27017 | Persistent storage |

Internal services only listen on `127.0.0.1` and require a shared token (`XENONET_INTERNAL_TOKEN`).

## Prerequisites (Windows 11)

- Node.js 22+ (developed on 24)
- Python 3.12+ (developed on 3.14)
- MongoDB Community Server 8 running as the `MongoDB` Windows service
- Npcap (install with *WinPcap API-compatible mode*) — needed for live capture from Milestone 2
- VirtualBox + one small Linux VM — needed for lab simulations from Milestone 6

## First-time setup

```powershell
cd C:\Users\User\xenonet

# 1. Create .env with random secrets
powershell -ExecutionPolicy Bypass -File scripts\setup-env.ps1

# 2. Node dependencies
cd backend;  npm install;  cd ..
cd frontend; npm install;  cd ..

# 3. Python virtual environments
cd ai-engine; python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt; cd ..
cd agent;     python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt; cd ..
```

## Running

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev-start.ps1
```

This opens one terminal per service. Then browse to **http://localhost:5173**. On first visit
you create the administrator account (this screen only appears while no users exist).

Run services individually instead:

| Service | Command (from its folder) |
|---|---|
| AI engine | `.\.venv\Scripts\python.exe -m app.main` |
| Agent | `.\.venv\Scripts\python.exe -m xenonet_agent.main` |
| Backend | `npm run dev` (auto-restarts on change) |
| Frontend | `npm run dev` |

### Production (deployment on this PC)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start.ps1   # click Yes on the admin prompt (agent)
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

Builds the website once, and the backend serves it at **http://localhost:5000** (no dev server). It runs
every service in the background with logs in `logs\`, uses Secure cookies, and refuses placeholder secrets.
Optional auto-start at logon: `scripts\autostart.ps1`. Details, remote access and updating are in
[`docs/deploy.md`](docs/deploy.md).

## Quick start (simulation, no lab needed)

1. Follow *First-time setup* above, then run `scripts\dev-start.ps1` and open http://localhost:5173.
2. Create the admin account. Leave `XENONET_AGENT_MODE=simulation` and set `XENONET_SIM_ANOMALIES=false` for now.
3. After ~15 minutes (≥ 100 one-minute windows), go to **Threat Detection → Train baseline** (source: simulation).
4. Set `XENONET_SIM_ANOMALIES=true` and restart the agent. Every few minutes the simulator injects a port scan.
5. Watch it become an **incident** (Incident Management). Open it, run **Investigate**, try **Contain…** (simulated:
   the approval workflow runs, nothing is applied), and download its **Report**.

See [`docs/demo.md`](docs/demo.md) for a full walkthrough.

## Monitoring agent: modes (Milestone 2)

Set `XENONET_AGENT_MODE` in `.env`, then restart the agent.

| Mode | What it does | Requirements |
|---|---|---|
| `simulation` | Synthetic traffic on `10.200.0.0/24` + RFC 5737 documentation addresses, with a periodic synthetic port-scan pattern. Labelled **simulation** everywhere. | none |
| `live` | Real packets from your interface via Scapy + Npcap. Metadata only — payloads are never stored. | Npcap; admin rights only if Npcap was installed "admin-only" (the Overview tells you) |
| `replay` | Reads `XENONET_PCAP_PATH` through the same pipeline; original timestamps are kept. | a `.pcap`/`.pcapng` file |

**What a laptop can see:** on switched or Wi-Fi networks you capture *your own* traffic plus
broadcast/multicast, not other devices' unicast traffic. The VirtualBox lab (Milestone 6) puts
attacker and target traffic on a network you can fully observe.

### How monitoring works

1. Every packet becomes a small `PacketInfo` (addresses, ports, sizes, TCP flags, timing).
2. The **flow table** groups packets into bidirectional flows (5-tuple). Flows end on FIN/RST
   (after a 2 s grace period), 30 s idle, or 120 s active (same cut as CIC-IDS2017).
3. Each finished flow gets the **43 features** listed in `shared/feature_spec.json`.
4. Each internal host gets a **60 s behaviour window** (flows, unique ports/IPs, failed connections…).
5. Batches go to `POST /api/ingest/batch` every 3 s with the agent key. If the backend is down
   they are written to `agent/buffer/` and delivered later; retries never create duplicates.

### Monitoring API (signed-in users)

`GET /api/monitoring/summary?minutes=15` · `/flows?ip=&port=&protocol=&tcpState=&source=` ·
`/flows/:flowId` (with features) · `/metrics?minutes=` · `/host-windows?hostIp=` · `/agents`

## Devices & diagnostics (Milestone 3)

**Device Inventory** (`/devices`) lists devices this machine has seen on its local network:
- *this machine* and the *default gateway* (flagged);
- **ARP table** neighbours, read passively every minute (`arp -a` / `ip neigh`, no packets sent);
- hosts seen in **traffic** (labelled `simulation` when they come from the simulator);
- **ARP sweep** results: opt-in, analyst/admin only, rate-limited and audited. It is refused unless the
  network is inside `XENONET_SWEEP_CIDRS` (default: only the VirtualBox lab `192.168.56.0/24`), is directly
  attached, and is at most a /24.

A device goes **offline** after 5 minutes without being seen; every change is kept in its history.
Randomized ("private") MAC addresses are flagged. The app does not guess manufacturers from them.

**Network Diagnostics** (`/diagnostics`) runs real tests through the agent and stores each result:

| Test | What it tells you |
|---|---|
| Connectivity | interface → gateway → internet by IP → DNS → HTTPS; the first failing step locates the fault |
| Ping | reachability, latency min/avg/max, jitter, packet loss |
| Traceroute | router-by-router path (`tracert -d`) |
| DNS | system resolver vs 1.1.1.1: rcode, answers, latency |
| HTTP(S) | status, response time, redirects, TLS certificate expiry |
| TCP port | open / refused / timeout for **one** port (not a scan) |
| Interfaces | addresses, gateway, DNS servers, error/drop counters |

The agent also pings the gateway and 1.1.1.1 every minute. These probes are real in every mode and
give availability, latency and loss figures.

**Safety:** targets must be a literal IP or a valid hostname (or an http(s) URL), validated in the backend
**and** again in the agent. Commands run with an argument list, never a shell, under hard timeouts, so input
such as `8.8.8.8 & del …` is rejected with 400 and never reaches the OS.

API: `GET /api/devices?q=&status=` · `GET/PATCH /api/devices/:id` · `POST /api/devices/sweep {cidr}` ·
`POST /api/diagnostics {test,target,options}` (202; result via Socket.IO `diagnostic:finished`) ·
`GET /api/diagnostics` · `GET /api/diagnostics/:id` · `GET /api/diagnostics/probes?minutes=60`

## Live Monitoring & Network Map (Milestone 4)

**Live Monitoring** (`/live`): one filter row (time range, data source) scopes the whole page.
- Stat tiles: throughput now, flows, failed connections, internet latency.
- Charts (Recharts): interface throughput (received/sent), flows per interval (failed connections
  stacked on top, so a port scan shows up as a spike), latency of the gateway and 1.1.1.1 probes,
  protocol mix, top destination ports, top talkers, plus a live feed of the newest flows.
- Every chart has a **Table** toggle with the same numbers. Series are bucketed server-side to ~60 points.
- Colours come from a palette checked for colour-blind separation on the card background; lines are
  drawn straight between measurements (no smoothing that would invent values); gaps mean "no data".

**Network Map** (`/map`): hand-built SVG. The Internet sits at the top; each data source gets a hub
(your real gateway for live data; a labelled *virtual hub* for simulated/replayed hosts, since they have
no real gateway). Devices sit on rings around their hub. Line width shows bytes in the window; aqua
curves are traffic between local devices; a yellow ring marks ≥ 20 failed outgoing connections
(a fact, not a verdict: threat scoring is Milestone 5). Hover or keyboard-focus a device for details,
click to open it. The device count is capped (24–200, default 48; quietest devices are hidden first),
and there is a table view.

API: `GET /api/monitoring/timeline?minutes=&source=` · `/throughput?minutes=` · `/map?minutes=&source=&limit=`

## Threat detection (Milestone 5)

Two models, with different jobs:

| | Flow classifier | Host baseline |
|---|---|---|
| Algorithm | Random Forest (supervised) | Isolation Forest (unsupervised) |
| Learns from | CIC-IDS2017 labelled flows | **your** network's normal 60-s host windows |
| Finds | known attack families: DoS, DDoS, PortScan, BruteForce, WebAttack, Bot, Infiltration, Heartbleed | behaviour unusual for this network, e.g. a host suddenly contacting 200 ports |
| Trained | from the command line (needs the dataset) | in the app (admin, *Threat Detection → Train baseline*) |

**Train the flow classifier**
1. Download `MachineLearningCSV.zip` from the CIC-IDS2017 page (https://www.unb.ca/cic/datasets/ids-2017.html).
2. Unzip the 8 CSVs into `ai-engine/data/raw/` (git-ignored).
3. `cd ai-engine; .\.venv\Scripts\python.exe -m training.train_rf` (about 5–15 min; `--help` for options).

The script removes Infinity/NaN rows and duplicates **before** the 80/20 stratified split, groups the 15 labels
into 9 families, caps very large classes, and leaves out `destination_port` by default (in CIC-IDS2017 attacks
hit fixed lab ports, so a model could "detect" them by memorising port numbers). It writes
`models/flow_rf.joblib` plus `reports/flow_rf_report.{md,json}` with per-class precision/recall/F1, the
confusion matrix and feature importances. The running AI engine picks up a new model without a restart.
**These scores are on CIC-IDS2017's own lab traffic. How well the model works on traffic measured by
XenoNet is unknown until the cross-domain test in Milestone 6.**

**How detections are made:** after each agent batch is stored, the backend queues it for analysis
(ingestion never waits for the AI engine). Non-BENIGN flows with probability ≥ `XENONET_DETECTION_MIN_CONFIDENCE`
and host windows flagged by the baseline become **detections**. A host window is flagged if the Isolation
Forest scores it above the baseline's 99.5th percentile, **or** if a feature is far above anything seen in
the baseline (more than the baseline maximum + max(3×IQR, half the maximum, 10)). The second check exists
because a tree model only splits inside the range it was trained on: if normal traffic never had failed
connections, "198 failed connections" can look only mildly unusual to the forest. Windows the agent didn't
observe in full (it started or stopped mid-minute) are marked `partial` and are neither scored nor used for
training, because their low counts would look unusual. Each one keeps:
- the model version and the data source (`simulation` stays labelled);
- an explanation: the features furthest from typical normal values (for the flow model, weighted by
  feature importance);
- a link to its evidence (the flow or the host window).

Severity comes from fixed rules: the attack family, lowered one step when the model's confidence is below 85%.
A detection is a model output for a person to review, not a confirmed attack.

API: `GET /api/detections?minutes=&kind=&label=&severity=&source=&ip=` · `/detections/summary` ·
`/detections/:id` (with evidence) · `GET /api/ml/status` · `POST /api/ml/baseline {source,hours}` (admin)

## VirtualBox lab and cross-domain evaluation (Milestone 6)

How well does a model trained on CIC-IDS2017 do on traffic **XenoNet** measures? `docs/lab.md` walks
through one Ubuntu VM on the VirtualBox host-only network:

1. `python -m xenonet_agent.lab run 192.168.56.101` runs labelled scenarios against the VM: normal web
   and SSH use, port scan, failed SSH logins, HTTP flood. It records a header-only pcap and a manifest
   saying when each ran.
2. `python -m xenonet_agent.lab flows <pcap>` turns the capture into flows with the agent's own code.
3. `python -m training.evaluate_lab --flows ... --manifest ...` scores them and reports recall per attack
   family, benign false positives and the comparison with the CIC scores. The Threat Detection page shows it.

Targets are limited in code to `XENONET_LAB_CIDRS` on an attached network (never this PC, no
hostnames), with caps on ports, attempts, rate and duration.

## Incidents (Milestone 7)

Detections are grouped into **incidents**, one per acting host and attack, so one port scan becomes one
incident with hundreds of detections, not hundreds of alerts. The rules (`backend/src/services/incidents.js`):

1. **Actor:** the flow's source IP, or the host of a host anomaly. A detection joins an active incident about
   that host (same data source) last active within `XENONET_INCIDENT_WINDOW_MINUTES` (default 60).
2. **Target:** a host anomaly on a host that is a *target* of such an incident joins it (the scanned machine
   suddenly receiving 200 connections). Host anomalies carry only counts, so for a flagged host that sent more
   flows than it received, the hosts it contacted are looked up in the stored flows and become targets.
3. Otherwise a new incident opens, linked to the host's previous incident if there is one.

Simulation, replay and live data never mix. **Severity** starts at the highest detection severity. It goes up one
level for ≥ 100 detections, ≥ 10 targets, or both models flagging the host, and one more for *progression*: a port scan
followed by another attack type. It never goes above critical. Every reason is listed on the incident, and analysts can
override it with a recorded reason.

**Workflow** (analyst/admin; viewers read only): open → investigating → contained → resolved, or false positive.
Resolving or marking a false positive needs a decision note. A false positive can suppress the same host's activity for
up to 7 days, absorbing it quietly. Incidents can be assigned, annotated and merged. Every change is in the incident's
timeline and the audit log, and is pushed live. Incidents are kept permanently; their counters outlive the
30-day detections.

API: `GET /api/incidents?status=active|all|…&severity=&source=&ip=&assigned=me|none` · `/incidents/summary` ·
`/incidents/:id` · `PATCH /incidents/:id {status, note, suppressHours, assignedTo, severity, severityReason}` ·
`POST /incidents/:id/notes` · `POST /incidents/:id/merge {from}`

## AI investigation (Milestone 8)

**AI Investigation** explains an incident from the evidence XenoNet stored. Open it from the sidebar, or use
**Investigate** on an incident page.

1. **Evidence** (`backend/src/services/investigations.js`): collected from stored data only. It covers the incident, its
   detections per type (count, confidence, strongest signals, ports), the source's traffic during the incident (flows,
   destinations, ports, failed-connection %), its one-minute activity windows, the hosts in the device inventory,
   diagnostics already run, model status (trained? tested on this network?) and the data source. Each item gets an id
   (E1, E2…). Every figure is computed here, so the writer never does arithmetic.
2. **Report:** a summary, findings (facts), hypotheses (each with a likelihood and what would argue against it), next steps
   and limitations. Each statement cites evidence ids, and clicking an id opens that evidence.
3. **Grounding check** (`ai-engine/app/llm/grounding.py`): applied to every writer's output. It removes a statement that:
   - cites nothing, or cites evidence that doesn't exist;
   - contains a number or IP address not found in the evidence it cites;
   - reports a test result ("is reachable", "port 22 is open") without citing a diagnostic that was actually run.

   Proposed diagnostics may only target hosts in the evidence. What was removed, and why, is shown next to the report.
4. **Next steps** can propose `ping`/`tcp` checks. They run only when an analyst clicks **Run**, through the normal
   Diagnostics module: the same validation, rate limit and audit log. Only **live** incidents get them, because
   simulated hosts don't exist and hosts in a replayed recording may not be on this network. Results become evidence in the next run
   (**Run again with current evidence**). Every run is kept, so earlier reports stay reproducible.
5. **Questions:** follow-up questions are answered only from that investigation's evidence and checked the same way.
   An unsupported answer is withheld, not shown.

**The writer is the mock provider**: fixed rules, not an AI model. It is labelled as such on every report and in the
incident timeline. `XENONET_LLM_PROVIDER` set to anything else is reported as "not implemented" instead of being faked.
A real model can be added later as another provider; the evidence, grounding check and UI stay the same.

API: `GET /api/llm/status` · `GET /api/investigations` · `GET|POST /api/incidents/:id/investigations` ·
`GET /api/investigations/:id` · `POST /api/investigations/:id/questions {question}` ·
`POST /api/investigations/:id/steps/:n/run` (analyst/admin for POSTs)

## Automation and containment (Milestone 9)

**Automation** (sidebar) has two parts.

**Containment: time-limited blocks of ONE lab host.** From an incident (**Contain…**) an analyst requests a block of one
of its hosts, for a limited time and with a reason. Nothing happens until an **admin approves**. The agent then adds two
Windows Firewall rules (traffic in and out) named `XenoNet-<id>`, and they are removed when the time is up.

Safety rules, checked by the backend **and** again by the agent:
- **Addresses:** only inside `XENONET_LAB_CIDRS` (each ≤ /24), on a network attached to this PC. Never this PC, the
  gateway, or a network/broadcast address.
- **Data source:** live incidents only. Replayed recordings are refused. Simulated incidents run the whole workflow but
  are marked *simulated*, and nothing is sent to the agent.
- **Limits:** at most `XENONET_MAX_BLOCK_MINUTES` (default 240). One open block per address. Requests not approved within
  `XENONET_APPROVAL_TIMEOUT_MINUTES` are cancelled.
- **Expiry, enforced twice:** by the backend every 15 s, and by the agent itself, so a block ends even if the backend is
  down. The agent keeps its blocks in `agent/state/containment.json`. On start-up it lifts expired blocks, and any
  `XenoNet-*` rule it doesn't know, so it fails open rather than leaving a stale block.
- **Reconciliation:** the backend and the agent compare their lists every minute and fix any disagreement.
- **Early end:** any analyst can withdraw a request or lift a block early (with a reason).
- **No commands:** `netsh` is called with fixed arguments and no shell. There is no "run a command" anywhere.
- **Records:** every step is on the action, the incident timeline and the audit log.

> Changing Windows Firewall needs **administrator rights**. Run the agent from an *elevated* PowerShell for real lab
> blocks. Otherwise the Automation page says so, and approving a real block fails with that reason; nothing is faked.

**Rules** (admins create them, everyone can read them): *when an incident opens or its severity goes up*, with a minimum
severity and optional detection types and data sources, run up to 5 actions from a fixed list:
- add a note, assign, set to investigating;
- run a ping/tcp diagnostic (live incidents only);
- **request** a block. It still needs an admin's approval.

A rule runs at most once per incident and trigger. Every run and its results are listed.

API: `GET /api/automation/status` · `GET|POST /api/automation/rules` · `PUT|DELETE /api/automation/rules/:id` ·
`GET /api/automation/runs` · `GET /api/actions?status=open|all|…&incident=` · `POST /api/incidents/:id/actions {ip,
durationMinutes, reason}` · `POST /api/actions/:id/approve|reject|rollback {note}` (approve/reject: admin)

## Reports (Milestone 10)

**Reports** (sidebar) computes a security summary for the last 1, 7, 14 or 30 days, for all data sources or one:
- incidents opened, active now and closed, and the median time to close;
- incidents per day, and by severity and current status;
- detections by type (flow classifier vs host baseline);
- the most active source hosts;
- containment requests and outcomes, rule runs, AI investigations and diagnostic results;
- the state of the detection models.

If any simulated data is included, the page and the export say so. Every chart has a table view.

**Incident reports** contain everything about one incident: the decision, hosts, detections, latest AI investigation
(with its evidence ids), containment, rule runs, the timeline and the audit-log entries. They are available as
**Markdown** or as a print view (**Print / Save as PDF**, from the incident page's *Report* link or the Reports page).
Markdown exports are recorded in the audit log.

API: `GET /api/reports/summary?days=1..30&source=&tz=<minutes>&format=json|md` ·
`GET /api/reports/incidents/:id?format=json|md`

## Cross-domain result

Trained on CIC-IDS2017 (MachineLearningCSV, destination port left out) and scored on one lab run
(`lab-20261220T100334Z`: Windows host 192.168.56.1 → Ubuntu 24.04 VM 192.168.56.101, VirtualBox in Hyper-V mode):

| Class | CIC-IDS2017 test recall | Lab flows | Lab recall |
|---|---|---|---|
| BENIGN | 99.8% | 77 | 100% (no false alarms) |
| PortScan | 99.9% | 1,024 | **0%** |
| DoS | 99.7% | 1,418 | **0%** |
| BruteForce | 99.6% | 40 | **0%** |

Not a pipeline bug: the lab flows use the same feature code as live monitoring, units match CIC's (µs), and the
model is confident (≈95–98% BENIGN). The lab scan *behaves* like CIC's scans (one packet each way, no payload), but
the attacker's TCP window (65535 on Windows vs 29200 / 1024 from Kali and nmap in 2017), timing (VM in Hyper-V mode:
824 µs vs 50 µs per probe) and tools differ. Retraining without the two window features still gave 0% and was worse
on CIC, so there is no single cause. Conclusion: the classifier learned the 2017 testbed, not attacks in general;
a single small run is not a benchmark, but it is a clear warning.

## What is verified, and what is not

| Area | Verified with real services | Covered by automated tests only / not yet |
|---|---|---|
| Capture & flows | simulation; live capture on this PC's Wi-Fi (its own traffic) | pcap replay (automated tests with generated captures) |
| Diagnostics & discovery | all seven diagnostics, passive discovery (`arp -a`) and gateway/1.1.1.1 probes on this PC's Wi-Fi | ARP sweep of the lab subnet (needs the lab) |
| Host baseline (Isolation Forest) | trained on simulated traffic; detects the injected scans | live-traffic baseline on your network |
| Flow classifier (Random Forest) | trained on CIC-IDS2017 (macro F1 0.959 on its held-out 20%) | — |
| Lab scenarios & cross-domain evaluation | full run against the Ubuntu lab VM (2,559 flows); RF recall on lab attacks **0%** | — |
| Incidents | correlation, severity, workflow, merge (simulation) | escalation by attack *types* on lab traffic (the RF finds none) |
| AI investigation | mock writer, grounding check, questions (simulation) | running proposed checks on a *live* incident (fake agent) |
| Containment & rules | rule → request → approval → expiry/lift (simulated); **real Windows Firewall block of the lab VM** via the elevated agent (applied, VM unreachable, auto-removed on expiry) | the whole chain from a *live* incident to a real block in one run |
| Reports | summary and incident reports, Markdown and print | — |
| Production deployment | `start.ps1` / `stop.ps1` run end to end; built site served at :5000, Secure cookie login and live updates in Chrome, agent stopped through `/shutdown`; auto-start task (agent elevated, no prompt; `stop.ps1` elevates once) Cloudflare quick tunnel (`scripts\tunnel.ps1`): site over HTTPS from the internet, login required, first-admin setup refused through it | login through a tunnel (left to the owner); named tunnel with own domain |

## Testing

```powershell
cd backend; npm test                                   # 76 tests: auth/RBAC/audit, local-only first-admin setup, production serving + secret checks, ingestion, devices/diagnostics, live APIs, ML detections, incidents, investigations, automation/containment, reports (fake AI engine and agent)
cd ai-engine; .\.venv\Scripts\python.exe -m pytest tests  # 32 tests: CIC-IDS2017 cleaning, RF training/explanations, baseline, API security, lab evaluation, mock writer + grounding check
cd agent;   .\.venv\Scripts\python.exe -m pytest tests  # 98 tests: flows/features/replay/buffering + injection, ping/tracert/ARP parsers, verdict rules, sweep authorization, lab guard/caps/header-only capture, containment (fake firewall), lab SSH key login, shutdown endpoint
```

Quick manual check: `curl http://localhost:5000/api/health` → every service `"up"`.

## Security model

Details and the threat model are in [`docs/security.md`](docs/security.md). In short:

- **Accounts:** passwords are hashed with bcrypt (12 rounds), login errors are generic, and logins are rate-limited
  (10 per 15 min per IP).
- **Sessions:** a JWT in an **httpOnly, SameSite=Strict** cookie. Roles are `viewer` < `analyst` < `admin`, and the
  last admin can't be removed or demoted.
- **Audit log:** append-only. It records logins, user changes, diagnostics, baseline training, incident changes,
  investigations, rule changes and runs, every containment step, and report exports.
- **Internal services** (AI engine, agent) listen on `127.0.0.1` only and need `XENONET_INTERNAL_TOKEN`. The agent
  exposes a **fixed list of actions**. There is no command execution anywhere; `netsh` and `ping` get fixed
  argument lists with no shell.
- **Network-changing actions:** only one exists, blocking a lab host. It requires admin approval, only accepts
  addresses inside `XENONET_LAB_CIDRS` (never this PC or the gateway), is time-limited and expires twice (backend
  and agent), is reconciled every minute, and is audited.
- **Lab tools** (ARP sweep, attack scenarios) only accept lab addresses and have hard caps.
- **Privacy:** packet payloads are never stored. Flows keep metadata only, and lab recordings keep headers only.
  Flows are kept 7 days, detections 30 days.
- **AI output** must cite stored evidence. Numbers, addresses and test results not found in that evidence are removed.

## Documentation

- [`docs/architecture.md`](docs/architecture.md): services, data flow, collections, and how a packet becomes a report
- [`docs/security.md`](docs/security.md): threat model and every safety control
- [`docs/demo.md`](docs/demo.md): step-by-step demo in simulation mode
- [`docs/lab.md`](docs/lab.md): VirtualBox lab, attack scenarios and cross-domain evaluation
- [`docs/deploy.md`](docs/deploy.md): production mode on this PC, auto-start, remote access, updating

## Roadmap

| # | Milestone | Status |
|---|---|---|
| M1 | Foundation: services, MongoDB, auth + RBAC + audit, health, dashboard shell | ✅ |
| M2 | Agent: capture, flow table, features, simulation & pcap replay, ingestion | ✅ |
| M3 | Device discovery & diagnostics (ping, DNS, traceroute, HTTP) | ✅ |
| M4 | Dashboard: Live Monitoring, Network Map (SVG), charts | ✅ |
| M5 | ML: CIC-IDS2017 Random Forest + baseline Isolation Forest | ✅ |
| M6 | VirtualBox lab scenarios + cross-domain evaluation | ✅ (run on 2026-12-20; result below) |
| M7 | Incident correlation | ✅ |
| M8 | AI investigation (mock provider first, grounded citations) | ✅ |
| M9 | Automation: rules, approvals, guarded expiring lab blocks | ✅ (real blocks need the lab) |
| M10 | Reports, documentation, demo walkthrough | ✅ |

## Credits

UI design inspired by [Homarr](https://github.com/homarr-labs/homarr) (Apache-2.0); see `NOTICE`.
