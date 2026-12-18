# XenoNet

**AI-powered network security, investigation and automated troubleshooting platform.**

XenoNet monitors network activity, detects unusual behaviour with real machine-learning
models, correlates alerts into incidents, investigates them with an evidence-grounded LLM,
and executes administrator-approved, time-limited responses inside an isolated lab — then
verifies whether the response worked.

> **Status: Milestone 1 (foundation) complete.** Auth, roles, audit logging, service health
> and the dashboard shell work. Monitoring, ML, incidents, AI investigation and automation
> are built in later milestones (see [Roadmap](#roadmap)). Pages for unbuilt modules say so
> explicitly — XenoNet never shows fake data.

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

## Testing

```powershell
cd backend; npm test     # auth, RBAC, validation, audit-log integration tests (uses a separate xenonet_test DB)
```

Quick manual check: `curl http://localhost:5000/api/health` → every service `"up"`.

## Security model (so far)

- Passwords hashed with bcrypt (12 rounds); generic login errors; login rate-limited (10 / 15 min / IP).
- Session = JWT in an **httpOnly, SameSite=Strict** cookie (not readable by page JavaScript).
- Roles: `viewer` < `analyst` < `admin`. Admins cannot demote/disable themselves; the last admin can't be removed.
- Append-only audit log (model blocks updates/deletes; no API to modify it).
- Anonymous `/api/health` reveals only up/down per service.
- Agent control API: localhost only, token-protected, fixed actions, no command execution.

## Roadmap

| # | Milestone | Status |
|---|---|---|
| M1 | Foundation: services, MongoDB, auth + RBAC + audit, health, dashboard shell | ✅ |
| M2 | Agent: capture, flow table, features, simulation & pcap replay, ingestion | ⏳ |
| M3 | Device discovery & diagnostics (ping, DNS, traceroute, HTTP) | |
| M4 | Dashboard: Live Monitoring, Network Map (SVG), Devices, Diagnostics | |
| M5 | ML: CIC-IDS2017 Random Forest + baseline Isolation Forest | |
| M6 | VirtualBox lab scenarios + cross-domain evaluation | |
| M7 | Incident correlation | |
| M8 | AI investigation (mock provider first, grounded citations) | |
| M9 | Automation: approvals, guarded expiring restrictions, verification | |
| M10 | Reports, tests, documentation, demo | |

## Credits

UI design inspired by [Homarr](https://github.com/homarr-labs/homarr) (Apache-2.0); see `NOTICE`.
