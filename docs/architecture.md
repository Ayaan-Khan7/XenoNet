# XenoNet architecture

## Services

```
 Agent (Python)                   Backend (Node/Express :5000)               Frontend (React :5173)
 capture → flows → windows ──►    ingest → detection queue ──► incidents ◄── REST + Socket.IO
 diagnostics, ARP, lab block      auth · audit · reports · automation
 control API 127.0.0.1:8100 ◄──── fixed actions ─┘        │
                                                          ├──► AI engine (FastAPI 127.0.0.1:8000)
                                                          │     RF + Isolation Forest + mock writer + grounding
                                                          └──► MongoDB :27017 (only the backend writes)
```

| Service | Responsibility | Never does |
|---|---|---|
| **Agent** (`agent/`) | Captures packets (Scapy/Npcap), replays pcaps or simulates traffic. Builds flows (43 CIC-IDS2017 features) and 60 s host windows, and sends them in batches. Runs diagnostics, the lab ARP sweep and lab blocks. | Store payloads; accept commands; touch non-lab addresses for lab actions |
| **Backend** (`backend/`) | The only database writer. Handles auth/RBAC, audit, ingestion, the detection queue, incident correlation, evidence collection, automation, the containment scheduler, reports and Socket.IO. | Run shell commands |
| **AI engine** (`ai-engine/`) | Stateless: RF and Isolation Forest inference, baseline training, the investigation writer (mock) and the grounding check. Offline scripts train the RF and evaluate the lab. | Keep state between requests (apart from model files in `models/`) |
| **Frontend** (`frontend/`) | Dashboard (Homarr-style design). | Hold secrets; the session cookie is httpOnly |

Internal calls carry `x-xenonet-internal-token`; the agent's ingest uses `x-xenonet-agent-key`.

## From packet to report

1. **Capture**: each packet becomes a `PacketInfo` holding addresses, ports, sizes, flags and time, never the payload.
2. **Flows**: bidirectional 5-tuple flows. A flow ends on FIN/RST, 30 s idle or 120 s active, as in CIC-IDS2017.
   Its features are computed when it ends.
3. **Host windows**: per internal host and minute, 14 counters (flows in/out, distinct ports and IPs, failed
   connections…). A window marked `partial` wasn't observed for the whole minute.
4. **Ingest**: `POST /api/ingest/batch` every 3 s. Retries are idempotent (`flowId`). The agent buffers to disk
   while the backend is down.
5. **Detection** (`services/detection.js`): a serial background queue sends flows to the **Random Forest** and
   complete windows to the **Isolation Forest** (plus a beyond-baseline-range check). Results above the
   thresholds become `Detection` documents.
6. **Correlation** (`services/incidents.js`): detections join an active incident about the same acting host
   (same source, 60-min window). A victim's anomaly joins as a *target*. Severity follows fixed rules and every
   rule that applied is listed.
7. **Automation** (`services/automation.js`): enabled rules matching an opened or escalated incident run their fixed
   actions, once per incident and trigger.
8. **Investigation** (`services/investigations.js` → AI engine `/llm/*`): evidence from stored data, a written report,
   then the grounding check.
9. **Containment** (`services/responseActions.js` → agent `/containment/*`): request → admin approval → agent
   firewall rule → expiry or lift. A scheduler runs every 15 s and reconciliation every minute.
10. **Reports** (`services/reports.js`): computed when requested, as JSON, Markdown or a print view.

## Collections (MongoDB)

| Collection | What | Kept |
|---|---|---|
| `users` | accounts, roles (bcrypt hashes) | permanent |
| `auditlogs` | append-only audit trail | permanent |
| `networkevents` | flows (metadata + features) | 7 days |
| `hostwindows` | per-host minute windows | 30 days |
| `networkmetrics` | interface throughput samples | short-term |
| `devices` | inventory (IP, MAC, hostname, label, status history) | permanent |
| `diagnosticresults`, `probesamples` | diagnostic runs, connectivity probes | see model |
| `detections` | model outputs, with explanation | 30 days |
| `incidents`, `counters` | incidents with timeline, `INC-0001` numbering | permanent |
| `investigations` | evidence snapshot, grounded report, questions | permanent |
| `automationrules`, `automationruns` | rules and what they did | permanent |
| `responseactions` | containment requests and their history | permanent |

## Real-time events (Socket.IO)

`network:*` live traffic · `devices:*` · `diagnostic:started|finished` · `detections:new` · `incidents:changed` ·
`actions:changed`. The frontend reloads the affected view when one arrives.

## Configuration

Everything is in `.env` (created by `scripts/setup-env.ps1`; documented in `.env.example`). The backend validates its
variables at start-up and refuses to start with a clear message if one is missing or malformed.
