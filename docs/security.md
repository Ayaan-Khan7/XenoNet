# XenoNet security model

XenoNet runs on one Windows PC and watches a home or lab network. It can change the network in exactly one way: a
time-limited firewall block of a lab host. This document lists what could go wrong and what prevents it.

## Threats and controls

| Threat | Controls |
|---|---|
| **Someone on the network uses XenoNet's internal services** | The AI engine and agent listen on `127.0.0.1` only. Every call needs `XENONET_INTERNAL_TOKEN` (compared in constant time). The agent has no API docs endpoint. |
| **Stolen or guessed login** | bcrypt (12 rounds); generic errors; 10 logins / 15 min / IP; JWT in an httpOnly, SameSite=Strict cookie (8 h by default) |
| **A viewer or analyst does an admin's job** | Role checks on every route: viewer < analyst < admin. Only admins approve blocks, edit rules, train baselines and manage users. The last admin can't be removed. |
| **Command injection** | No endpoint runs commands. `ping`, `tracert`, `netsh` and `powershell` are called with fixed argument lists and `shell=False`. Targets are validated (IP/hostname syntax) by the backend (zod) and by the agent. Firewall rule names come from a 24-hex action id. |
| **Blocking the wrong machine** (the gateway, this PC, a shared or public network) | Checked in the backend **and** again in the agent: address inside `XENONET_LAB_CIDRS` (each ≤ /24, larger ones ignored), on a network attached to this PC, not its network/broadcast address, not this PC, not the default gateway. Live incidents only; replayed data is refused; simulated data never reaches the agent. |
| **A block that never ends** | Every block has a duration ≤ `XENONET_MAX_BLOCK_MINUTES`. The backend lifts it every 15 s check; the agent lifts it itself from its own state file (works without the backend). On start-up the agent removes expired blocks and any `XenoNet-*` rule it doesn't know. The backend and the agent reconcile every minute. Any analyst can lift a block early. |
| **Automation runs away** | Rules can only *request* a block; an admin must approve it within `XENONET_APPROVAL_TIMEOUT_MINUTES`. A rule fires at most once per incident and trigger. One open block per address. |
| **Lab tools used as attack tools** | Scenarios and the ARP sweep only accept lab addresses (same guard) and have hard caps: 1024 ports, 60 login attempts, a 60 s flood at ≤ 300 req/s. The brute-force scenario uses random wrong passwords only. The CLI asks for confirmation. |
| **The AI makes things up** | The writer only sees stored evidence. The grounding check removes statements without citations, with unknown citations, with numbers or IP addresses not in the cited evidence, or with test results without a diagnostic. Proposed checks may only target hosts in the evidence and run only on an analyst's click. The current writer is a rule-based mock and is labelled as such. |
| **Privacy** | Payloads are never stored: flows keep metadata only, and lab recordings keep headers only. Flows expire after 7 days, detections after 30. |
| **Untrusted model files** | Model bundles (joblib) are only loaded from XenoNet's own `ai-engine/models/` folder, written by its training scripts. |
| **Tampering with the record** | The audit log is append-only (the model blocks updates and deletes; there is no API to change it). Every sensitive step is logged: logins, user changes, diagnostics, baseline training, incident changes, investigations, rules, every containment step, report exports. |
| **Secrets in the repository** | `.env` is git-ignored; `setup-env.ps1` generates random secrets. The lab SSH password is a `SecretStr`, never logged. |

## Administrator rights

The agent works without administrator rights. They are needed only for:
- **real lab blocks** (changing Windows Firewall);
- **live capture**, only if Npcap was installed "admin-only".

Start the agent elevated with `scripts\dev-start.ps1 -AdminAgent` only when you need these. Without rights, the
Automation page says so and a real block fails with that reason. Nothing is faked.

## Production mode (`scripts/start.ps1`)

- The backend refuses to start with placeholder (`change-me…`), short (< 32 chars), low-variety or shared
  secrets, and the session cookie gains the **Secure** flag.
- Everything still listens on `127.0.0.1`. Remote access is meant to go through an HTTPS tunnel
  (see `docs/deploy.md`), not by opening a port.
- **First-admin setup is local-only:** `/api/auth/setup` is accepted only over a direct loopback connection
  with no proxy headers (`X-Forwarded-For`, `CF-Connecting-IP`, `Forwarded`, …). Through a tunnel nobody can
  claim an empty XenoNet, and `scripts/tunnel.ps1` refuses to start while no account exists.
- The agent's `POST /shutdown` is token-protected and localhost-only like its other actions. It only stops
  the agent, so `stop.ps1` doesn't need admin rights.
- The optional auto-start task runs `start.ps1` with admin rights at *your* logon only, so the agent can
  apply blocks. Remove it with `scripts\autostart.ps1 -Remove`.

## Known limits

- One PC, one agent; no TLS between local services (they only talk over `127.0.0.1`).
- On Wi-Fi or switched networks the PC sees only its own traffic and broadcasts.
- The Random Forest is trained on CIC-IDS2017 and is not proven on your network until the lab evaluation is run.
- Real firewall blocks have been tested with a fake firewall only, until the lab exists.
