# Deploying XenoNet (production mode on this PC)

XenoNet is deployed on the **Windows PC whose network it watches**. Packet capture
(Npcap), firewall blocks (Windows Firewall) and the lab VM all live on that PC, so a
cloud server or a Docker container could only run a simulation demo. In production
mode there is no development server: the backend serves the built website, and
everything is reachable at one address.

| | Development (`dev-start.ps1`) | Production (`start.ps1`) |
|---|---|---|
| Website | Vite dev server, http://localhost:5173 | built once (`frontend\dist`), served by the backend at **http://localhost:5000** |
| Windows | one terminal per service | hidden; logs in `logs\` |
| Cookies | httpOnly, SameSite=Strict | also **Secure** |
| Secrets | any value ≥ 16/32 chars | placeholders, short, repeated or shared secrets are **refused** |
| Listens on | 127.0.0.1 | 127.0.0.1 (`XENONET_BACKEND_HOST`) |

## Start and stop

```powershell
cd C:\Users\User\xenonet
powershell -ExecutionPolicy Bypass -File scripts\start.ps1      # click Yes on the admin prompt (for the agent)
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

`start.ps1`:
1. checks `.env` and the MongoDB service;
2. builds the website if `frontend\dist` is missing (`-Rebuild` forces it, e.g. after changing frontend code);
3. starts the AI engine, the backend (`NODE_ENV=production`) and the agent, each in the background;
4. waits until `/api/health` reports every service up, prints their status and opens the browser.

Options: `-NoAdminAgent` (no prompt; firewall blocks unavailable), `-SkipAgent`, `-AgentOnly`, `-NoBrowser`.
A service whose port is already in use is left alone.

`stop.ps1` asks the agent to stop through its control API (`POST /shutdown`, token-protected,
localhost only). That works even when the agent runs as Administrator, and lets it flush its last
flows. The backend and AI engine are stopped only if the process on their port really is
XenoNet's (checked by command line).

**Active firewall blocks:** a block stays in place while the agent is stopped. When the agent starts
again it removes expired and unknown `XenoNet-*` rules first. To remove them by hand (admin PowerShell):
`Get-NetFirewallRule -DisplayName 'XenoNet-*' | Remove-NetFirewallRule`.

## Logs

`logs\backend.log` (JSON lines), `logs\ai-engine.log` / `ai-engine.err.log`, `logs\agent.log`.
`logs\` and `run\` are git-ignored.

## Start automatically at logon (optional)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\autostart.ps1          # turn on (one admin prompt)
powershell -ExecutionPolicy Bypass -File scripts\autostart.ps1 -Status
powershell -ExecutionPolicy Bypass -File scripts\autostart.ps1 -Remove  # turn off
```

It creates one Task Scheduler task, `XenoNet`, for your account. It runs `start.ps1 -NoBrowser`
30 s after logon with admin rights, so the agent can do firewall blocks without a prompt.
Because every service then runs with admin rights, `stop.ps1` asks for admin rights once to stop
the backend and AI engine (the agent stops without it). To start again without logging out:
`Start-ScheduledTask -TaskName XenoNet`.

## Opening it from other devices

By default XenoNet listens on **127.0.0.1 only**: it can block hosts, so it is never put on a
network by accident. Options, safest first:

0. **Cloudflare quick tunnel** (tested): no account or domain needed.
   `scripts\tunnel.ps1` starts it and prints a random `https://….trycloudflare.com` link (it can take
   up to a minute to answer); `-Stop` ends it and `-Status` shows it. The link changes on every start,
   and anyone who has it reaches the login page, so share it only with people you trust and give them
   viewer accounts. The script refuses to start while XenoNet has no accounts, and the first admin
   account can only ever be created on this PC directly (requests through a tunnel or proxy are refused).
1. **Tailscale** (recommended): install it on this PC and on the devices that need access, then
   run `tailscale serve --bg 5000` on this PC. Only devices in your tailnet can open it, over HTTPS.
2. **Cloudflare Tunnel**: a public HTTPS address. Anyone who knows it can reach the login page, so use
   strong passwords and give visitors **viewer** accounts.
3. **Local network** (not recommended): set `XENONET_BACKEND_HOST=0.0.0.0` and
   `XENONET_FRONTEND_ORIGIN=http://<this PC's IP>:5000`, and allow port 5000 in Windows Firewall. This
   is plain HTTP, so in production the Secure session cookie is **not** kept by browsers: login will
   not work. Prefer options 1 or 2, which provide HTTPS.

With a tunnel, put the HTTPS address people open in `.env` as `XENONET_PUBLIC_URL`
(e.g. `https://xenonet.your-tailnet.ts.net`) and restart. Live updates only accept that address.
Without it, `start.ps1` uses `http://localhost:5000`.

> The tunnel options are documented but **not yet tested** with this project.

## Updating

```powershell
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
git pull                                  # or copy the new code
cd backend;  npm ci; cd ..
cd frontend; npm ci; cd ..
powershell -ExecutionPolicy Bypass -File scripts\start.ps1 -Rebuild
```
