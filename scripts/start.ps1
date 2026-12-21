# Starts XenoNet in PRODUCTION mode: every service in the background, logs in logs\,
# process ids in run\. The backend serves the built website at http://localhost:5000.
#
#   powershell -ExecutionPolicy Bypass -File scripts\start.ps1              # everything (asks once for admin, for the agent)
#   powershell -ExecutionPolicy Bypass -File scripts\start.ps1 -NoAdminAgent # agent without admin: no firewall blocks
#   ... -Rebuild      rebuild the website first (after changing frontend code)
#   ... -SkipAgent    only the AI engine and backend      ... -AgentOnly   only the agent
#   ... -NoBrowser    don't open the browser
# Stop everything with scripts\stop.ps1.
param(
    [switch]$NoAdminAgent,
    [switch]$Rebuild,
    [switch]$SkipAgent,
    [switch]$AgentOnly,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logs = Join-Path $root 'logs'
$run = Join-Path $root 'run'
New-Item -ItemType Directory -Force $logs, $run | Out-Null

function Say($msg, $color = 'Gray') { Write-Host $msg -ForegroundColor $color }
function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-EnvValue($name, $default) {
    $line = Get-Content (Join-Path $root '.env') | Where-Object { $_ -match "^\s*$name\s*=" } | Select-Object -First 1
    if ($line) { return ($line -split '=', 2)[1].Trim() } else { return $default }
}
function Save-Pid($name, $proc, $elevated) {
    # Kept for stop.ps1, which double-checks the process before stopping it.
    [ordered]@{ name = $name; pid = $proc.Id; elevated = [bool]$elevated } | ConvertTo-Json |
        Set-Content -Encoding UTF8 (Join-Path $run "$name.json")
}
function Test-Listening($port) {
    [bool](Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
}
# ── Checks ──
if (-not (Test-Path (Join-Path $root '.env'))) {
    throw "No .env file. Run: powershell -ExecutionPolicy Bypass -File scripts\setup-env.ps1"
}
$port = [int](Get-EnvValue 'XENONET_BACKEND_PORT' '5000')
$url = "http://localhost:$port"
# The address people open (e.g. a Tailscale/Cloudflare HTTPS address); live updates only accept this origin.
$publicUrl = (Get-EnvValue 'XENONET_PUBLIC_URL' '').TrimEnd('/')
if (-not $publicUrl) { $publicUrl = $url }

if (-not $AgentOnly) {
    $mongo = Get-Service -Name MongoDB -ErrorAction SilentlyContinue
    if (-not $mongo) { throw 'MongoDB is not installed as a Windows service (see README, Prerequisites).' }
    if ($mongo.Status -ne 'Running') { throw "MongoDB service is $($mongo.Status). Start it (as admin): Start-Service MongoDB" }

    # ── Website build ──
    $dist = Join-Path $root 'frontend\dist\index.html'
    if ($Rebuild -or -not (Test-Path $dist)) {
        Say '==> Building the website (frontend\dist)' Cyan
        Push-Location (Join-Path $root 'frontend')
        try { npm run build | Out-Host; if ($LASTEXITCODE -ne 0) { throw 'Website build failed' } } finally { Pop-Location }
    }

    # ── AI engine ──
    $aiPort = [int](Get-EnvValue 'XENONET_AI_ENGINE_PORT' '8000')
    if (Test-Listening $aiPort) { Say "AI engine: port $aiPort already in use, assuming it is running (stop.ps1 stops it)" Yellow } else {
        Say '==> Starting AI engine' Cyan
        $p = Start-Process -FilePath (Join-Path $root 'ai-engine\.venv\Scripts\python.exe') -ArgumentList '-m', 'app.main' `
            -WorkingDirectory (Join-Path $root 'ai-engine') -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $logs 'ai-engine.log') -RedirectStandardError (Join-Path $logs 'ai-engine.err.log')
        Save-Pid 'ai-engine' $p $false
    }

    # ── Backend (serves the website too) ──
    if (Test-Listening $port) { Say "Backend: port $port already in use, assuming it is running (stop.ps1 stops it)" Yellow } else {
        Say '==> Starting backend (production)' Cyan
        $saved = @{ NODE_ENV = $env:NODE_ENV; XENONET_FRONTEND_ORIGIN = $env:XENONET_FRONTEND_ORIGIN }
        $env:NODE_ENV = 'production'                 # environment variables win over .env
        $env:XENONET_FRONTEND_ORIGIN = $publicUrl    # the site and the API now share one address
        try {
            $p = Start-Process -FilePath 'node' -ArgumentList '--env-file=../.env', 'src/server.js' `
                -WorkingDirectory (Join-Path $root 'backend') -WindowStyle Hidden -PassThru `
                -RedirectStandardOutput (Join-Path $logs 'backend.log') -RedirectStandardError (Join-Path $logs 'backend.err.log')
        } finally {
            $env:NODE_ENV = $saved.NODE_ENV; $env:XENONET_FRONTEND_ORIGIN = $saved.XENONET_FRONTEND_ORIGIN
        }
        Save-Pid 'backend' $p $false
    }
}

# ── Agent ──
if (-not $SkipAgent) {
    $agentPort = [int](Get-EnvValue 'XENONET_AGENT_PORT' '8100')
    if (Test-Listening $agentPort) { Say "Agent: port $agentPort already in use, assuming it is running (stop.ps1 stops it)" Yellow } else {
        $agentDir = Join-Path $root 'agent'
        $agentLog = Join-Path $logs 'agent.log'
        # cmd does the redirection, so the log is plain text whether or not the agent is elevated.
        $cmdLine = "/c cd /d `"$agentDir`" && set PYTHONUNBUFFERED=1 && .venv\Scripts\python.exe -m xenonet_agent.main >> `"$agentLog`" 2>&1"
        $elevated = $false
        if (Test-Admin) {
            Say '==> Starting agent (this window already has admin rights)' Cyan
            $p = Start-Process -FilePath 'cmd.exe' -ArgumentList $cmdLine -WindowStyle Hidden -PassThru
            $elevated = $true
        } elseif (-not $NoAdminAgent) {
            Say '==> Starting agent with admin rights (needed for firewall blocks): click Yes on the Windows prompt' Cyan
            try {
                $p = Start-Process -FilePath 'cmd.exe' -ArgumentList $cmdLine -Verb RunAs -WindowStyle Hidden -PassThru
                $elevated = $true
            } catch {
                Say '    Admin rights were not granted: starting the agent without them (firewall blocks will be unavailable).' Yellow
            }
        }
        if (-not $elevated -and -not (Test-Admin)) {
            if ($NoAdminAgent) { Say '==> Starting agent (no admin rights: firewall blocks unavailable)' Cyan }
            $p = Start-Process -FilePath 'cmd.exe' -ArgumentList $cmdLine -WindowStyle Hidden -PassThru
        }
        Save-Pid 'agent' $p $elevated
    }
}

if ($AgentOnly) { Say "Agent started. Log: $(Join-Path $logs 'agent.log')" Green; exit 0 }

# ── Wait until healthy ──
Say "==> Waiting for $url" Cyan
$health = $null
for ($i = 0; $i -lt 60; $i++) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$port/api/health" -UseBasicParsing -TimeoutSec 3
        $health = $r.Content | ConvertFrom-Json
    } catch {
        if ($_.Exception.Response) {  # 503 = something degraded, but the backend is answering
            $reader = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())
            try { $health = $reader.ReadToEnd() | ConvertFrom-Json } catch { }
        }
    }
    if ($health) {
        $st = @{}; foreach ($x in $health.services) { $st[$x.name] = $x.status }
        if ($st['mongodb'] -eq 'up' -and $st['ai-engine'] -eq 'up' -and ($SkipAgent -or $st['agent'] -eq 'up')) { break }
    }
    if ($i -gt 5 -and -not (Test-Listening $port)) { throw "The backend is not running. See $(Join-Path $logs 'backend.err.log')" }
    Start-Sleep -Seconds 2
}
if (-not $health) { throw "The backend did not answer. See $(Join-Path $logs 'backend.err.log')" }

Say ''
foreach ($s in $health.services) {
    $color = 'Green'; if ($s.status -ne 'up') { $color = 'Yellow' }
    Say ("  {0,-10} {1}" -f $s.name, $s.status) $color
}
Say ''
Say "XenoNet is running: $url" Green
Say "Logs: $logs    Stop: powershell -ExecutionPolicy Bypass -File scripts\stop.ps1"
if (-not $NoBrowser) { Start-Process $url }
