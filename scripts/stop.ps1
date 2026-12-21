# Stops XenoNet services started by scripts\start.ps1.
#   powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
# The agent is asked to stop through its control API (works even when it runs as
# Administrator); the AI engine and backend are stopped only if the process on their
# port really is the XenoNet one from this folder.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$run = Join-Path $root 'run'

function Say($msg, $color = 'Gray') { Write-Host $msg -ForegroundColor $color }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$script:needsAdmin = $false
function Get-EnvValue($name, $default) {
    $line = Get-Content (Join-Path $root '.env') | Where-Object { $_ -match "^\s*$name\s*=" } | Select-Object -First 1
    if ($line) { return ($line -split '=', 2)[1].Trim() } else { return $default }
}
function Get-Listener($port) {
    Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
}
function Wait-PortFree($port, $seconds) {
    for ($i = 0; $i -lt $seconds; $i++) { if (-not (Get-Listener $port)) { return $true }; Start-Sleep -Seconds 1 }
    return $false
}
function Stop-Service-OnPort($label, $port, [scriptblock]$isOurs) {
    $l = Get-Listener $port
    if (-not $l) { Say "$label`: not running"; return }
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $($l.OwningProcess)"
    if (-not $proc.CommandLine -and -not $isAdmin) {
        # Started with admin rights (e.g. by the auto-start task): Windows hides its details from us.
        Say "$label`: runs with admin rights; stopping it needs admin rights" Yellow
        $script:needsAdmin = $true
        return
    }
    if (-not (& $isOurs $proc)) {
        Say "$label`: port $port is used by another program ($($proc.Name), pid $($proc.ProcessId)); not stopping it" Yellow
        return
    }
    Stop-Process -Id $proc.ProcessId -Force
    if (Wait-PortFree $port 10) { Say "$label`: stopped" Green } else { Say "$label`: still running" Yellow }
}
$aiPython = Join-Path $root 'ai-engine\.venv\Scripts\python.exe'

# ── Agent: clean shutdown through its control API ──
$agentPort = [int](Get-EnvValue 'XENONET_AGENT_PORT' '8100')
if (Get-Listener $agentPort) {
    try {
        Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$agentPort/shutdown" -TimeoutSec 10 `
            -Headers @{ 'x-xenonet-internal-token' = (Get-EnvValue 'XENONET_INTERNAL_TOKEN' '') } | Out-Null
        if (Wait-PortFree $agentPort 30) { Say 'agent: stopped' Green } else { Say 'agent: still stopping (check logs\agent.log)' Yellow }
    } catch {
        Say "agent: could not ask it to stop ($($_.Exception.Message)). Close it yourself." Yellow
    }
} else { Say 'agent: not running' }

# Backend: node running src/server.js with this repo's .env (node.exe itself lives outside the repo).
Stop-Service-OnPort 'backend' ([int](Get-EnvValue 'XENONET_BACKEND_PORT' '5000')) {
    param($p) $p.Name -eq 'node.exe' -and "$($p.CommandLine)" -like '*--env-file=../.env*src/server.js*'
}
# AI engine: this repo's Python environment running app.main.
Stop-Service-OnPort 'ai-engine' ([int](Get-EnvValue 'XENONET_AI_ENGINE_PORT' '8000')) {
    param($p) "$($p.CommandLine)" -like '*app.main*' -and (
        "$($p.ExecutablePath)" -eq $aiPython -or "$($p.CommandLine)" -like "*$aiPython*")
}

if ($script:needsAdmin) {
    Say 'Asking for admin rights to stop the rest: click Yes on the Windows prompt.' Cyan
    try {
        Start-Process powershell -Verb RunAs -Wait -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command',
            "& '$PSCommandPath' *> '$(Join-Path $env:TEMP 'xenonet-stop.log')'")
        Get-Content (Join-Path $env:TEMP 'xenonet-stop.log') | Where-Object { $_ -notmatch 'agent: not running' } | ForEach-Object { Say $_ }
        Remove-Item (Join-Path $env:TEMP 'xenonet-stop.log') -Force -ErrorAction SilentlyContinue
    } catch {
        Say 'Admin rights were not granted; the backend and AI engine are still running.' Yellow
    }
}

if (Test-Path $run) { Remove-Item (Join-Path $run '*.json') -Force -ErrorAction SilentlyContinue }
