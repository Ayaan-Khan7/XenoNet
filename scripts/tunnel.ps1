# Cloudflare QUICK tunnel: a temporary public HTTPS link to XenoNet (no account or domain).
#   powershell -ExecutionPolicy Bypass -File scripts\tunnel.ps1          # start, prints the link
#   powershell -ExecutionPolicy Bypass -File scripts\tunnel.ps1 -Stop    # stop
#   powershell -ExecutionPolicy Bypass -File scripts\tunnel.ps1 -Status
# The link is random and changes every start. Anyone who has it reaches the login page,
# so it refuses to start while XenoNet has no accounts. See docs/deploy.md.
param([switch]$Stop, [switch]$Status)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logs = Join-Path $root 'logs'
$log = Join-Path $logs 'tunnel.log'
New-Item -ItemType Directory -Force $logs | Out-Null

function Get-EnvValue($name, $default) {
    $line = Get-Content (Join-Path $root '.env') | Where-Object { $_ -match "^\s*$name\s*=" } | Select-Object -First 1
    if ($line) { return ($line -split '=', 2)[1].Trim() } else { return $default }
}
# Only our quick tunnel: cloudflared started with --url pointing at this backend.
$port = [int](Get-EnvValue 'XENONET_BACKEND_PORT' '5000')
function Get-Tunnel {
    Get-CimInstance Win32_Process -Filter "Name = 'cloudflared.exe'" |
        Where-Object { "$($_.CommandLine)" -like "*--url http://127.0.0.1:$port*" }
}
function Get-Link {
    if (-not (Test-Path $log)) { return $null }
    $m = Select-String -Path $log -Pattern 'https://[a-z0-9-]+\.trycloudflare\.com' | Select-Object -Last 1
    if ($m) { $m.Matches[0].Value }
}

if ($Status) {
    if (Get-Tunnel) { "Tunnel is ON: $(Get-Link)" } else { 'Tunnel is OFF' }
    exit 0
}
if ($Stop) {
    $t = Get-Tunnel
    if ($t) { $t | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Write-Host 'Tunnel stopped: the link no longer works.' -ForegroundColor Green }
    else { Write-Host 'Tunnel was not running.' }
    exit 0
}

if (Get-Tunnel) { Write-Host "Tunnel already running: $(Get-Link)" -ForegroundColor Yellow; exit 0 }

$exe = (Get-Command cloudflared -ErrorAction SilentlyContinue).Source
if (-not $exe) { $exe = Join-Path (Split-Path -Parent $root) 'xenonet-tools\cloudflared.exe' }
if (-not (Test-Path $exe)) { throw "cloudflared not found (looked on PATH and at $exe)." }

# Refuse to publish a XenoNet that has no accounts yet.
try {
    $setup = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/auth/setup-status" -TimeoutSec 5
} catch { throw "XenoNet is not running on port $port. Start it first (scripts\start.ps1)." }
if ($setup.needsSetup) {
    throw "XenoNet has no accounts yet. Create the admin account at http://localhost:$port first."
}

Remove-Item $log -Force -ErrorAction SilentlyContinue
Start-Process -FilePath $exe -WindowStyle Hidden -ArgumentList @(
    'tunnel', '--no-autoupdate', '--logfile', $log, '--url', "http://127.0.0.1:$port") | Out-Null
Write-Host 'Starting the tunnel...' -ForegroundColor Cyan
$link = $null
for ($i = 0; $i -lt 45 -and -not $link; $i++) { Start-Sleep -Seconds 2; $link = Get-Link }
if (-not $link) { throw "No link after 90 s. See $log" }
$ready = $false
for ($i = 0; $i -lt 30 -and -not $ready; $i++) {   # a new link can take up to a minute to start answering
    try { Invoke-WebRequest -Uri "$link/api/auth/setup-status" -UseBasicParsing -TimeoutSec 10 | Out-Null; $ready = $true } catch { Start-Sleep -Seconds 3 }
}
if (-not $ready) { Write-Host 'The link does not answer yet; give it another minute.' -ForegroundColor Yellow }
Write-Host ''
Write-Host "XenoNet is on the internet: $link" -ForegroundColor Green
Write-Host 'Anyone with this link reaches the login page. Share it only with people you trust,'
Write-Host 'give them viewer accounts, and stop it when done:  scripts\tunnel.ps1 -Stop'
