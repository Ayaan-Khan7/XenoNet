# Starts every XenoNet service in its own terminal window (development mode).
# Usage (from the repository root):   powershell -ExecutionPolicy Bypass -File scripts\dev-start.ps1
# Add -AdminAgent to start the agent elevated: needed for real lab blocks (Windows Firewall), and for
# live capture only if Npcap was installed "admin-only".
param([switch]$AdminAgent)

$root = Split-Path -Parent $PSScriptRoot

if (-not (Test-Path "$root\.env")) {
    Write-Host "No .env found - creating one first." -ForegroundColor Yellow
    & "$PSScriptRoot\setup-env.ps1"
}

$mongo = Get-Service -Name MongoDB -ErrorAction SilentlyContinue
if (-not $mongo) {
    Write-Host "MongoDB service not found. Install MongoDB Community Server first." -ForegroundColor Red
} elseif ($mongo.Status -ne 'Running') {
    Write-Host "MongoDB service is $($mongo.Status). Start it with: Start-Service MongoDB (as admin)" -ForegroundColor Red
}

function Start-ServiceWindow($title, $dir, $command, [switch]$Elevated) {
    $full = "`$Host.UI.RawUI.WindowTitle = 'XenoNet - $title'; Set-Location '$dir'; $command"
    $psArgs = @('-NoExit', '-ExecutionPolicy', 'Bypass', '-Command', $full)
    if ($Elevated) { Start-Process powershell -ArgumentList $psArgs -Verb RunAs }
    else { Start-Process powershell -ArgumentList $psArgs }
}

Start-ServiceWindow 'ai-engine' "$root\ai-engine" '.\.venv\Scripts\python.exe -m app.main'
Start-ServiceWindow 'agent' "$root\agent" '.\.venv\Scripts\python.exe -m xenonet_agent.main' -Elevated:$AdminAgent
Start-ServiceWindow 'backend' "$root\backend" 'npm run dev'
Start-ServiceWindow 'frontend' "$root\frontend" 'npm run dev'

Write-Host "`nStarting XenoNet... open http://localhost:5173 in a few seconds." -ForegroundColor Green
Write-Host "Close the four terminal windows to stop everything."
