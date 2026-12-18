# Creates .env from .env.example and fills every secret with a random value.
# Safe to run again: it will NOT overwrite an existing .env.
$root = Split-Path -Parent $PSScriptRoot
$example = Join-Path $root '.env.example'
$target = Join-Path $root '.env'

if (Test-Path $target) {
    Write-Host ".env already exists - leaving it unchanged." -ForegroundColor Yellow
    exit 0
}

function New-Secret([int]$bytes = 32) {
    # Works in both Windows PowerShell 5.1 and PowerShell 7.
    $buf = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buf)
    $rng.Dispose()
    return -join ($buf | ForEach-Object { $_.ToString('x2') })
}

$content = Get-Content $example -Raw
$content = $content -replace 'XENONET_JWT_SECRET=.*', "XENONET_JWT_SECRET=$(New-Secret 48)"
$content = $content -replace 'XENONET_INTERNAL_TOKEN=.*', "XENONET_INTERNAL_TOKEN=$(New-Secret)"
$content = $content -replace 'XENONET_AGENT_INGEST_KEY=.*', "XENONET_AGENT_INGEST_KEY=$(New-Secret)"
Set-Content -Path $target -Value $content -NoNewline
Write-Host "Created .env with fresh random secrets." -ForegroundColor Green
