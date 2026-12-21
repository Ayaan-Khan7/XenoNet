# Optional: start XenoNet automatically when you log in to Windows.
#   powershell -ExecutionPolicy Bypass -File scripts\autostart.ps1            # turn on  (asks for admin once)
#   powershell -ExecutionPolicy Bypass -File scripts\autostart.ps1 -Remove    # turn off (asks for admin once)
#   powershell -ExecutionPolicy Bypass -File scripts\autostart.ps1 -Status    # show whether it is on
# It creates ONE Task Scheduler task, "XenoNet", for your account only. It runs
# scripts\start.ps1 at logon with admin rights, so the agent can do firewall blocks
# without a prompt each time. Nothing else on the system is changed.
param([switch]$Remove, [switch]$Status)
$ErrorActionPreference = 'Stop'
$taskName = 'XenoNet'
$root = Split-Path -Parent $PSScriptRoot
$startScript = Join-Path $root 'scripts\start.ps1'

if ($Status) {
    $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($t) { "Auto-start is ON (task '$taskName', state: $($t.State))" } else { 'Auto-start is OFF' }
    exit 0
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    # Creating a task that runs with admin rights needs admin rights once: re-run elevated.
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Remove) { $argList += '-Remove' }
    Write-Host 'Admin rights are needed once: click Yes on the Windows prompt.' -ForegroundColor Cyan
    $p = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru
    exit $p.ExitCode
}

if ($Remove) {
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host "Auto-start turned OFF (task '$taskName' removed)." -ForegroundColor Green
    } else { Write-Host 'Auto-start was already off.' }
    exit 0
}

$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -WorkingDirectory $root `
    -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$startScript`" -NoBrowser"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$trigger.Delay = 'PT30S'   # give MongoDB and the network a moment after logon
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description 'Starts XenoNet (scripts\start.ps1) at logon.' -Force | Out-Null
Write-Host "Auto-start turned ON: XenoNet starts at logon for $user. Turn off: scripts\autostart.ps1 -Remove" -ForegroundColor Green
