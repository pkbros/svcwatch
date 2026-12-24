# Installs svcwatch for the current user: two logon tasks and a "svcwatch" command.
# Run:  powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
#   -Python <path>   use a specific python.exe
#   -NoWindow        do not open the viewer at logon
#   -CheckOnly       report what would be used; change nothing
param([string]$Python, [switch]$NoWindow, [switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$base = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $base 'svcwatch.py'

if (-not $Python) {
    foreach ($candidate in 'py', 'python') {
        if (Get-Command $candidate -ErrorAction SilentlyContinue) {
            $found = & $candidate -c "import sys; print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $found) { $Python = "$found".Trim(); break }
        }
    }
}
if (-not $Python -or -not (Test-Path $Python)) { throw 'Python 3.10 or newer was not found. Install it from python.org, or pass -Python <path>.' }
& $Python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.10 or newer is needed: $Python" }
$pythonw = Join-Path (Split-Path $Python) 'pythonw.exe'
if (-not (Test-Path $pythonw)) { throw "pythonw.exe not found next to $Python" }

& $Python -c "import importlib.util as u, sys; sys.exit(0 if u.find_spec('rich') and u.find_spec('psutil') else 1)"
$haveDeps = $LASTEXITCODE -eq 0

"Source folder : $base"
"Python        : $Python"
"rich, psutil  : $(if ($haveDeps) { 'installed' } else { 'missing (will be installed with pip)' })"
"Your data     : $env:LOCALAPPDATA\svcwatch"
if ($CheckOnly) { 'Check only: nothing was changed.'; return }

if (-not $haveDeps) {
    & $Python -m pip install -r (Join-Path $base 'requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'pip could not install the requirements.' }
}

$user = "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited

$action = New-ScheduledTaskAction -Execute $pythonw -Argument ('"' + $script + '" daemon') -WorkingDirectory $base
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
Register-ScheduledTask -TaskName 'ServiceWatch' -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description 'svcwatch: background startup watcher' -Force | Out-Null

if (-not $NoWindow) {
    $wt = (Get-Command wt.exe -ErrorAction SilentlyContinue).Source
    if ($wt) {
        $action = New-ScheduledTaskAction -Execute $wt -Argument ('-w -1 new-tab --title svcwatch "' + $Python + '" "' + $script + '" tui') -WorkingDirectory $base
    } else {
        $action = New-ScheduledTaskAction -Execute $Python -Argument ('"' + $script + '" tui') -WorkingDirectory $base
    }
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $trigger.Delay = 'PT10S'
    Register-ScheduledTask -TaskName 'ServiceWatch UI' -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description 'svcwatch: opens the viewer at logon' -Force | Out-Null
}

# a "svcwatch" command in a folder that Windows already has on PATH
$shim = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\svcwatch.cmd'
Set-Content -LiteralPath $shim -Encoding Default -Value "@echo off`r`n`"$Python`" `"$script`" %*"

# restart the watcher so it runs this copy
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -like '*svcwatch.py*daemon*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -Confirm:$false }
Start-ScheduledTask -TaskName 'ServiceWatch'

'Installed. Open a new terminal and type:  svcwatch'
