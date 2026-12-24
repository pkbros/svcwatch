# Removes svcwatch's logon tasks, command and running watcher. Your data folder is kept.
# Run:  powershell -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1
$ErrorActionPreference = 'Stop'
foreach ($name in 'ServiceWatch', 'ServiceWatch UI') {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        "Removed task $name"
    }
}
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -like '*svcwatch.py*daemon*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -Confirm:$false; "Stopped watcher (pid $($_.ProcessId))" }
$shim = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\svcwatch.cmd'
if (Test-Path -LiteralPath $shim) { Remove-Item -LiteralPath $shim -Confirm:$false; "Removed $shim" }
"Done. Your data is still in $env:LOCALAPPDATA\svcwatch (delete it yourself if you like)."
