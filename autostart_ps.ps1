# svcwatch autostart collector: tasks + WMI persistence + startup-folder shortcuts.
# Prints one JSON object to stdout.
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$tasks = @()
foreach ($t in Get-ScheduledTask) {
  if ($t.TaskPath -like '\Microsoft\*') { continue }
  $actions = @()
  foreach ($a in $t.Actions) {
    if ($a.PSObject.Properties['Execute']) {
      $actions += ((("" + $a.Execute) + ' ' + ("" + $a.Arguments)).Trim())
    }
  }
  $triggers = @()
  foreach ($tr in $t.Triggers) { $triggers += ($tr.CimClass.CimClassName -replace '^MSFT_Task', '') }
  $tasks += [pscustomobject]@{
    path     = "" + $t.TaskPath
    name     = "" + $t.TaskName
    state    = "" + $t.State
    enabled  = [bool]$t.Settings.Enabled
    hidden   = [bool]$t.Settings.Hidden
    user     = "" + $t.Principal.UserId
    triggers = ($triggers -join ',')
    actions  = ($actions -join ' ; ')
  }
}

$wmi = @()
foreach ($f in Get-CimInstance -Namespace root\subscription -ClassName __EventFilter) {
  $wmi += [pscustomobject]@{ kind = 'filter'; name = "" + $f.Name; detail = ("" + $f.Query).Trim() }
}
foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer) {
  $wmi += [pscustomobject]@{ kind = 'consumer'; name = "" + $c.Name; detail = ("" + $c.CommandLineTemplate).Trim() }
}
foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer) {
  $wmi += [pscustomobject]@{ kind = 'consumer'; name = "" + $c.Name; detail = ("" + $c.ScriptText).Trim() }
}

$startup = @()
$folders = @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))
$sh = New-Object -ComObject WScript.Shell
foreach ($dir in $folders) {
  if (-not (Test-Path -LiteralPath $dir)) { continue }
  foreach ($f in Get-ChildItem -LiteralPath $dir -Force -File) {
    if ($f.Name -eq 'desktop.ini') { continue }
    $target = ''
    if ($f.Extension -eq '.lnk') {
      $sc = $sh.CreateShortcut($f.FullName)
      $target = (("" + $sc.TargetPath) + ' ' + ("" + $sc.Arguments)).Trim()
    }
    $startup += [pscustomobject]@{ folder = $dir; name = $f.Name; path = $f.FullName; target = $target }
  }
}

[pscustomobject]@{ tasks = $tasks; wmi = $wmi; startup = $startup } | ConvertTo-Json -Compress -Depth 5
