# AGENTS.md

Guide for coding agents (and people) working on or installing svcwatch.

## Installing for a user

1. Run `install.ps1 -CheckOnly` and show the user the output.
2. With their agreement run `install.ps1`. It registers the `ServiceWatch` and `ServiceWatch UI`
   logon tasks, writes `svcwatch.cmd` to `%LOCALAPPDATA%\Microsoft\WindowsApps` and restarts the watcher.
3. Verify: `python svcwatch.py --once` (read-only), and `%LOCALAPPDATA%\svcwatch\state.json` updates.

Do not approve, revoke, stop or delete anything on a user's PC unless they ask for that item.

## Layout

| File | Role |
|---|---|
| `svcwatch.py` | entry point; daemon, collectors, baseline, requests, service control |
| `swtui.py` | viewer: one row per app, panels, confirm box |
| `swhome.py` | home screen and animation (drawing only) |
| `swidentity.py` | pure logic: labels, autostart/process links, grouping |
| `autostart_ps.ps1` | lists scheduled tasks, WMI consumers, Startup shortcuts as JSON |
| `install.ps1`, `uninstall.ps1` | logon tasks and command |

## How the parts talk

The daemon polls every 3 s and writes `state.json` (`"v": 2`). The viewer only reads it, and writes
requests: `commands/<id>.json` (approve, revoke, delete, watch, unwatch) and `control.request`
(start, stop, restart). Results come back in `last_command` / `last_control`.

## Rules

- The viewer never writes the baseline, runs collectors or kills processes.
- Every change asks for confirmation; removing svcwatch itself needs a typed word.
- Destructive requests carry what was shown (value hash, process start time) and are refused if it changed.
- Back up an autostart entry before deleting it.
- No network access. No personal paths, names or data in the repository.
- Runtime files go in `DATA` (`SVCWATCH_DATA`), never next to the source.
- Dependencies are `rich` and `psutil` only.

## Testing

`python -m unittest discover -s tests` uses fake collectors and a temporary data folder. A few tests
start and stop their own child processes and create and delete a registry key under
`HKCU\Software\svcwatch_test`.

Render one frame without a terminal:

```powershell
$env:SVCWATCH_TUI_ONCE = '1'; $env:SVCWATCH_TUI_WIDTH = '100'; $env:SVCWATCH_TUI_HEIGHT = '30'
$env:SVCWATCH_TUI_KEYS = 'h'    # keys to press first, comma separated
python svcwatch.py tui
```
