# svcwatch

See what starts by itself on your Windows PC, and get told when something new does.

svcwatch is a small background watcher with a terminal viewer. It keeps a list of what you have
called normal, and flags anything else: scheduled tasks, Run keys, Startup shortcuts, Windows
services, WMI triggers and developer programs.

```
 svcwatch   12 running   1 need a look    ● live
╭─ Apps ───────────────────────────────────╮╭─ ExampleReminder ──────────────────╮
│   APP                NOW        AT LOGIN ││ ● Running for 4m                   │
│ Needs a look (1)                         ││ ! New: it set itself to start      │
│ › ▾ ! ExampleRemind… ● running  yes, 2…  ││   automatically.                   │
│     ├─ Scheduled task           new      ││ STARTS BY ITSELF, 2 WAYS           │
│     ├─ Login entry              new      ││ WHERE ITS FILES ARE                │
│     └─ running now                       ││ C:\Tools\reminder\reminder.py      │
╰──────────────────────────────────────────╯╰────────────────────────────────────╯
```

**It is not an antivirus.** It shows you changes so you can decide. It can also stop programs and
delete startup entries when you ask it to, so read the box before pressing `y`.

## Install

Needs Windows 10 or 11 and Python 3.10+ (developed on 3.12). Windows Terminal is recommended.

```powershell
git clone https://github.com/pkbros/svcwatch
cd svcwatch
powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
```

Then open a new terminal and run `svcwatch`. Add `-CheckOnly` to see what would be used without
changing anything, or `-NoWindow` to skip opening the viewer at logon. No administrator rights are
needed; removing machine-wide entries does need them.

On the first run everything already on the PC is taken as normal. **Look through the list once**:
if something unwanted was already there, svcwatch will not flag it.

Keep the folder where it is after installing (or run `install.ps1` again after moving it).

## Use

One row per app, with `Needs a look` on top. The panel on the right explains the highlighted row.

| Key | Action |
|---|---|
| `↑` `↓`, `Space`, `Enter` | choose, open or close an app, full details |
| `a` / `u` | this is normal / flag it again |
| `A` | mark everything as normal (lists it first) |
| `w` | watch an app: warn me if it stops (press again to stop watching) |
| `x` `s` `r` | stop, start, restart |
| `f` | open the folder holding the app's files |
| `d` | remove one startup entry |
| `D` | remove completely: stop it and delete all its startup entries |
| `/`, `g` | search; also show routine Windows and vendor apps |
| `i`, `Tab`, `h`, `q` | home, history, help, close (the watcher keeps running) |

Removing a startup entry never deletes the program's files, and a copy of the entry is saved.
Windows services cannot be removed from here.

## Your settings

Everything personal lives in `%LOCALAPPDATA%\svcwatch`, never in this folder.

- `services.json`: the apps you watch. `w` writes it; see `examples/services.json`.
  `pattern` is a regular expression matched against the process name and command line, offered
  both as typed and with the full executable path in place of the program name, so
  `cloudflared\.exe ... tunnel run` also matches a program launched as `cloudflared tunnel run`.
- `settings.json`: `trusted_parents` lists programs whose child processes are expected, such as a
  coding agent that runs shell commands. Empty by default. Anything with that program name is
  trusted, so add only what you need. See `examples/settings.json`.

Restart the watcher after editing either file by hand:

```
schtasks /End /TN ServiceWatch
schtasks /Run /TN ServiceWatch
```

## Privacy

svcwatch makes no network requests. Its data folder holds your program list and full command
lines (which can contain secrets passed as arguments), so do not share it.

## Uninstall

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1
```

## Development

`python -m unittest discover -s tests`. See [AGENTS.md](AGENTS.md). MIT license.
