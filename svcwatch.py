#!/usr/bin/env python3
"""svcwatch - dev/terminal startup service watcher (hidden daemon + TUI viewer)."""
from __future__ import annotations

import collections
import threading
import hashlib
import json
import msvcrt
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import psutil

import swidentity as ident

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None

BASE = Path(__file__).resolve().parent
# Runtime files hold your program list and command lines, so they live outside the source folder.
# SVCWATCH_DATA overrides the location (used by the tests).
DATA = Path(os.environ.get("SVCWATCH_DATA")
            or Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "svcwatch")
STATE_FILE = DATA / "state.json"
BASELINE_FILE = DATA / "baseline.json"
BASELINE_V1_COPY = DATA / "baseline.v1.json"
LEDGER_FILE = DATA / "ledger.json"
EVENTS_FILE = DATA / "events.jsonl"
EVENTS_OLD = DATA / "events.1.jsonl"
LOCK_FILE = DATA / "daemon.lock"
APPROVE_FILE = DATA / "approve.request"
CONTROL_FILE = DATA / "control.request"
COMMAND_DIR = DATA / "commands"
SERVICES_FILE = DATA / "services.json"
SETTINGS_FILE = DATA / "settings.json"
PS1_FILE = BASE / "autostart_ps.ps1"
CMD_CAP = 8000

POLL = 3.0
AUTOSTART_EVERY = 15.0
UNKNOWN_ALIVE = 30.0
STARTUP_GRACE = 90.0
STALE_AFTER = 12.0
MAX_EVENT_BYTES = 2 * 1024 * 1024

SEV_ORDER = {"high": 0, "medium": 1, "warn": 2, "low": 3, "info": 4}
SEV_COLOR = {"high": "bold red", "medium": "dark_orange", "warn": "yellow", "low": "cyan", "info": "dim"}

# ---------------------------------------------------------------------------
# watched services: the ones you want a warning about when they stop.
# Nothing is built in. Press w on an app in the viewer, or edit services.json.
# ---------------------------------------------------------------------------
def _read_services():
    """The raw list from services.json. Raises if the file is there but broken."""
    try:
        data = json.loads(SERVICES_FILE.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return []
    if not isinstance(data, list):
        raise ValueError("services.json must hold a list")
    return data


def _load_services():
    out = {}
    try:
        for s in _read_services():
            if s.get("disabled"):
                continue
            item = {"critical": False, "stop": True, "origin": "", **s}
            re.compile(item["pattern"])
            item.setdefault("name", item["id"])
            out[item["id"]] = item
    except Exception as e:  # a broken config must not stop the watcher
        print(f"services.json ignored: {e}", file=sys.stderr)
    return list(out.values())


SERVICES: list = []
SERVICES_BY_ID: dict = {}


def reload_services():
    SERVICES[:] = _load_services()
    SERVICES_BY_ID.clear()
    SERVICES_BY_ID.update({s["id"]: s for s in SERVICES})


reload_services()


def watch_entry(name, pid, started, task=None):
    """Describe a running program so it can be recognised, and started again, later."""
    proc = psutil.Process(int(pid))
    if started and abs(proc.create_time() - float(started)) > 1:
        raise ValueError("that program has already exited")
    argv = proc.cmdline()
    if not argv:
        raise ValueError("its command line cannot be read")
    # matched against "<program name> <command line>"; anchored on the program, so that an editor
    # or a shell that only mentions the file is never treated as (or stopped with) the service
    shown = proc.name()
    script = ident.script_run(shown, " ".join(argv))
    if re.match(r"(?i)[a-z]:", script):
        pattern = f"^{re.escape(shown)} .*{re.escape(script)}"
    else:
        pattern = "^" + re.escape(f"{shown} {' '.join(argv)}") + "$"
    if task:
        start, origin = {"type": "task", "name": task}, f"Task: {task.lstrip(chr(92))}"
    else:
        program = argv[0] if os.path.isabs(argv[0]) and os.path.exists(argv[0]) else proc.exe()
        start, origin = {"type": "exe", "path": program, "args": argv[1:], "cwd": proc.cwd()}, ""
    return {"id": re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "service", "name": name,
            "pattern": pattern, "critical": True, "stop": True, "origin": origin, "start": start}


def service_match_texts(p):
    """Strings a watched-service pattern is tested against.

    Besides "<name> <cmdline>", include the command line with the full executable path in
    place of argv[0]. A program launched by bare name ("cloudflared tunnel run ...") has no
    ".exe" in its command line, so a hand-written pattern like "cloudflared\\.exe ... tunnel"
    would otherwise never match it.
    """
    texts = [p.get("name", "") + " " + p.get("cmd", "")]
    if p.get("cmd_exe"):
        texts.append(p.get("name", "") + " " + p["cmd_exe"])
    return texts


def service_matches(svc, p, rx=None):
    rx = rx or re.compile(svc["pattern"], re.I)
    return any(rx.search(t) for t in service_match_texts(p))


def tag_services(procs):
    """Attach the matching expected-service id to each process (before evaluation)."""
    compiled = [(svc, re.compile(svc["pattern"], re.I)) for svc in SERVICES]
    for p in procs:
        for svc, rx in compiled:
            if service_matches(svc, p, rx):
                p["service"] = svc["id"]
                break

DEV_NAMES = {
    "opencode.exe", "node.exe", "bun.exe", "deno.exe", "python.exe", "pythonw.exe", "py.exe",
    "uv.exe", "uvx.exe", "pip.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wsl.exe", "bash.exe",
    "docker.exe", "com.docker.backend.exe", "com.docker.build.exe", "com.docker.cli.exe",
    "cloudflared.exe", "ngrok.exe", "git.exe", 
    "opencode-pty.exe", "windowsterminal.exe", "code.exe", "cursor.exe", "ollama.exe",
    "n8n.exe", "ffmpeg.exe", "java.exe", "dotnet.exe", "go.exe", "cargo.exe", "rustc.exe",
    "tsx.exe", "npm.exe", "npx.exe", "pnpm.exe", "yarn.exe", "esbuild.exe", "rg.exe",
    "ssh.exe", "sshd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "installutil.exe", "msiexec.exe", "wmic.exe",
}
SHELL_NAMES = {"cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe", "openconsole.exe",
               "windowsterminal.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
def _load_trusted():
    """Programs whose child processes are expected (for example a coding agent's shell). None by default."""
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8-sig"))
        return {str(n).lower() for n in data.get("trusted_parents", [])}
    except Exception:
        return set()
MASQ_NAMES = {"smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
              "svchost.exe", "spoolsv.exe", "taskhostw.exe", "explorer.exe", "dwm.exe", "sihost.exe"}
WMI_IGNORE = re.compile(r"^(SCM |BVT|MSFT_|__EventConsumerProviderCacheControl)", re.I)

DEV_RE = re.compile(r"(opencode|mcp|cloudflared|docker|svcwatch|n8n|ollama|\bbun\b|\bnode\b|\bpython\b|\buvx?\b|\bwsl\b|wslservice|bridge)", re.I)
NOISE_RE = re.compile(r"(microsoft|onedrive|teams|\bwindows\b|securityhealth|rtkaudio|realtek|nahimic|nvidia|nvcontainer|nvtm|nvnode|lenovo|intel|\bamd\b|googleupdater|google\\|mozilla|firefox|softdeluxe|free download manager|onenote|\bedge\b|steam|dropbox|adobe|spotify|zoom|slack|discord|windscribe|proton|ldplayer|wondershare|softlanding|system32|syswow64|winsxs|windowsapps)", re.I)

# suspicious autostart command patterns
AUTOSTART_SUSPICIOUS = [
    (re.compile(r"powershell(?:\.exe)?\b.*(?:-enc(?:odedcommand)?\b|\s-e\s+[A-Za-z0-9+/=]{16,}|downloadstring|downloadfile|invoke-expression|\biex\b|-bypass)", re.I), "PowerShell with encoded/download/bypass flags", "high"),
    (re.compile(r"\b(?:mshta|regsvr32|rundll32|installutil|certutil|bitsadmin|wmic|msiexec)\b.*(?:https?://|javascript:|vbscript:|-urlcache|/i:http|process\s+call\s+create|scrobj)", re.I), "LOLBin remote-execution pattern", "high"),
    (re.compile(r"\b(?:wscript|cscript|mshta)\b.*\\(?:temp|downloads|public|appdata\\local\\temp)\\", re.I), "Script host running from temp/downloads", "high"),
    (re.compile(r"(?:powershell|cmd)(?:\.exe)?\b.*(?:\s-w(?:indowstyle)?\s+hidden\b|/c\b)", re.I), "Hidden-window shell launcher", "medium"),
    (re.compile(r"\\(?:appdata|temp|downloads|public|programdata)\\.*\.(?:exe|bat|cmd|vbs|js|jse|wsf|hta|ps1|scr|lnk|py|pyw)\b", re.I), "References user-writable path", "medium"),
]

# suspicious running-process command lines
SUSP_PROC_CMDLINE = [
    (re.compile(r"powershell(?:\.exe)?\b.*(?:-enc(?:odedcommand)?\b|\s-e\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden|downloadstring|downloadfile|invoke-expression|\biex\b|-bypass)", re.I), "PowerShell with hidden/encoded/download flags", "high"),
    (re.compile(r"\b(?:mshta|regsvr32|rundll32|installutil|certutil|bitsadmin|wmic|msiexec)\b.*(?:https?://|javascript:|vbscript:|-urlcache|/i:http|process\s+call\s+create|scrobj)", re.I), "LOLBin remote-execution pattern", "high"),
    (re.compile(r"\b(?:wscript|cscript|mshta)\b.*\\(?:temp|downloads|public|appdata\\local\\temp)\\", re.I), "Script host running from temp/downloads", "high"),
]
BAD_EXE_PATH = re.compile(r"\\(?:appdata\\local\\temp|temp|downloads|public)\\", re.I)

RUN_KEYS = [
    ("HKCU", winreg.HKEY_CURRENT_USER if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", winreg.HKEY_CURRENT_USER if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE if winreg else None, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE if winreg else None, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
]


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def now() -> float:
    return time.time()


def iso_ts(t: float | None = None) -> str:
    return datetime.fromtimestamp(t if t is not None else time.time()).strftime("%Y-%m-%d %H:%M:%S")


def hms(t: float) -> str:
    return datetime.fromtimestamp(t).strftime("%H:%M:%S")


def fmt_uptime(seconds: float) -> str:
    if seconds is None or seconds < 0:
        return "-"
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}s"
    if s < 86400:
        return f"{s // 3600}h{(s % 3600) // 60:02d}m"
    return f"{s // 86400}d{(s % 86400) // 3600}h"


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def load_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def atomic_write(path: Path, obj) -> None:
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    for attempt in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.05)


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def categorize(text: str) -> str:
    if DEV_RE.search(text or ""):
        return "dev"
    if NOISE_RE.search(text or ""):
        return "other"
    return "unknown"


PY_INSTALL = re.compile(r'"?[a-z]:\\[^"]*?\\programs\\python\\python\d+\\pythonw?\.exe"?', re.I)


def autostart_suspicion(entry: dict):
    text = f"{entry.get('name', '')} {entry.get('value', '')}"
    # a normal Python install lives under AppData; do not flag the interpreter itself
    text = PY_INSTALL.sub("python", text)
    for rx, msg, sev in AUTOSTART_SUSPICIOUS:
        if rx.search(text):
            return sev, msg
    if entry.get("hidden"):
        return "medium", "Hidden scheduled task"
    return None, None


def process_suspicion(p: dict):
    out = []
    cmd = p.get("cmd") or ""
    exe = (p.get("exe") or "").lower()
    nl = (p.get("name") or "").lower()
    if not p.get("trusted"):
        for rx, msg, sev in SUSP_PROC_CMDLINE:
            if rx.search(cmd):
                out.append((sev, msg))
    if nl in MASQ_NAMES and exe and not exe.startswith("c:\\windows\\"):
        out.append(("high", f"Masquerading system process name ({exe})"))
    if exe and BAD_EXE_PATH.search(exe):
        out.append(("low", "Runs from temp/downloads/public"))
    return out


TRUSTED_ANCESTORS = _load_trusted()


# ---------------------------------------------------------------------------
# collectors
# ---------------------------------------------------------------------------
def collect_auto_services():
    entries = []
    if winreg is None:
        return entries
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")
    except OSError:
        return entries
    i = 0
    while True:
        try:
            name = winreg.EnumKey(root, i)
            i += 1
        except OSError:
            break
        try:
            with winreg.OpenKey(root, name) as k:
                start, _ = winreg.QueryValueEx(k, "Start")
                typ, _ = winreg.QueryValueEx(k, "Type")
                if start != 2 or not (typ & 0x30):
                    continue
                img, _ = winreg.QueryValueEx(k, "ImagePath")
                try:
                    disp, _ = winreg.QueryValueEx(k, "DisplayName")
                except OSError:
                    disp = name
        except OSError:
            continue
        if not isinstance(img, str):
            continue
        value = img.strip()
        entries.append({
            "key": f"service:{name}", "source": "Service", "name": name, "value": value,
            "detail": str(disp), "hidden": False, "enabled": True,
            "category": categorize(f"{name} {value} {disp}"),
        })
    return entries


def collect_run_keys():
    entries = []
    if winreg is None:
        return entries
    for hive_name, root, sub in RUN_KEYS:
        try:
            with winreg.OpenKey(root, sub) as k:
                i = 0
                while True:
                    try:
                        vname, val, _typ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    if not isinstance(val, str) or not vname:
                        continue
                    entries.append({
                        "key": f"run:{hive_name}\\{sub}\\{vname}", "source": "Run",
                        "name": f"{hive_name}\\{sub.split('\\')[-1]}\\{vname}" if "WOW6432" not in sub else f"{hive_name}\\WOW6432\\{sub.split('\\')[-1]}\\{vname}",
                        "value": val.strip(), "detail": hive_name, "hidden": False, "enabled": True,
                        "category": categorize(f"{vname} {val}"),
                    })
        except OSError:
            continue
    return entries


def run_ps_helper():
    try:
        r = subprocess.run(
            ["powershell", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(PS1_FILE)],
            capture_output=True, timeout=45, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        return None
    txt = (r.stdout or b"").decode("utf-8-sig", errors="replace").strip()
    if not txt:
        return None
    try:
        data = json.loads(txt)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return data


def startup_key(folder: str, name: str) -> str:
    return "startup:" + os.path.normpath(os.path.join(folder or "", name or ""))


def startup_entries(data: dict) -> list[dict]:
    """Startup folder items from the helper JSON, each identified by its full path."""
    out = []
    for s in as_list((data or {}).get("startup")):
        folder = str(s.get("folder") or "")
        name = str(s.get("name") or "")
        if not name:
            continue
        value = str(s.get("target") or "").strip() or str(s.get("path") or "")
        out.append({"key": startup_key(folder, name), "folder": folder, "name": name, "value": value,
                    "path": str(s.get("path") or os.path.join(folder, name))})
    return out


def make_sig(name: str, exe: str, cmd: str) -> str:
    return f"{name.lower()}|{sha1(((exe or '') + '|' + cmd).lower())[:12]}"


def legacy_sig(name: str, exe: str, cmd: str) -> str:
    """v1 signature (hashed a truncated command line); used only to carry approvals over."""
    return f"{name.lower()}|{sha1(((exe or '') + '|' + cmd[:400]).lower()[:500])[:12]}"


def collect_processes(exclude_pids=()):
    procs = []
    listen = {}
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_LISTEN and c.pid:
                listen.setdefault(c.pid, set()).add(c.laddr.port)
    except Exception:
        pass
    own = (str(BASE / "svcwatch.py").lower(), str(PS1_FILE).lower())
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "create_time"]):
        info = p.info
        pid = info.get("pid")
        if pid in exclude_pids or pid == os.getpid():
            continue
        argv = info.get("cmdline") or []
        cmd = " ".join(argv)
        low = cmd.lower()
        if any(o in low for o in own):
            continue
        name = info.get("name") or ""
        exe = info.get("exe") or ""
        cmd_exe = (exe + " " + " ".join(argv[1:])).strip() if exe and argv else ""
        procs.append({
            "pid": pid, "ppid": info.get("ppid") or 0, "name": name, "exe": exe, "cmd": cmd[:CMD_CAP],
            "cmd_exe": cmd_exe[:CMD_CAP],
            "started": info.get("create_time") or 0.0, "ports": sorted(listen.get(pid, set())),
            "dev": name.lower() in DEV_NAMES,
            "sig": make_sig(name, exe, cmd), "legacy_sig": legacy_sig(name, exe, cmd),
            "trusted": False, "trust_reason": "",
        })
    mark_trusted(procs, {})
    return procs


def mark_trusted(procs, ledger: dict):
    """Trust the trees of trusted_parents and our own children, and remember it.

    ledger maps "pid:create_time" -> reason, so a process stays trusted after the parent that
    vouched for it has exited. A parent must be older than its child (Windows reuses pids).
    """
    by_pid = {p["pid"]: p for p in procs}
    me = os.getpid()

    def key(p):
        return f"{p['pid']}:{int(p['started'] or 0)}"

    for p in procs:
        cur, depth, reason = p, 0, ""
        while cur and depth < 20:
            if cur["name"].lower() in TRUSTED_ANCESTORS:
                reason = f"inside the {cur['name']} process tree"
            elif cur["pid"] == me or cur["ppid"] == me:
                reason = "started by svcwatch"
            elif key(cur) in ledger:
                reason = ledger[key(cur)].split(" (remembered)")[0] + " (remembered)"
            if reason:
                break
            parent = by_pid.get(cur["ppid"])
            if parent and (parent["started"] or 0) > (cur["started"] or 0) + 1:
                parent = None
            cur, depth = parent, depth + 1
        p["trusted"], p["trust_reason"] = bool(reason), reason
    for p in procs:
        if p["trusted"]:
            ledger[key(p)] = p["trust_reason"]
    live = {key(p) for p in procs}
    for k in [k for k in ledger if k not in live]:
        del ledger[k]


def parent_chain(p, by_pid):
    chain, cur = [], p
    for _ in range(12):
        parent = by_pid.get(cur["ppid"])
        if not parent or parent is cur or (parent["started"] or 0) > (cur["started"] or 0) + 1:
            break
        chain.append({"pid": parent["pid"], "name": parent["name"]})
        cur = parent
    return chain


# ---------------------------------------------------------------------------
# service control (start / stop / restart)
# ---------------------------------------------------------------------------
def _spawn_detached(argv, cwd=None):
    # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP: no console window, no console attached.
    # (DETACHED_PROCESS makes Windows PowerShell exit immediately without running the script.)
    return subprocess.Popen(
        argv, cwd=cwd, creationflags=0x08000000 | 0x00000200,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
    )


def _wait_service_up(svc, proc=None, timeout=5.0):
    rx = re.compile(svc["pattern"], re.I)
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(0.4)
        try:
            procs = collect_processes()
        except Exception:
            continue
        m = [p for p in procs if service_matches(svc, p, rx)]
        if m:
            return True, m[0]["pid"]
        if proc is not None and proc.poll() is not None:
            code = proc.returncode
            if code not in (0, None):
                return False, f"launcher exited with code {code} before the service came up"
    return False, f"service did not come up within {int(timeout)}s (see logs)"


def start_service(svc):
    spec = svc.get("start")
    if spec:  # paths in services.json may use %VARIABLES%
        spec = {k: os.path.expandvars(v) if isinstance(v, str) else v for k, v in spec.items()}
    if not spec:
        return False, f"{svc['name']}: no direct launcher (starts with its parent)"
    kind = spec.get("type")
    if kind == "task":
        try:
            r = subprocess.run(
                ["schtasks", "/Run", "/TN", spec["name"]], capture_output=True, timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as e:
            return False, f"schtasks failed: {e}"
        if r.returncode != 0:
            msg = ((r.stderr or b"") + b" " + (r.stdout or b"")).decode("mbcs", "replace").strip()
            return False, f"task start failed: {msg[:160]}"
        return True, f"Start requested via task {spec['name']}"
    if kind == "ps1":
        path = spec.get("path") or ""
        if not Path(path).exists():
            return False, f"script not found: {path}"
        try:
            proc = _spawn_detached(["powershell", "-NoLogo", "-NoProfile", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", path], cwd=spec.get("cwd"))
        except Exception as e:
            return False, f"failed to launch script: {e}"
        up, info = _wait_service_up(svc, proc)
        return (True, f"Started via {Path(path).name} (pid {info})") if up else (False, f"start failed: {info}")
    if kind == "exe":
        path = spec.get("path") or ""
        if not Path(path).exists():
            return False, f"executable not found: {path}"
        try:
            proc = _spawn_detached([path] + list(spec.get("args") or []), cwd=spec.get("cwd"))
        except Exception as e:
            return False, f"failed to launch: {e}"
        up, info = _wait_service_up(svc, proc)
        return (True, f"Started (pid {info})") if up else (False, f"start failed: {info}")
    return False, "unknown start spec"


def stop_service(svc, targets=None):
    rx = re.compile(svc["pattern"], re.I)
    procs = collect_processes(exclude_pids={os.getpid()})
    matched = [p for p in procs if service_matches(svc, p, rx)]
    if not matched:
        return False, f"{svc['name']} is not running"
    current = sorted((int(p["pid"]), float(p.get("started") or 0.0)) for p in matched)
    if targets is not None:
        try:
            shown = sorted((int(pid), float(started or 0.0)) for pid, started in targets)
        except (TypeError, ValueError):
            return False, f"{svc['name']}: invalid target list"
        if ([pid for pid, _ in shown] != [pid for pid, _ in current]
                or any(abs(a - b) > 1 for (_, a), (_, b) in zip(shown, current))):
            return False, f"{svc['name']} changed since you looked; review it again"
        snapshot = shown
    else:
        snapshot = current
    ok, msg = stop_processes(snapshot)
    if not ok:
        return False, msg
    return True, f"{svc['name']}: {msg}"


# stopping these can take Windows or the desktop down
PROTECTED_NAMES = MASQ_NAMES | {"system", "registry", "lsaiso.exe", "fontdrvhost.exe", "audiodg.exe", "msmpeng.exe"}


def stop_processes(targets):
    """Stop [(pid, start_time)] and their children. The start time guards against a reused pid."""
    found, refused = {}, []
    for pid, started in targets:
        try:
            proc = psutil.Process(int(pid))
            if started and abs(proc.create_time() - float(started)) > 1:
                continue
            for p in [proc] + proc.children(recursive=True):
                if p.pid <= 4 or p.pid == os.getpid() or p.name().lower() in PROTECTED_NAMES:
                    refused.append(p.name())
                else:
                    found[p.pid] = p
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied:
            refused.append(f"pid {pid} (access denied)")
    for p in found.values():
        try:
            p.terminate()
        except psutil.Error:
            pass
    _, alive = psutil.wait_procs(list(found.values()), timeout=3)
    for p in alive:
        try:
            p.kill()
        except psutil.Error:
            pass
    _, alive = psutil.wait_procs(alive, timeout=2)
    note = f" | refused: {', '.join(refused[:3])}" if refused else ""
    if alive:
        return False, f"could not stop {len(alive)} process(es){note}"
    if not found:
        return False, "nothing was stopped (no longer running?)" + note
    return True, f"Stopped {len(found)} process(es){note}"


def run_app(action, target):
    """start / stop / restart something that is not a configured service."""
    task, pids = target.get("task"), target.get("pids") or []
    if action == "stop":
        return stop_processes(pids)
    launch = target.get("launch")
    if action not in ("start", "restart") or not (task or launch):
        return False, "nothing to start it with"
    before = ""
    if action == "restart":
        ok, before = stop_processes(pids)
        if not ok:
            return False, before
        before += " -> "
        time.sleep(1.0)
    if task:
        ok, msg = start_service({"name": task, "start": {"type": "task", "name": task}})
    else:
        ok, msg = launch_entry(launch)
    return ok, before + msg


def launch_entry(launch):
    """Run a Run value / Startup item the way logon would. Re-read here: never trust a command from a file."""
    key = str(launch.get("key"))
    entry = next((e for e in collect_run_keys() if e["key"] == key), None)
    base = load_json(BASELINE_FILE, {}).get("autostart", {}).get(key)
    try:
        if entry is None and key.startswith("startup:"):
            if not base:
                return False, "approve this entry first"
            data = run_ps_helper()
            if not isinstance(data, dict):
                return False, "could not check the shortcut is unchanged; try again"
            matches = [s for s in startup_entries(data) if s["key"] == key]
            if not matches:
                name = key.split(":", 1)[1]
                matches = [s for s in startup_entries(data) if s["name"].lower() == name.lower()]
            if not matches:
                return False, "that entry no longer exists"
            if len(matches) > 1:
                return False, "more than one shortcut has that name; review it again"
            current = matches[0]
            if base.get("value") != current["value"]:
                return False, "approve this entry first (it is new or changed)"
            os.startfile(current["path"])
            return True, f"Started {current['name']}"
        if entry is None:
            return False, "that entry no longer exists"
        if not base or base.get("value") != entry["value"]:
            return False, "approve this entry first (it is new or changed)"
        proc = subprocess.Popen(os.path.expandvars(entry["value"]), creationflags=0x00000200,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, f"Started (pid {proc.pid})"
    except Exception as ex:
        return False, f"could not start: {ex}"


def missing_files(e):
    """Files an entry launches that are no longer on disk (local drive paths only)."""
    if e.get("source") == "Service":
        return []
    return sorted(t for t in e.get("targets", ()) if re.match(r"(?i)[a-z]:\\", t) and not os.path.exists(t))


def is_own_entry(value):
    """True only for an entry that really runs this svcwatch.py (a name alone can be imitated)."""
    return str(BASE / "svcwatch.py").lower() in (value or "").lower()


def remove_entry(e, force=False):
    """Delete one Task / Run / Startup autostart entry, saving a copy first. (ok, message)"""
    source, name = e["source"], e["name"]
    if source not in ("Task", "Run", "Startup"):
        return False, f"{name}: deleting {source} entries is not supported (use services.msc or an admin tool)"
    if is_own_entry(e.get("value")) and not force:
        return False, f"{name} is svcwatch itself; it was not confirmed"
    folder = DATA / "removed"
    folder.mkdir(parents=True, exist_ok=True)
    stem_ = time.strftime("%Y%m%d-%H%M%S-") + re.sub(r"[^\w.-]+", "_", name)[-80:]
    hidden = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        if source == "Task":
            q = subprocess.run(["schtasks", "/Query", "/TN", name, "/XML"], capture_output=True, timeout=20, creationflags=hidden)
            if q.returncode != 0 or not q.stdout.strip():
                return False, f"{name}: could not back up the task, so it was not deleted"
            (folder / f"{stem_}.xml").write_bytes(q.stdout)
            r = subprocess.run(["schtasks", "/Delete", "/TN", name, "/F"], capture_output=True, timeout=20, creationflags=hidden)
            if r.returncode != 0:
                why = (r.stderr or r.stdout or b"").decode("mbcs", "replace").strip()
                return False, f"{name}: {why[:120]} (may need administrator)"
        elif source == "Run":
            for hive, root, sub in RUN_KEYS:
                prefix = f"run:{hive}\\{sub}\\"
                if e["key"].startswith(prefix):
                    value_name = e["key"][len(prefix):]
                    break
            else:
                return False, f"{name}: unknown registry location"
            with winreg.OpenKey(root, sub, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as k:
                value, kind = winreg.QueryValueEx(k, value_name)
                atomic_write(folder / f"{stem_}.json", {"hive": hive, "key": sub, "name": value_name, "value": value, "type": kind})
                winreg.DeleteValue(k, value_name)
        else:
            path = Path(e.get("detail") or "") / name
            if not path.is_file():
                return False, f"{name}: shortcut not found"
            shutil.move(str(path), str(folder / f"{stem_}{path.suffix}"))
    except PermissionError:
        return False, f"{name}: access denied (this one needs administrator)"
    except Exception as ex:
        return False, f"{name}: {type(ex).__name__}: {ex}"
    return True, f"Deleted {source} entry {name} (copy saved in removed\\)"


def perform_control(action, service_id, targets=None):
    svc = SERVICES_BY_ID.get(service_id)
    if svc is None:
        return False, f"unknown service: {service_id}"
    if action == "start":
        return start_service(svc)
    if action == "stop":
        if not svc.get("stop"):
            return False, f"{svc['name']}: stopping is not enabled"
        return stop_service(svc, targets)
    if action == "restart":
        if not (svc.get("start") and svc.get("stop")):
            return False, f"{svc['name']}: restart not available (no way to start it is configured)"
        ok1, msg1 = stop_service(svc, targets)
        if not ok1:
            return False, msg1
        time.sleep(1.5)
        ok2, msg2 = start_service(svc)
        return ok2, f"{msg1} -> {msg2}"
    return False, f"unknown action: {action}"


# ---------------------------------------------------------------------------
# watcher / daemon
# ---------------------------------------------------------------------------
class Watcher:
    def __init__(self, dry: bool = False):
        self.dry = dry
        self.start = now()
        self.self_pid = os.getpid()
        self.events_tail = collections.deque(maxlen=120)
        self.active_alerts: dict[str, dict] = {}
        self.prev_auto: dict[str, dict] = {}
        self.auto_entries: list[dict] = []
        self.auto_entries_ts = 0.0
        self.ps_ok = True
        self.proc_seen: dict[str, float] = {}
        self.last_approval = None
        self.last_control = None
        self.last_command = None
        self.service_rows: list[dict] = []
        self.control_thread = None
        self.control_done: list[dict] = []
        self.control_queue: list[dict] = []
        self.seq = 0

        ledger = load_json(LEDGER_FILE)
        ledger = ledger if isinstance(ledger, dict) else {}
        self.trust = dict(ledger.get("trust") or {})
        # first-seen time of alerts that were active when the daemon last stopped
        self.alert_ts = dict(ledger.get("alerts") or {})

        loaded = load_json(BASELINE_FILE)
        if not isinstance(loaded, dict) and BASELINE_FILE.exists() and not dry:
            # never silently re-seed over an unreadable baseline
            BASELINE_FILE.replace(DATA / f"baseline.corrupt.{int(now())}.json")
        self.new_baseline = not isinstance(loaded, dict)
        if self.new_baseline:
            loaded = {"version": 2, "created": iso_ts(), "updated": iso_ts()}
        for k in ("autostart", "processes", "revoked"):
            if not isinstance(loaded.get(k), dict):
                loaded[k] = {}
        if loaded.get("version") != 2:
            if not dry and not BASELINE_V1_COPY.exists():
                atomic_write(BASELINE_V1_COPY, loaded)
            loaded["version"] = 2
        self.baseline = loaded
        self.base_auto = loaded["autostart"]
        self.base_proc = loaded["processes"]
        self.revoked = loaded["revoked"]

    # -- files -------------------------------------------------------------
    def save_baseline(self):
        self.baseline["updated"] = iso_ts()
        if not self.dry:
            atomic_write(BASELINE_FILE, self.baseline)

    def save_ledger(self):
        if not self.dry:
            data = {"trust": self.trust, "alerts": {k: a["ts"] for k, a in self.active_alerts.items()}}
            if data != getattr(self, "_ledger_written", None):
                atomic_write(LEDGER_FILE, data)
                self._ledger_written = data

    # -- event log ---------------------------------------------------------
    def log(self, sev, kind, title, detail="", ts=None, origin=None):
        t = ts if ts is not None else now()
        self.seq += 1
        ev = {"ts": t, "time": iso_ts(t), "sev": sev, "kind": kind, "title": title,
              "detail": (detail or "")[:CMD_CAP], "eid": f"{int(t * 1000)}-{self.seq}"}
        if origin:
            ev["origin"] = origin
        self.events_tail.append(ev)
        if self.dry:
            return
        try:
            if EVENTS_FILE.exists() and EVENTS_FILE.stat().st_size > MAX_EVENT_BYTES:
                if EVENTS_OLD.exists():
                    EVENTS_OLD.unlink()
                EVENTS_FILE.replace(EVENTS_OLD)
            with EVENTS_FILE.open("a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        except Exception:
            pass

    # -- alerts ------------------------------------------------------------
    def alert(self, key, sev, kind, title, detail="", origin=None, reasons=(), data=None):
        a = self.active_alerts.get(key)
        fields = {"sev": sev, "kind": kind, "title": title, "detail": detail, "origin": origin,
                  "reasons": list(reasons), "data": data or {}}
        if a is None:
            known = self.alert_ts.pop(key, None)
            self.active_alerts[key] = {"key": key, "ts": known or now(), **fields}
            if known is None:
                self.log(sev, kind, title, detail, origin=origin)
        else:
            a.update(fields)

    def drop_alert(self, key):
        self.active_alerts.pop(key, None)

    # -- autostart snapshot --------------------------------------------------
    def auto_entry(self, source, name, value, detail="", hidden=False, enabled=True, **extra):
        e = {
            "key": f"{source.lower()}:{name}", "source": source, "name": name, "value": (value or "").strip(),
            "detail": detail or "", "hidden": bool(hidden), "enabled": bool(enabled),
            "category": categorize(f"{name} {value} {detail}"),
        }
        e.update(extra)
        return e

    def collect_autostart(self):
        entries = collect_run_keys() + collect_auto_services()
        data = run_ps_helper()
        had_tasks = any(e["source"] == "Task" for e in self.auto_entries) or any(
            k.startswith("task:") for k in self.base_auto)
        # an empty task list where there were tasks means the query failed, not that all were deleted
        if data is None or (had_tasks and not as_list(data.get("tasks"))):
            entries += [e for e in self.auto_entries if e["source"] in ("Task", "Startup", "WMI")]
            self.ps_ok = False
            return entries
        self.ps_ok = True
        for t in as_list(data.get("tasks")):
            actions = (t.get("actions") or "").strip()
            if not actions:
                continue  # no executable launcher (e.g. empty SoftLanding/COM-only tasks)
            nm = f"{t.get('path', '')}{t.get('name', '')}"
            entries.append(self.auto_entry(
                "Task", nm, actions, detail=f"state={t.get('state', '')}; triggers={t.get('triggers', '')}",
                hidden=bool(t.get("hidden")), enabled=bool(t.get("enabled", True)),
                task_state=str(t.get("state") or ""), user=str(t.get("user") or ""),
                triggers=str(t.get("triggers") or ""),
            ))
        for s in as_list(data.get("startup")):
            nm = str(s.get("name") or "")
            folder = str(s.get("folder") or "")
            val = str(s.get("target") or "").strip() or str(s.get("path") or "")
            entries.append(self.auto_entry("Startup", nm, val, detail=folder, key=startup_key(folder, nm)))
        for w in as_list(data.get("wmi")):
            nm = str(w.get("name") or "")
            if not nm or WMI_IGNORE.match(nm):
                continue
            detail = str(w.get("detail") or "").strip()
            entries.append(self.auto_entry("WMI", f"{w.get('kind', 'wmi')}:{nm}", detail, detail=str(w.get("kind") or "wmi")))
        return entries

    # -- baseline ------------------------------------------------------------
    def approve_entry(self, e, via):
        self.base_auto[e["key"]] = {
            "value": e["value"], "category": e["category"], "source": e["source"],
            "name": e["name"], "approved_at": iso_ts(), "via": via,
        }
        self.revoked.pop(e["key"], None)

    def approve_proc(self, p, via):
        self.base_proc[p["sig"]] = {
            "name": p["name"], "exe": p["exe"], "cmd": p["cmd"], "label": p.get("app") or p["name"],
            "approved_at": iso_ts(), "via": via,
        }
        self.revoked.pop(p["sig"], None)

    def seed(self, entries, procs):
        for e in entries:
            self.approve_entry(e, "first run")
        n = 0
        for p in procs:
            if ((p["dev"] and p["name"].lower() not in SHELL_NAMES) or process_suspicion(p)) and p["sig"] not in self.base_proc:
                self.approve_proc(p, "first run")
                n += 1
        self.baseline["seeded_by"] = "svcwatch"
        self.save_baseline()
        self.new_baseline = False
        self.log("info", "baseline", f"Baseline created: {len(entries)} autostart entries, {n} dev processes", "first run")

    def migrate_sigs(self, procs):
        changed = False
        for p in procs:
            old, new = p["legacy_sig"], p["sig"]
            if old != new and old in self.base_proc and new not in self.base_proc:
                self.base_proc[new] = self.base_proc.pop(old)
                changed = True
        if changed:
            self.save_baseline()

    def migrate_startup_keys(self, entries):
        """Carry old name-only startup:<file> approvals over to the full-path keys."""
        starts = [e for e in entries if e.get("source") == "Startup"]
        old_of = {}
        for e in starts:
            old = "startup:" + str(e.get("name") or "")
            if e["key"] != old and e["key"] not in self.base_auto and old in self.base_auto:
                old_of[e["key"]] = old
        if not old_of:
            return

        def move(old, new):
            self.base_auto[new] = self.base_auto.pop(old)
            if old in self.revoked:
                self.revoked[new] = self.revoked.pop(old)

        changed = False
        for e in starts:
            old = old_of.get(e["key"])
            if old and old in self.base_auto and self.base_auto[old].get("value") == e["value"]:
                move(old, e["key"])
                changed = True
        # a changed shortcut keeps its old approval record under the new key, so it shows as CHANGED
        for e in starts:
            old = old_of.get(e["key"])
            if old and old in self.base_auto and e["key"] not in self.base_auto:
                move(old, e["key"])
                changed = True
        if changed:
            self.save_baseline()

    def apply_command(self, cmd, entries, procs):
        """approve / revoke an explicit list of items. Returns (ok, message).

        Items: {"type": "autostart"|"process", "id": key|sig, "value_hash": optional}.
        Only what the user was shown is changed: an autostart value that differs is refused.
        """
        action = cmd.get("action")
        if action in ("watch", "unwatch"):
            return self.set_watch(cmd)
        via = str(cmd.get("via") or "item")
        by_key = {e["key"]: e for e in entries}
        by_sig = {}
        for p in procs:
            by_sig.setdefault(p["sig"], p)
        done, skipped = [], []
        for item in as_list(cmd.get("items")):
            kind, ident_ = item.get("type"), str(item.get("id"))
            origin = {"type": kind, "id": ident_}
            if action == "delete" and kind == "autostart":
                e = by_key.get(ident_)
                if e is None:
                    skipped.append(f"{ident_}: no longer exists")
                elif item.get("value_hash") != sha1(e["value"]):
                    skipped.append(f"{e['name']}: value changed since you looked; review it again")
                else:
                    ok, msg = remove_entry(e, force=bool(item.get("force")))
                    self.log("info" if ok else "warn", "control", msg, e["value"], origin=origin)
                    if ok:
                        done.append(e["name"])
                        # drop it from this scan too, so it leaves the screen now
                        entries[:] = [x for x in entries if x["key"] != ident_]
                        self.auto_entries_ts = 0.0  # and rescan on the next tick
                    else:
                        skipped.append(msg)
            elif action == "approve" and kind == "autostart":
                e = by_key.get(ident_)
                if e is None:
                    if self.base_auto.pop(ident_, None) is not None:  # previewed as "gone"
                        done.append(ident_)
                        self.log("info", "baseline", f"Removed from baseline (no longer present): {ident_}", origin=origin)
                    else:
                        skipped.append(f"{ident_}: no longer exists")
                elif item.get("value_hash") and item["value_hash"] != sha1(e["value"]):
                    skipped.append(f"{e['name']}: value changed since you looked; review it again")
                else:
                    self.approve_entry(e, via)
                    self.drop_alert("auto:" + ident_)
                    done.append(e["name"])
                    self.log("info", "baseline", f"Approved {e['source']}: {e['name']}", e["value"], origin=origin)
            elif action == "approve" and kind == "process":
                p = by_sig.get(ident_)
                if p is None:
                    skipped.append(f"process {ident_.split('|')[0]}: no longer running")
                else:
                    self.approve_proc(p, via)
                    self.drop_alert("proc:" + ident_)
                    done.append(p.get("app") or p["name"])
                    self.log("info", "baseline", f"Approved process: {p.get('label') or p['name']}", p["cmd"], origin=origin)
            elif action == "revoke" and kind in ("autostart", "process"):
                store = self.base_auto if kind == "autostart" else self.base_proc
                prev = store.pop(ident_, None)
                if prev is None:
                    skipped.append(f"{ident_}: was not approved")
                    continue
                self.revoked[ident_] = iso_ts()
                name = prev.get("label") or prev.get("name") or ident_
                done.append(name)
                self.log("warn", "baseline", f"Revoked {kind}: {name}", prev.get("value") or prev.get("cmd") or "", origin=origin)
            else:
                skipped.append(f"unknown request {action}/{kind}")
        if done:
            self.save_baseline()
            self.last_approval = iso_ts()
        verb = {"approve": "Approved", "revoke": "Revoked", "delete": "Deleted"}.get(action, action)
        msg = f"{verb} {len(done)} item(s)" + (f": {', '.join(done[:4])}" if done else "")
        if skipped:
            msg += " | skipped: " + "; ".join(skipped[:3])
        return bool(done) and not skipped, msg

    def set_watch(self, cmd):
        """Add or remove a watched service in services.json."""
        try:
            items = _read_services()
            if cmd["action"] == "watch":
                new = watch_entry(str(cmd["name"]), cmd["pid"], cmd.get("started"), cmd.get("task"))
                taken, base_id, n = {s.get("id") for s in items}, new["id"], 2
                while new["id"] in taken:
                    new["id"], n = f"{base_id}-{n}", n + 1
                items.append(new)
                name, msg = new["name"], "Now watching"
            else:
                gone = [s for s in items if s.get("id") == cmd.get("sid")]
                if not gone:
                    return False, "that is not being watched"
                items = [s for s in items if s.get("id") != cmd.get("sid")]
                name, msg = gone[0].get("name", cmd.get("sid")), "Stopped watching"
                self.drop_alert("svc:" + str(cmd.get("sid")))
            DATA.mkdir(parents=True, exist_ok=True)
            atomic_write(SERVICES_FILE, items)
        except Exception as e:  # never overwrite a file we could not read
            return False, f"{type(e).__name__}: {e}"
        reload_services()
        self.log("info", "service", f"{msg} {name}")
        return True, f"{msg} {name}"

    def approve_everything(self, entries, procs):
        """Legacy approve.request: accept what is present now; forget autostart entries that are gone.

        Approvals of processes that are merely not running are kept (revoke removes them).
        """
        for e in entries:
            prev = self.base_auto.get(e["key"])
            if prev is None or prev.get("value") != e["value"]:
                self.approve_entry(e, "approve all")
        added = 0
        for p in procs:
            flagged = p.get("flag") in ("suspicious", "new", "new?")
            if ((p["dev"] and p["name"].lower() not in SHELL_NAMES) or flagged) and p["sig"] not in self.base_proc:
                self.approve_proc(p, "approve all")
                added += 1
        cur = {e["key"] for e in entries}
        gone = [k for k in self.base_auto if k not in cur] if self.ps_ok else []
        for k in gone:
            del self.base_auto[k]
        self.save_baseline()
        for k in [k for k in self.active_alerts if k.startswith(("auto:", "proc:"))]:
            self.drop_alert(k)
        self.proc_seen.clear()
        self.last_approval = iso_ts()
        self.log("info", "baseline", f"Baseline approved (all current; +{added} processes, -{len(gone)} gone autostart)")

    # -- evaluation ----------------------------------------------------------
    def evaluate_autostart(self, entries):
        base = self.base_auto
        seen = set()
        for e in entries:
            key = e["key"]
            b = base.get(key)
            if b is not None and b.get("value") == e["value"]:
                e["reasons"] = []
                continue
            sev, msg = autostart_suspicion(e)
            if b is None:
                if e["source"] == "WMI":
                    sev, msg = "high", "WMI event persistence"
                what = "ADDED"
                reasons = ["revoked by you" if key in self.revoked else "not in the approved baseline"]
                detail = e["value"]
                data = {"new": e["value"]}
            else:
                what = "CHANGED"
                reasons = ["value differs from the approved one"]
                detail = f"old: {b.get('value', '')}  ->  new: {e['value']}"
                data = {"old": str(b.get("value", "")), "new": e["value"]}
            if msg:
                reasons.append(msg)
                detail += f"   [{msg}]"
            e["reasons"] = reasons
            al_key = "auto:" + key
            self.alert(al_key, sev or "medium", "autostart", f"{e['source']} {what}: {e['name']}", detail,
                       origin={"type": "autostart", "id": key}, reasons=reasons, data=data)
            seen.add(al_key)
        for k in [k for k in self.active_alerts if k.startswith("auto:") and k not in seen]:
            self.drop_alert(k)
        # removed entries: log, and drop them from the baseline so a later re-add is NEW again
        current = {e["key"] for e in entries}
        pruned = False
        for k, prev in list(self.prev_auto.items()):
            if k not in current:
                was = base.pop(k, None)
                self.revoked.pop(k, None)
                pruned = pruned or was is not None
                self.log("info", "autostart", f"Autostart removed: {prev.get('name') or k}",
                         "baseline entry pruned" if was is not None else "was never approved",
                         origin={"type": "autostart", "id": k})
        if pruned:
            self.save_baseline()
        self.prev_auto = {e["key"]: e for e in entries}

    def process_reasons(self, p):
        """(severity, [reasons]) from the heuristics; also fills p['decoded']."""
        found = process_suspicion(p)
        p["decoded"] = ident.decode_powershell(p["cmd"])
        if not found:
            return None, []
        sev = min((s for s, _ in found), key=lambda s: SEV_ORDER.get(s, 9))
        reasons = [m for _, m in found]
        # opencode's shell runner whose parent exited before we ever saw it inside the tree.
        # The prefix can be imitated, so this lowers the severity and never hides the alert.
        body = p["decoded"]
        if (sev == "high" and len(found) == 1 and body.startswith("trap{exit 1};$env:PSModulePath")
                and self.opencode_running
                and not re.search(r"(?i)downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|\biex\b|invoke-expression|frombase64string|-encodedcommand", body)):
            sev = "low"
            reasons.append("looks like opencode's shell runner with its parent gone (not verified)")
        return sev, reasons

    def evaluate_processes(self, procs):
        seen = set()
        self.opencode_running = any(p["name"].lower() in TRUSTED_ANCESTORS for p in procs)
        for p in procs:
            sig = p["sig"]
            p["reasons"] = []
            p["decoded"] = ""
            if sig in self.base_proc:
                p["flag"] = "ok"
                p["decoded"] = ident.decode_powershell(p["cmd"])
                continue
            al_key = "proc:" + sig
            origin = {"type": "process", "id": sig}
            who = p.get("label") or p["name"]
            sev, reasons = self.process_reasons(p)
            candidate = p["dev"] and p["name"].lower() not in SHELL_NAMES and not p.get("service") and not p.get("trusted")
            revoked = sig in self.revoked
            if reasons:
                p["flag"] = "suspicious"
                p["reasons"] = reasons
                p["susp"] = "; ".join(reasons)
                self.alert(al_key, sev, "process", f"Suspicious process: {who} (pid {p['pid']})",
                           f"{p['susp']} | {p['cmd']}", origin=origin, reasons=reasons)
                seen.add(al_key)
            elif candidate or revoked:
                first = self.proc_seen.setdefault(sig, now())
                if revoked or al_key in self.active_alerts or al_key in self.alert_ts or now() - first >= UNKNOWN_ALIVE:
                    p["flag"] = "new"
                    p["reasons"] = ["approval revoked by you" if revoked else "dev program that was never approved"]
                    self.alert(al_key, "low", "process", f"Unapproved dev process: {who} (pid {p['pid']})",
                               p["cmd"], origin=origin, reasons=p["reasons"])
                    seen.add(al_key)
                else:
                    p["flag"] = "new?"
            else:
                p["flag"] = "ok"
        for k in [k for k in self.active_alerts if k.startswith("proc:") and k not in seen]:
            self.drop_alert(k)
        alive = {p["sig"] for p in procs}
        self.proc_seen = {s: t for s, t in self.proc_seen.items() if s in alive}

    def evaluate_services(self, procs):
        rows = []
        for svc in SERVICES:
            rx = re.compile(svc["pattern"], re.I)
            matches = [p for p in procs if service_matches(svc, p, rx)]
            ports = sorted({pt for p in matches for pt in p["ports"]})
            started = min((p["started"] for p in matches if p["started"]), default=None)
            up = bool(matches)
            status = "up" if up else ("down" if svc.get("critical") else "idle")
            rows.append({
                "id": svc["id"], "name": svc["name"], "status": status, "critical": bool(svc.get("critical")),
                "pids": [p["pid"] for p in matches], "ports": ports,
                "targets": [[p["pid"], p["started"]] for p in matches],
                "uptime": (now() - started) if started else None,
                "origin": svc.get("origin", ""),
                "cmd": (matches[0]["cmd"] if matches else ""),
                "can_start": bool(svc.get("start")), "can_stop": bool(svc.get("stop")),
            })
            akey = "svc:" + svc["id"]
            if svc.get("critical"):
                if not up and not self.new_baseline and (now() - self.start) > STARTUP_GRACE:
                    self.alert(akey, "warn", "service", f"Service DOWN: {svc['name']}", svc.get("origin", ""),
                               origin={"type": "service", "id": svc["id"]}, reasons=["critical service is not running"])
                elif up and akey in self.active_alerts:
                    self.drop_alert(akey)
                    self.log("info", "service", f"Service UP: {svc['name']}", f"pid {matches[0]['pid']}",
                             origin={"type": "service", "id": svc["id"]})
            else:
                self.drop_alert(akey)
        self.service_rows = rows

    # -- requests from the TUI ------------------------------------------------
    def read_requests(self):
        """Returns baseline commands; service control is queued for a worker thread."""
        requests = []
        if self.dry:
            return requests
        paths = sorted(COMMAND_DIR.glob("*.json")) if COMMAND_DIR.is_dir() else []
        if CONTROL_FILE.exists():
            paths.append(CONTROL_FILE)
        for path in paths:
            try:
                raw = path.read_text(encoding="utf-8")
                path.unlink()
                cmd = json.loads(raw)
            except Exception:
                continue
            if not isinstance(cmd, dict):
                continue
            if cmd.get("service"):
                self.control_queue.append(cmd)
            else:
                requests.append(cmd)
        return requests

    def run_controls(self):
        """Start/stop can take many seconds; run them off the tick so state.json stays fresh."""
        while self.control_done:
            res = self.control_done.pop(0)
            self.last_control = res
            svc = SERVICES_BY_ID.get(res["service"]) or {"name": res["service"]}
            is_service = res["service"] in SERVICES_BY_ID
            self.log("info" if res["ok"] else "warn", "control",
                     f"{res['action'].capitalize()} {svc['name']}: {'OK' if res['ok'] else 'FAILED'}", res["msg"],
                     origin={"type": "service", "id": res["service"]} if is_service else None)
        if self.control_queue and not (self.control_thread and self.control_thread.is_alive()):
            ctrl = self.control_queue.pop(0)

            def work():
                act, sid = str(ctrl.get("action", "")), str(ctrl.get("service", ""))
                try:
                    target = ctrl.get("target")
                    ok, msg = run_app(act, target) if target else perform_control(act, sid, ctrl.get("targets"))
                except Exception as e:
                    ok, msg = False, f"{type(e).__name__}: {e}"
                self.control_done.append({"id": ctrl.get("id"), "action": act, "service": sid,
                                          "ok": bool(ok), "msg": msg, "ts": iso_ts(), "at": now()})

            self.control_thread = threading.Thread(target=work, daemon=True)
            self.control_thread.start()

    # -- one tick ------------------------------------------------------------
    def collect(self):
        if not self.auto_entries or (now() - self.auto_entries_ts) >= AUTOSTART_EVERY:
            self.auto_entries = self.collect_autostart()
            self.auto_entries_ts = now()
        return self.auto_entries, collect_processes(exclude_pids={self.self_pid})

    def tick(self):
        t0 = now()
        requests = self.read_requests()
        self.run_controls()
        entries, procs = self.collect()
        if not self.new_baseline:
            self.migrate_startup_keys(entries)
        mark_trusted(procs, self.trust)
        tag_services(procs)
        ident.label_entries(entries)
        ident.correlate(entries, procs)
        ident.label_processes(procs, entries, {s["id"]: s["name"] for s in SERVICES})
        self.migrate_sigs(procs)

        approve_all = (not self.dry) and APPROVE_FILE.exists()
        for p in procs:
            p["flag"] = "ok"
        if self.new_baseline and (self.ps_ok or now() - self.start > 120 or self.dry):
            self.seed(entries, procs)
        if not self.new_baseline:
            if approve_all:
                try:
                    APPROVE_FILE.unlink()
                except OSError:
                    pass
                self.evaluate_processes(procs)
                self.approve_everything(entries, procs)
            for cmd in requests:
                ok, msg = self.apply_command(cmd, entries, procs)
                self.last_command = {"id": cmd.get("id"), "ok": ok, "msg": msg, "ts": iso_ts()}
            self.evaluate_processes(procs)
            self.evaluate_autostart(entries)
        self.evaluate_services(procs)
        self.save_ledger()
        state = self.build_state(entries, procs, t0)
        if not self.dry:
            atomic_write(STATE_FILE, state)
        return state

    def build_state(self, entries, procs, t0):
        by_pid = {p["pid"]: p for p in procs}
        proc_rows = []
        for p in procs:
            interesting_link = any(
                x["confidence"] == "high" and not x["key"].startswith("service:") for x in p.get("links", []))
            if not (p["dev"] or p.get("service") or p.get("flag") != "ok" or interesting_link):
                continue
            proc_rows.append({
                "pid": p["pid"], "ppid": p["ppid"], "name": p["name"], "exe": p["exe"], "cmd": p["cmd"],
                "started": p["started"], "uptime": (now() - p["started"]) if p.get("started") else None,
                "ports": p["ports"], "flag": p.get("flag", "ok"), "service": p.get("service"),
                "dev": p["dev"], "susp": p.get("susp", ""), "sig": p["sig"],
                "approved": p["sig"] in self.base_proc, "approval": self.base_proc.get(p["sig"]),
                "label": p.get("label", p["name"]), "app": p.get("app", p["name"]), "links": p.get("links", []),
                "parents": parent_chain(p, by_pid), "trusted": p["trusted"], "trust_reason": p["trust_reason"],
                "reasons": p.get("reasons", []), "decoded": p.get("decoded", "")[:CMD_CAP],
            })
        proc_rows.sort(key=lambda r: r["pid"] or 0)

        auto_rows = []
        for e in entries:
            b = self.base_auto.get(e["key"])
            st = "ok" if (b and b.get("value") == e["value"]) else ("changed" if b else "new")
            auto_rows.append({
                "key": e["key"], "source": e["source"], "name": e["name"], "value": e["value"],
                "value_hash": sha1(e["value"]), "category": e["category"], "status": st, "hidden": e["hidden"],
                "enabled": e["enabled"], "detail": e.get("detail", ""), "task_state": e.get("task_state", ""),
                "triggers": e.get("triggers", ""), "user": e.get("user", ""), "app": e.get("app", ""),
                "approval": b, "links": e.get("links", []), "reasons": e.get("reasons", []),
                "missing": missing_files(e), "targets": sorted(e.get("targets", ())),
            })
        auto_rows.sort(key=lambda r: (0 if r["status"] != "ok" else 1,
                                      {"dev": 0, "unknown": 1, "other": 2}.get(r["category"], 3),
                                      r["source"], r["name"].lower()))

        alerts = sorted(self.active_alerts.values(), key=lambda a: (SEV_ORDER.get(a["sev"], 9), -a["ts"]))
        groups = ident.incidents(alerts, entries, procs)
        count = collections.Counter(a["sev"] for a in alerts)
        gone = [{"type": "autostart", "id": k, "name": v.get("name", k)}
                for k, v in self.base_auto.items() if k not in {e["key"] for e in entries}]
        approved = [{"type": "autostart", "id": k, "name": v.get("name", k), "what": v.get("value", ""),
                     "at": v.get("approved_at", ""), "via": v.get("via", "v1"), "source": v.get("source", ""),
                     "category": v.get("category", "")} for k, v in self.base_auto.items()]
        approved += [{"type": "process", "id": k, "name": v.get("label") or v.get("name", k),
                      "what": v.get("cmd") or v.get("exe", ""), "at": v.get("approved_at", ""),
                      "via": v.get("via", "v1"), "source": "Process", "category": "dev"}
                     for k, v in self.base_proc.items()]
        return {
            "v": 2, "ts": now(), "time": iso_ts(), "scan_ms": int((now() - t0) * 1000),
            "daemon": {"pid": self.self_pid, "started": self.start, "uptime": now() - self.start},
            "counts": {
                "autostart": len(self.base_auto), "processes": len(self.base_proc),
                "high": count.get("high", 0), "medium": count.get("medium", 0),
                "warn": count.get("warn", 0), "low": count.get("low", 0),
            },
            "services": self.service_rows, "alerts": alerts, "incidents": groups, "processes": proc_rows,
            "autostart": auto_rows, "approved": approved, "gone": gone,
            "events_tail": list(self.events_tail)[-80:],
            "last_approval": self.last_approval, "ps_helper_ok": self.ps_ok,
            "last_control": self.last_control, "last_command": self.last_command,
            "poll": POLL, "unapproved_auto": sum(1 for r in auto_rows if r["status"] != "ok"),
        }


def acquire_lock():
    f = open(LOCK_FILE, "a+b")
    f.seek(0)
    try:
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        f.close()
        return None
    return f


def run_daemon():
    DATA.mkdir(parents=True, exist_ok=True)
    lock = acquire_lock()
    if lock is None:
        return 0
    try:
        w = Watcher(dry=False)
        while True:
            t0 = time.time()
            try:
                w.tick()
            except Exception as e:  # keep the daemon alive on unexpected errors
                try:
                    w.log("warn", "internal", "watcher error", f"{type(e).__name__}: {e}")
                except Exception:
                    pass
            time.sleep(max(0.2, POLL - (time.time() - t0)))
    except KeyboardInterrupt:
        return 0


def run_once():
    w = Watcher(dry=True)
    st = w.tick()
    print(f"ts={st['time']}  scan={st['scan_ms']}ms  ps_helper_ok={st['ps_helper_ok']}")
    print("SERVICES:")
    for r in st["services"]:
        print(f"  {r['status'].upper():4}  {r['name']:<28} pids={r['pids']} ports={r['ports']} up={fmt_uptime(r['uptime'])}")
    print(f"ALERTS ({len(st['alerts'])}):")
    for a in st["alerts"]:
        print(f"  [{a['sev']:<6}] {a['kind']:<9} {a['title']}  {a['detail'][:120]}")
    print(f"AUTOSTART rows={len(st['autostart'])} (pending={st['unapproved_auto']}):")
    for r in st["autostart"]:
        if r["category"] != "other" or r["status"] != "ok":
            print(f"  [{r['status']:<7}] {r['source']:<7} {r['category']:<7} {r['name']}  ::  {r['value'][:100]}")
    print(f"PROCESSES shown={len(st['processes'])}:")
    for r in st["processes"]:
        print(f"  {r['pid']:>6} {r['name']:<24} flag={r['flag']:<10} svc={r.get('service') or '-':<18} ports={r['ports']}  {r['cmd'][:80]}")
    return 0


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        if s and hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("tui", "view"):
        return run_tui()
    cmd = argv[0]
    if cmd == "daemon":
        return run_daemon()
    if cmd == "--once" or cmd == "once":
        return run_once()
    if cmd == "help" or cmd == "--help" or cmd == "-h":
        print("usage: svcwatch [tui|daemon|--once|help]")
        return 0
    print(f"unknown command: {cmd}  (usage: svcwatch [tui|daemon|--once|help])")
    return 2


def _ensure_daemon():
    try:
        flags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        subprocess.Popen(
            [str(Path(sys.executable).with_name("pythonw.exe")), str(Path(__file__).resolve()), "daemon"],
            cwd=str(BASE), creationflags=flags, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True,
        )
    except Exception:
        pass


def run_tui():
    import swtui
    return swtui.run(sys.modules[__name__])


if __name__ == "__main__":
    sys.exit(main())
