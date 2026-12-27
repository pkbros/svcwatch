"""svcwatch identity logic: labels, autostart<->process links, incidents. Pure functions, no I/O."""
from __future__ import annotations

import base64
import ntpath
import re

SCRIPT_EXTS = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd", ".vbs", ".jse", ".wsf", ".hta", ".jar")
# programs that only run something else: never enough on their own to link or group two things
GENERIC_EXES = {
    "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "bun.exe", "deno.exe", "java.exe", "javaw.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "svchost.exe", "msiexec.exe", "uv.exe", "uvx.exe", "npx.exe", "npm.exe",
    "wt.exe", "explorer.exe", "schtasks.exe", "dotnet.exe", "bash.exe", "wsl.exe", "update.exe",
}
GENERIC_STEMS = {"server", "main", "index", "app", "run", "start", "cli", "__main__", "bot", "daemon", "service", "script"}
GENERIC_DIRS = {"src", "bin", "scripts", "dist", "build", "app", "lib", "cli", "current", "local", "programs"}

_TOKEN = re.compile(r'"([^"]*)"|([^\s"]+)')
_PATH_IN_TEXT = re.compile(
    r'[a-z]:[\\/][^"*?<>|;=\r\n]*?\.(?:exe|pyw|py|mjs|cjs|js|ts|ps1|bat|cmd|vbs|jse|wsf|hta|jar)(?=["\s,;\']|$)', re.I)


def norm(path: str) -> str:
    return ntpath.normcase(ntpath.normpath(path.strip().strip('"'))) if path else ""


def base(path: str) -> str:
    return ntpath.basename(path or "").lower()


def stem(path: str) -> str:
    return ntpath.splitext(ntpath.basename(path or ""))[0]


def tokens(cmd: str) -> list[str]:
    return [a or b for a, b in _TOKEN.findall(cmd or "")]


def targets(text: str) -> set[str]:
    """files_in(), normalised for comparing."""
    return {norm(f) for f in files_in(text)}


def files_in(text: str) -> list[str]:
    """Specific files a command line refers to: scripts, and executables that are not generic hosts."""
    found = {}
    candidates = [m.group(0) for m in _PATH_IN_TEXT.finditer(text or "")]
    candidates += [t for t in tokens(text) if re.match(r"(?i)[a-z]:[\\/]", t)]
    for c in candidates:
        c = c.strip().strip('"')
        low = c.lower()
        if low.endswith(SCRIPT_EXTS) or (low.endswith(".exe") and base(c) not in GENERIC_EXES):
            # an unquoted match may start at an earlier interpreter path: keep the last path only
            last = list(re.finditer(r"(?i)\s[a-z]:[\\/]", c))
            if last and re.search(r"(?i)\.exe\s", c):
                c = c[last[-1].start() + 1:]
            found.setdefault(norm(c), c)
    return list(found.values())


_INTERPRETER = re.compile(r"(?i)^(pythonw?[\d.]*|pyw?|node|bun|deno|javaw?|powershell|pwsh|cmd|wscript|cscript|mshta|bash|sh)(\.exe)?$")
_INLINE_CODE = re.compile(r"(?i)(^|\s)(-c|-e|-command|-encodedcommand|-enc)(\s|$)")


def script_run(name: str, cmd: str) -> str:
    """The script file this program is executing, or ''.

    Only an interpreter runs a script: an editor or a shell command that merely names the file does not.
    """
    if not _INTERPRETER.match(name or ""):
        return ""
    files = [(m.start(), m.group(0)) for m in _PATH_IN_TEXT.finditer(cmd or "") if m.group(0).lower().endswith(SCRIPT_EXTS)]
    if not files:
        return ""
    at, path = files[0]
    if _INLINE_CODE.search(cmd[:at]):
        return ""
    # an unquoted match can begin at the interpreter's own path: keep the last one
    later = list(re.finditer(r"(?i)\s[a-z]:[\\/]", path))
    return path[later[-1].start() + 1:] if later and re.search(r"(?i)\.exe\"?\s", path) else path


def script_of(cmd: str) -> str:
    """The script or module a command line runs, or ''."""
    toks = tokens(cmd)
    shell = bool(toks) and base(toks[0]) in {"bash", "bash.exe", "sh.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
    for i, t in enumerate(toks[1:], 1):
        if shell and t.lower() in ("-c", "-command", "-encodedcommand", "-enc"):
            break  # inline code: any file name in it is not "the script"
        if t == "-m" and i + 1 < len(toks):
            return toks[i + 1]
        if t.lower().endswith(SCRIPT_EXTS):
            return t
    return ""


def pretty_dir(path: str) -> str:
    parts = [p for p in ntpath.dirname(path or "").split("\\") if p and not p.endswith(":")]
    for part in reversed(parts):
        if part.lower() not in GENERIC_DIRS and not re.match(r"(?i)python\d*|[0-9a-f]{8,}|v?\d+(\.\d+)+", part):
            return part
    return ""


def app_from_command(name: str, cmd: str) -> str:
    script = script_of(cmd)
    if script:
        s = stem(script) if ("\\" in script or "/" in script or "." in script) else script
        if s.lower() in GENERIC_STEMS:
            return pretty_dir(script.replace("/", "\\")) or s
        return s
    if (name or "").lower() in GENERIC_EXES:
        return ""
    return stem(name)


def entry_leaf(entry: dict) -> str:
    """Short name of an autostart entry (task name / Run value name / service name)."""
    n = str(entry.get("name") or "")
    if entry.get("source") == "WMI":
        return n.split(":", 1)[-1]
    n = n.replace("/", "\\").rstrip("\\").split("\\")[-1]
    return ntpath.splitext(n)[0] if entry.get("source") == "Startup" else n


def correlate(autos: list[dict], procs: list[dict]) -> None:
    """Fill e['links'] and p['links'] with {key|pid, confidence, why}. 'high' = same file is named by both."""
    by_target: dict[str, list[dict]] = {}
    by_exe: dict[str, list[dict]] = {}
    for e in autos:
        e["links"] = []
        e["targets"] = targets(e.get("value", ""))
        for t in e["targets"]:
            by_target.setdefault(t, []).append(e)
            if t.endswith(".exe"):
                by_exe.setdefault(base(t), []).append(e)
    by_pid = {p["pid"]: p for p in procs}

    def link(e, p, confidence, why):
        if any(x["key"] == e["key"] for x in p["links"]):
            return
        p["links"].append({"key": e["key"], "confidence": confidence, "why": why})
        e["links"].append({"pid": p["pid"], "confidence": confidence, "why": why})

    for p in procs:
        p["links"] = []
        script = script_run(p.get("name", ""), p.get("cmd", ""))
        mine = {norm(script)} if script else set()
        exe = norm(p.get("exe", ""))
        if exe and base(exe) not in GENERIC_EXES:
            mine.add(exe)
        p["targets"] = mine
        for t in mine:
            for e in by_target.get(t, []):
                link(e, p, "high", f"both name {ntpath.basename(t)}")
        if not p["links"] and base(exe) not in GENERIC_EXES:
            for e in by_exe.get(base(exe), []):
                link(e, p, "likely", f"same program name {base(exe)}, different path")
    for p in procs:
        if p["links"]:
            continue
        cur = p
        for _ in range(12):
            parent = by_pid.get(cur.get("ppid"))
            if not parent or (parent.get("started") or 0) > (cur.get("started") or 0) + 1:
                break
            direct = [x for x in parent.get("links", []) if x["confidence"] == "high"]
            if direct:
                for x in direct:
                    e = next(a for a in autos if a["key"] == x["key"])
                    link(e, p, "likely", f"started by {parent['name']} (pid {parent['pid']})")
                break
            cur = parent


def label_processes(procs: list[dict], autos: list[dict], service_names: dict[str, str]) -> None:
    by_key = {e["key"]: e for e in autos}
    for p in procs:
        app = ""
        if p.get("service"):
            app = service_names.get(p["service"], p["service"])
        if not app:
            # only an entry that names the same file may name the process
            high = [by_key[x["key"]] for x in p.get("links", []) if x["confidence"] == "high" and x["key"] in by_key]
            high = [e for e in high if e.get("source") != "Service"] or high
            if high:
                app = entry_leaf(sorted(high, key=lambda e: e.get("source") != "Task")[0])
        p["app"] = app or app_from_command(p.get("name", ""), p.get("cmd", "")) or stem(p.get("name", ""))
        script = script_of(p.get("cmd", ""))
        p["script"] = script
        extra = f" (script: {ntpath.basename(script)})" if script else ""
        name = p.get("name", "")
        p["label"] = name if p["app"] == stem(name) and not script else f"{name} — {p['app']}{extra}"


def label_entries(autos: list[dict]) -> None:
    for e in autos:
        e["app"] = entry_leaf(e)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def incidents(alerts: list[dict], autos: list[dict], procs: list[dict]) -> list[dict]:
    """Group alerts that are about one app: they share a specific target file or a linked entry."""
    by_key = {e["key"]: e for e in autos}
    by_sig: dict[str, list[dict]] = {}
    for p in procs:
        by_sig.setdefault(p["sig"], []).append(p)
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen: dict[str, int] = {}
    info = []
    for i, a in enumerate(alerts):
        kind, ident = a["origin"]["type"], a["origin"]["id"]
        marks, names = set(), []
        if kind == "autostart" and ident in by_key:
            e = by_key[ident]
            marks |= {"f:" + t for t in e.get("targets", ())}
            marks.add("k:" + ident)
            # same short name (task "X" + Run value "X") counts, but not for Windows services
            if e.get("source") in ("Task", "Run", "Startup") and len(_slug(entry_leaf(e))) > 3:
                marks.add("n:" + _slug(entry_leaf(e)))
            names.append((0 if e.get("source") == "Task" else 1, entry_leaf(e)))
        elif kind == "process":
            for p in by_sig.get(ident, []):
                marks |= {"f:" + t for t in p.get("targets", ())}
                marks |= {"k:" + x["key"] for x in p.get("links", []) if x["confidence"] == "high"}
                names.append((2, p.get("app") or p["name"]))
        else:
            names.append((3, a["title"]))
        for m in marks:
            if m in seen:
                parent[find(i)] = find(seen[m])
            else:
                seen[m] = i
        info.append(names)
    groups: dict[int, list[int]] = {}
    for i in range(len(alerts)):
        groups.setdefault(find(i), []).append(i)
    out = []
    order = {"high": 0, "medium": 1, "warn": 2, "low": 3, "info": 4}
    for members in groups.values():
        names = sorted(n for i in members for n in info[i])
        app = names[0][1] if names else alerts[members[0]]["title"]
        iid = "inc:" + (_slug(app) or str(members[0])) + ":" + min(alerts[i]["key"] for i in members)[-12:]
        for i in members:
            alerts[i]["incident_id"] = iid
            alerts[i]["app"] = app
        out.append({
            "id": iid, "app": app, "keys": [alerts[i]["key"] for i in members],
            "sev": min((alerts[i]["sev"] for i in members), key=lambda s: order.get(s, 9)),
            "ts": min(alerts[i]["ts"] for i in members),
        })
    out.sort(key=lambda g: (order.get(g["sev"], 9), -g["ts"]))
    return out


def decode_powershell(cmd: str) -> str:
    """Decoded text of a -EncodedCommand argument, or ''."""
    m = re.search(r"(?i)powershell[^\n]*?\s-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})", cmd or "")
    if not m:
        return ""
    blob = m.group(1)
    blob = blob[: len(blob) - len(blob) % 4]
    try:
        return base64.b64decode(blob).decode("utf-16-le", "replace")
    except Exception:
        return ""


def group_apps(st: dict) -> list[dict]:
    """One record per app from a state snapshot: its processes, startup entries, alerts and service.

    Merged on: a configured service, a 'high' link, a shared target file, or the same Task/Run name.
    'likely' links never merge. Two configured services are never merged.
    """
    parent: dict[str, str] = {}
    service: dict[str, str] = {}

    def find(n):
        parent.setdefault(n, n)
        while parent[n] != n:
            parent[n] = parent[parent[n]]
            n = parent[n]
        return n

    def union(a, b):
        a, b = find(a), find(b)
        if a == b or (service.get(a) and service.get(b) and service[a] != service[b]):
            return
        parent[a] = b
        if service.get(a):
            service[b] = service[a]

    services = {s["id"]: s for s in st.get("services", [])}
    entries = {e["key"]: e for e in st.get("autostart", [])}
    procs = {p["pid"]: p for p in st.get("processes", [])}
    for sid in services:
        service[find("s:" + sid)] = sid
    seen: dict[str, str] = {}

    def mark(m, node):
        if m in seen:
            union(node, seen[m])
        else:
            seen[m] = node

    for key, e in entries.items():
        node = "e:" + key
        find(node)
        if e.get("source") in ("Task", "Run", "Startup"):
            for t in e.get("targets", []):
                mark("f:" + t, node)
            leaf = _slug(entry_leaf(e))
            if len(leaf) > 3:
                mark("n:" + leaf, node)
    for pid, p in procs.items():
        node = f"p:{pid}"
        find(node)
        if p.get("service") in services:
            union(node, "s:" + p["service"])
        for x in p.get("links", []):
            if x["confidence"] == "high" and x["key"] in entries:
                union(node, "e:" + x["key"])
        script = script_run(p.get("name", ""), p.get("cmd", ""))
        if script:
            mark("f:" + norm(script), node)
        else:
            mark("x:" + p.get("sig", node), node)
            if p.get("flag") not in (None, "ok") and not p.get("links"):
                mark("flagged:" + p.get("name", "").lower(), node)
    # "Launched by: Run key: Docker Desktop" ties an idle service to its entry, if only one claims it
    claims: dict[str, list[str]] = {}
    for sid, s in services.items():
        m = re.match(r"(?:Task|Run key): (.+)$", s.get("origin", ""))
        if m:
            claims.setdefault(_slug(m.group(1)), []).append(sid)
    for leaf, sids in claims.items():
        if len(sids) == 1 and "n:" + leaf in seen:
            union(seen["n:" + leaf], "s:" + sids[0])

    groups: dict[str, dict] = {}

    def group(node):
        return groups.setdefault(find(node), {"service": None, "entries": [], "procs": [], "alerts": []})

    for sid, s in services.items():
        group("s:" + sid)["service"] = s
    for key, e in entries.items():
        group("e:" + key)["entries"].append(e)
    for pid, p in procs.items():
        group(f"p:{pid}")["procs"].append(p)
    by_sig = {}
    for p in procs.values():
        by_sig.setdefault(p.get("sig"), p["pid"])
    for a in st.get("alerts", []):
        kind, ident = a["origin"]["type"], a["origin"]["id"]
        if kind == "autostart" and ident in entries:
            group("e:" + ident)["alerts"].append(a)
        elif kind == "process" and ident in by_sig:
            group(f"p:{by_sig[ident]}")["alerts"].append(a)
        elif kind == "service" and ident in services:
            group("s:" + ident)["alerts"].append(a)
    out = []
    order = {"Task": 0, "Run": 1, "Startup": 2, "Service": 3, "WMI": 4}
    for g in groups.values():
        g["entries"].sort(key=lambda e: (order.get(e["source"], 9), e["key"]))
        g["procs"].sort(key=lambda p: p["pid"])
        if g["service"]:
            g["id"], g["name"] = "svc:" + g["service"]["id"], g["service"]["name"]
        elif g["entries"]:
            g["id"], g["name"] = min(e["key"] for e in g["entries"]), entry_leaf(g["entries"][0])
        elif g["procs"]:
            p = g["procs"][0]
            script = script_run(p.get("name", ""), p.get("cmd", ""))
            g["id"] = "p:" + (norm(script) if script else p.get("sig", str(p["pid"])))
            g["name"] = p.get("app") or p["name"]
        else:
            continue
        out.append(g)
    return out
