"""svcwatch terminal UI: one row per app, a plain-English panel, and a box before anything happens.

Reads state.json and writes request files. It never edits the baseline or runs collectors.
"""
from __future__ import annotations

import msvcrt
import os
import subprocess
import textwrap
import time

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

import swhome
import swidentity as ident

STALE_AFTER = 12.0
SELECT = "on #0b4f6c"
KEY = "bold cyan"
SOURCE_WORD = {"Task": "Scheduled task", "Run": "Login entry (Run key)", "Startup": "Startup folder shortcut",
               "Service": "Windows service", "WMI": "Hidden WMI trigger"}
DELETABLE = ("Task", "Run", "Startup")
SEV_ORDER = {"high": 0, "medium": 1, "warn": 2, "low": 3}


def clean(s):
    return " ".join(str(s).split())


def when_word(e):
    if e["source"] == "Service":
        return "when the PC starts"
    if e["source"] == "WMI":
        return "when its trigger fires"
    if e["source"] != "Task":
        return "when you log in"
    triggers = e.get("triggers", "")
    words = [w for key, w in (("Logon", "when you log in"), ("Boot", "when the PC starts")) if key in triggers]
    if any(k in triggers for k in ("Time", "Daily", "Weekly", "Monthly", "Idle", "Event", "Registration")):
        words.append("on a schedule")
    return " and ".join(words) or "only when something runs it"


def plain_reasons(g):
    """Why this app is in 'Needs a look', in everyday words."""
    out = []
    for a in g["alerts"]:
        text = " ".join(a.get("reasons", [])).lower()
        if a["sev"] == "high":
            out.append("Suspicious: " + "; ".join(a.get("reasons", [])) + ". Check it.")
        elif a["kind"] == "service":
            out.append("An important service is not running.")
        elif "revoked" in text:
            out.append("You took back your OK.")
        elif a["kind"] == "autostart" and "CHANGED" in a["title"]:
            out.append("Its startup entry changed since you OK'd it.")
        elif a["kind"] == "autostart":
            out.append("New: it set itself to start automatically.")
        else:
            out.append("A new program you have not OK'd.")
    if any(e.get("missing") for e in g["entries"]):
        out.append("Broken: the file it starts no longer exists.")
    return list(dict.fromkeys(out))


class App:
    def __init__(self, sw, console):
        self.sw = sw
        self.console = console
        self.view = "apps"          # apps | pane | details | history | help
        self.sel, self.pos, self.top = None, 0, 0
        self.hsel, self.htop = 0, 0
        self.scroll = 0
        self.query, self.typing = "", False
        self.show_all = False
        self.box = None             # {title, lines, commands | choices, watch}
        self.pending = {}           # request id -> {verb, name, id, pids, sent}
        self.result = None          # (text, style)
        self.st, self.events, self.groups = None, [], []
        self.quit = False
        self.folded = {}            # app id -> True/False once the user has pressed Space
        self.clock = time.time

    # -- data ---------------------------------------------------------------
    def set_data(self, st, events):
        self.events = events
        if st is self.st:
            return
        self.st = st
        if not st or st.get("v") != 2:
            self.groups = []
            return
        self.groups = ident.group_apps(st)
        for key in ("last_command", "last_control"):
            res = st.get(key) or {}
            req = self.pending.pop(res.get("id"), None)
            if req:
                self.finish(req, res)

    def finish(self, req, res):
        still = [p for p in self.st.get("processes", []) if p["pid"] in req["pids"]]
        if res.get("ok") and req["verb"] in ("Stop", "Remove") and still:
            self.result = (f"✕ {req['name']} is still running (pid {still[0]['pid']})", "bold red")
        elif res.get("ok"):
            done = {"Stop": "Stopped", "Start": "Started", "Restart": "Restarted", "Delete": "Removed the startup entry for",
                    "Remove": "Removed", "OK": "Marked as normal:", "Flag": "Flagged again:",
                    "Watch": "Now watching", "Unwatch": "Stopped watching"}[req["verb"]]
            kept = f"  ·  files still in {req['folder']}" if req.get("folder") else ""
            self.result = (f"✓ {time.strftime('%H:%M')} {done} {req['name']}{kept}", "bold green")
        else:
            self.result = (f"✕ {req['verb']} {req['name']} failed: {clean(res.get('msg', ''))}", "bold red")

    def apps(self):
        """(section, group) rows in display order."""
        q = self.query.lower()
        rows = []
        for g in self.groups:
            look = bool(plain_reasons(g))
            relevant = (look or g["service"] or any(e["category"] == "dev" and e["source"] != "Service" for e in g["entries"])
                        or any(p.get("dev") and ident.script_of(p.get("cmd", "")) for p in g["procs"]))
            if q:
                hay = " ".join([g["name"]] + [e["name"] + " " + e["value"] for e in g["entries"]]
                               + [p.get("cmd", "") for p in g["procs"]] + plain_reasons(g)).lower()
                if q not in hay:
                    continue
            elif not (relevant or self.show_all):
                continue
            worst = min((SEV_ORDER.get(a["sev"], 9) for a in g["alerts"]), default=9)
            rows.append((2 if self.is_self(g) and not look else 0 if look else 1, worst, not g["procs"], g["name"].lower(), g))
        rows.sort(key=lambda r: r[:4])
        names = {0: "Needs a look", 1: "Everything else", 2: "This app"}
        return [(names[r[0]], r[4]) for r in rows]

    @staticmethod
    def parts(g):
        """The things inside an app, each as a small app record of its own."""
        out = []
        for e in g["entries"]:
            out.append(dict(g, id=g["id"] + "|" + e["key"], parent=g, kind="entry", entry=e, entries=[e],
                            procs=[], service=None, alerts=[a for a in g["alerts"] if a["origin"]["id"] == e["key"]]))
        for p in g["procs"]:
            out.append(dict(g, id=f"{g['id']}|{p['pid']}", parent=g, kind="proc", proc=p, entries=[], procs=[p],
                            service=None, alerts=[a for a in g["alerts"] if a["origin"]["id"] == p["sig"]]))
        return out

    def is_open(self, g):
        """Apps that start in more than one way are shown opened up."""
        return self.folded.get(g["id"], len(g["entries"]) > 1)

    def lines(self, apps=None):
        """Selectable rows: every app, followed by its parts when opened."""
        out = []
        for section, g in self.apps() if apps is None else apps:
            out.append((section, g))
            if self.is_open(g):
                parts = self.parts(g)
                for n, part in enumerate(parts):
                    part["last"] = n == len(parts) - 1
                    out.append((section, part))
        return out

    def current(self, rows=None):
        rows = self.lines() if rows is None else rows
        if not rows:
            return None
        for i, (_, g) in enumerate(rows):
            if g["id"] == self.sel:
                self.pos = i
                return g
        self.pos = max(0, min(self.pos, len(rows) - 1))
        self.sel = rows[self.pos][1]["id"]
        return rows[self.pos][1]

    # -- what a row looks like -------------------------------------------------
    def now_cell(self, g):
        if g.get("kind") == "entry":
            return Text("")
        busy = next((r for r in self.pending.values() if r["id"] == g["id"]), None)
        if busy:
            return Text("… working", style="bold yellow")
        if g["procs"] or (g["service"] and g["service"]["status"] == "up") or self.is_self(g):
            return Text("● running", style="green")
        if g["service"] and g["service"]["status"] == "down":
            return Text("✕ down", style="bold red")
        if self.starts_services(g):
            return Text("  starter", style="grey54")
        if g["entries"] and all(e["source"] == "Service" for e in g["entries"]):
            return Text("  service", style="grey54")
        return Text("○ stopped", style="grey54")

    def starts_services(self, g):
        """Names of the expected services this app's startup entry launches."""
        names = {ident.entry_leaf(e) for e in g["entries"]}
        return [s["name"] for s in (self.st or {}).get("services", [])
                if not g["service"] and any(s.get("origin", "").startswith(f"{kind}: {n}")
                                            for n in names for kind in ("Task", "Run key"))]

    @staticmethod
    def login_cell(g):
        entries = g["entries"]
        origin = (g["service"] or {}).get("origin", "")
        if not entries and origin.startswith(("Task:", "Run key:")):
            return Text("yes")
        if not entries and origin.startswith("child of"):
            return Text("with parent", style="grey54")
        if any(e.get("missing") for e in entries):
            return Text("broken", style="bold red")
        if not entries:
            return Text("-", style="grey54")
        on = [e for e in entries if e.get("enabled", True)]
        if not on:
            return Text("turned off", style="grey54")
        return Text(f"yes, {len(on)} ways" if len(on) > 1 else "yes")

    def name_cell(self, g):
        if self.is_self(g) and not plain_reasons(g):
            return Text.assemble(("◆ ", "bold yellow"), ("svcwatch", "bold bright_cyan"))
        if not plain_reasons(g):
            return Text(g["name"])
        high = any(a["sev"] == "high" for a in g["alerts"])
        return Text.assemble(("! ", "bold red" if high else "bold yellow"), (g["name"], "bold"))

    # -- what can be done ---------------------------------------------------------
    @staticmethod
    def unapproved(g):
        items = [{"type": "autostart", "id": e["key"], "value_hash": e["value_hash"]} for e in g["entries"] if e["status"] != "ok"]
        items += [{"type": "process", "id": s} for s in dict.fromkeys(p["sig"] for p in g["procs"] if p.get("flag") not in (None, "ok"))]
        return items

    @staticmethod
    def approved(g):
        items = [{"type": "autostart", "id": e["key"]} for e in g["entries"] if e.get("approval")]
        items += [{"type": "process", "id": s} for s in dict.fromkeys(p["sig"] for p in g["procs"] if p.get("approved"))]
        return items

    def is_self(self, g):
        return any(self.sw.is_own_entry(e["value"]) for e in g["entries"])

    @staticmethod
    def task_of(g):
        return next((e["name"] for e in g["entries"] if e["source"] == "Task"), None)

    @staticmethod
    def launch_of(g):
        return next(({"key": e["key"]} for e in g["entries"] if e["source"] in ("Run", "Startup") and e["status"] == "ok"), None)

    def actions(self, g):
        """[(key, description)] that are valid for this app right now."""
        out = []
        s = g["service"]
        part = g.get("kind")
        if self.is_self(g):
            out.append(("i", "Open the home screen"))
        elif s:
            if s["status"] == "up" and s["can_stop"]:
                out.append(("x", "Stop it now"))
                if s["can_start"]:
                    out.append(("r", "Restart it"))
            elif s["status"] != "up" and s["can_start"]:
                out.append(("s", "Start it"))
        elif g["procs"]:
            out.append(("x", "Stop it now" + (" (it returns at next login)" if g["entries"] else "")))
            if self.task_of(g) or self.launch_of(g):
                out.append(("r", "Restart it"))
        elif (self.task_of(g) or self.launch_of(g)) and not (part and g["parent"]["procs"]):
            out.append(("s", "Start it now"))
        deletable = [e for e in g["entries"] if e["source"] in DELETABLE]
        if deletable and self.is_self(g):
            out.append(("d", "Developers: remove one of its startup entries"))
            if not part:
                out.append(("D", "Developers: uninstall from startup"))
        elif deletable:
            out.append(("d", "Remove one startup entry" if len(deletable) > 1 else "Remove its startup entry"))
            if not part:
                out.append(("D", "Remove completely: stop + all entries (files stay)"))
        if not part and s:
            out.append(("w", "Stop watching: no warning if it stops"))
        elif not part and g["procs"] and not self.is_self(g):
            out.append(("w", "Watch it: warn me if this stops"))
        if self.unapproved(g):
            out.append(("a", "This is normal, stop flagging it"))
        elif self.approved(g):
            out.append(("u", "Undo 'normal': flag it again"))
        return out

    @staticmethod
    def files_of(g):
        """The app's own files (not Python, PowerShell and the like), in their real spelling."""
        found = {}
        for text in [e["value"] for e in g["entries"]] + [p.get("cmd", "") for p in g["procs"]]:
            for f in ident.files_in(text):
                found.setdefault(ident.norm(f), f)
        if not found:
            for p in g["procs"]:
                if p.get("exe") and ident.base(p["exe"]) not in ident.GENERIC_EXES:
                    found.setdefault(ident.norm(p["exe"]), p["exe"])
        return list(found.values())

    def open_folder(self):
        """Show the app's file in Explorer. Selects it only; nothing is run or deleted."""
        g = self.current()
        files = self.files_of(g) if g else []
        if not files:
            self.result = ("No file location is known for this row", "yellow")
            return
        path = os.path.normpath(files[0])
        if os.path.exists(path):
            command, shown = f'explorer /select,"{path}"', path
        else:
            shown = os.path.dirname(path)
            while shown and not os.path.isdir(shown) and os.path.dirname(shown) != shown:
                shown = os.path.dirname(shown)
            command = f'explorer "{shown}"'
        try:
            subprocess.Popen(command)
            self.result = (f"Opened {shown}" + ("" if os.path.exists(path) else " (the file itself is gone)"), "cyan")
        except OSError as e:
            self.result = (f"✕ Could not open Explorer: {e}", "bold red")

    def file_lines(self, g, w):
        files = self.files_of(g)
        if not files:
            return []
        out = [Text(""), Text("WHERE ITS FILES ARE", style="bold")]
        for f in files[:3]:
            out += self.wrap(f, w, "white")
        out += self.wrap("Open that folder", w, "", 4, ("f", KEY))
        return out

    def ask(self, g, key):
        """Open the confirmation box for an action, freezing exactly what it will act on."""
        if key not in [k for k, _ in self.actions(g)]:
            self.result = (f"{g['name']}: '{key}' is not available for this one", "yellow")
            return
        name, s = g["name"], g["service"]
        pids = [p["pid"] for p in g["procs"]]
        stop_spec = [[p["pid"], p["started"]] for p in g["procs"]]
        watch = {"name": name, "id": g["id"], "pids": pids}
        entries = [e for e in g["entries"] if e["source"] in DELETABLE]

        def delete(es):
            return {"action": "delete", "items": [{"type": "autostart", "id": e["key"], "value_hash": e["value_hash"],
                                                   "force": self.sw.is_own_entry(e["value"])} for e in es]}

        def control(action):
            if s:
                cmd = {"action": action, "service": s["id"]}
                if action in ("stop", "restart") and s.get("targets"):
                    cmd["targets"] = s["targets"]
                return cmd
            return {"action": action, "service": name, "target": {
                "task": None if action == "stop" else self.task_of(g),
                "launch": None if action == "stop" else self.launch_of(g),
                "pids": [] if action == "start" else stop_spec}}

        files = self.files_of(g)

        def show(title, lines, commands, verb):
            if verb in ("Delete", "Remove") and files:
                lines = lines + ["", "Files stay here (f opens the folder):"] + files[:3]
                watch["folder"] = os.path.dirname(files[0])
            self.box = {"title": title, "lines": lines, "commands": commands, "watch": dict(watch, verb=verb)}
            self.scroll = 0

        if key in ("d", "D") and self.is_self(g):
            chosen = entries if key == "D" or len(entries) == 1 else None
            if chosen is None:
                self.box = {"title": "Remove which part of svcwatch?", "lines": [], "watch": dict(watch, verb="Delete", pids=[]),
                            "choices": [(e["name"], delete([e])) for e in entries]}
                return
            self.box = self.guard_box([f"Scheduled task: {e['name']}" for e in chosen], delete(chosen), dict(watch, verb="Delete", pids=[]))
            self.scroll = 0
            return
        if key == "w":
            if s:
                show(f"Stop watching {name}?", ["It keeps running. You just won't be warned if it stops."],
                     [{"action": "unwatch", "sid": s["id"]}], "Unwatch")
            else:
                inside = set(pids)
                root = next((p for p in g["procs"] if p.get("ppid") not in inside), g["procs"][0])
                show(f"Watch {name}?", ["You will be warned if it stops, and can start it again from here."],
                     [{"action": "watch", "name": name, "pid": root["pid"], "started": root["started"], "task": self.task_of(g)}], "Watch")
            self.box["watch"]["pids"] = []
            return
        if key == "s":
            self.box = {"watch": dict(watch, verb="Start", pids=[]), "commands": [control("start")]}
            self.confirm()
        elif key == "x":
            show(f"Stop {name}?", ["It closes now." + (" It will start again at next login." if g["entries"] else "")], [control("stop")], "Stop")
        elif key == "r":
            show(f"Restart {name}?", ["It closes and starts again."], [control("restart")], "Restart")
        elif key == "d" and len(entries) > 1:
            self.box = {"title": "Remove which startup entry?", "lines": [], "watch": dict(watch, verb="Delete", pids=[]),
                        "choices": [(f"{SOURCE_WORD[e['source']]}: {e['name']}", delete([e])) for e in entries[:9]]}
        elif key == "d":
            show(f"Remove the startup entry for {name}?",
                 [f"{SOURCE_WORD[entries[0]['source']]} will be deleted. A copy is saved. Its files stay."], [delete(entries)], "Delete")
            self.box["watch"]["pids"] = []
        elif key == "D":
            lines = [f"STOP    {p['name']} (pid {p['pid']})" for p in g["procs"]]
            lines += [f"DELETE  {SOURCE_WORD[e['source']]}: {e['value']}" for e in entries]
            lines.append("KEEP    the program's files and scripts")
            commands = ([control("stop")] if pids else []) + [delete(entries)]
            show(f"Remove {name} completely?", lines, commands, "Remove")
        elif key == "a":
            show(f"Mark {name} as normal?", ["svcwatch will stop flagging it."],
                 [{"action": "approve", "items": self.unapproved(g), "via": "item"}], "OK")
            self.box["watch"]["pids"] = []
        elif key == "u":
            show(f"Flag {name} again?", ["It goes back to 'Needs a look'. Nothing is stopped or deleted."],
                 [{"action": "revoke", "items": self.approved(g)}], "Flag")
            self.box["watch"]["pids"] = []

    @staticmethod
    def guard_box(what, command, watch):
        """Removing svcwatch itself: a typed word, so it cannot happen by a stray key."""
        lines = ["This is svcwatch itself. After removing it, nothing warns you about new startup programs.", ""]
        lines += what + ["", "It keeps running until you sign out. To put it back, run install.ps1."]
        return {"title": "Remove svcwatch from startup?", "lines": lines, "commands": [command], "watch": watch,
                "word": "remove", "typed": ""}

    def ask_all(self):
        items, lines = [], []
        for g in self.groups:
            new = self.unapproved(g)
            if new:
                items += new
                lines.append(f"OK      {g['name']}  ({len(new)} item(s))")
        for gone in self.st.get("gone", []):
            items.append({"type": "autostart", "id": gone["id"]})
            lines.append(f"FORGET  {gone['name']} (no longer on this PC)")
        if not items:
            self.result = ("Nothing to approve", "yellow")
            return
        self.scroll = 0
        self.box = {"title": "Mark EVERYTHING below as normal?", "lines": lines,
                    "commands": [{"action": "approve", "items": items, "via": "approve all"}],
                    "watch": {"verb": "OK", "name": "everything listed", "id": None, "pids": []}}

    def confirm(self):
        watch, commands = self.box["watch"], self.box["commands"]
        self.box = None
        self.result = (f"… {watch['verb']} {watch['name']}", "bold yellow")
        for n, command in enumerate(commands):
            rid = f"{time.time():.4f}-{os.getpid()}-{n}"
            payload = dict(command, id=rid)
            try:
                if payload.get("service"):
                    target = self.sw.CONTROL_FILE
                else:
                    self.sw.COMMAND_DIR.mkdir(parents=True, exist_ok=True)
                    target = self.sw.COMMAND_DIR / f"{rid}.json"
                self.sw.atomic_write(target, payload)
            except Exception as e:
                self.result = (f"✕ Could not send the request: {e}", "bold red")
                return
            self.pending[rid] = dict(watch, sent=time.time())

    # -- keys -------------------------------------------------------------------------
    def outdated(self):
        return self.st is not None and self.st.get("v") != 2

    def key(self, k):
        if self.outdated():
            self.quit = k in ("q", "esc")
            return
        if self.typing:
            if k in ("enter", "up", "down"):
                self.typing = False
            elif k == "esc":
                self.typing, self.query = False, ""
            elif k == "backspace":
                self.query = self.query[:-1]
            elif len(k) == 1 and k.isprintable():
                self.query += k
            return
        step = {"up": -1, "k": -1, "down": 1, "j": 1, "pgup": -10, "pgdn": 10, "home": -100000, "end": 100000}.get(k)
        if k == "f" and self.view in ("apps", "pane", "details"):
            self.open_folder()
            return
        if self.box:
            if step:
                self.scroll = max(0, self.scroll + step)
            elif "choices" in self.box:
                if k.isdigit() and 1 <= int(k) <= len(self.box["choices"]):
                    text, command = self.box["choices"][int(k) - 1]
                    if any(i.get("force") for i in command["items"]):
                        self.box = self.guard_box([f"Scheduled task: {text}"], command, self.box["watch"])
                        return
                    self.box = {"title": "Remove this startup entry?", "lines": [text, "A copy is saved. Files stay."],
                                "commands": [command], "watch": self.box["watch"]}
                elif k in ("esc", "n", "q"):
                    self.box = None
            elif "word" in self.box:
                if k == "esc":
                    self.box = None
                    self.result = ("Cancelled, nothing changed", "grey62")
                elif k == "backspace":
                    self.box["typed"] = self.box["typed"][:-1]
                elif k == "enter":
                    if self.box["typed"].lower() == self.box["word"]:
                        self.confirm()
                    else:
                        self.box["typed"] = ""   # wrong word: start over
                elif len(k) == 1 and k.isprintable() and len(self.box["typed"]) < 12:
                    self.box["typed"] += k
            elif k == "y":
                self.confirm()
            elif k in ("esc", "n", "q"):
                self.box = None
                self.result = ("Cancelled, nothing changed", "grey62")
            return
        if step:
            if self.view == "history":
                self.hsel = max(0, min(len(self.events) - 1, self.hsel + step))
            elif self.view in ("details", "help"):
                self.scroll = max(0, self.scroll + step)
            else:
                rows = self.lines()
                if rows:
                    self.current(rows)
                    self.pos = max(0, min(len(rows) - 1, self.pos + step))
                    self.sel = rows[self.pos][1]["id"]
            return
        if self.view == "home":
            if k == "q":
                self.quit = True
            else:
                self.view, self.scroll = ("help" if k in ("h", "?", "f1") else "apps"), 0
            return
        if k == "i":
            self.view = "home"
        elif k == " " and self.view == "apps":
            g = self.current()
            if g:
                app = g.get("parent", g)
                self.folded[app["id"]] = not self.is_open(app)
                self.sel = app["id"]
        elif k == "q":
            self.quit = True
        elif k in ("h", "?", "f1"):
            self.view, self.scroll = ("apps" if self.view == "help" else "help"), 0
        elif k == "esc":
            if self.view != "apps":
                self.view = "apps"
            else:
                self.query = ""
        elif k == "tab":
            self.view = "apps" if self.view == "history" else "history"
        elif k == "/":
            self.view, self.typing, self.query = "apps", True, ""
        elif k == "g":
            self.show_all = not self.show_all
        elif k == "enter":
            narrow = self.console.size.width < 90
            self.scroll = 0
            if self.view == "apps" and self.current():
                self.view = "pane" if narrow else "details"
            elif self.view == "pane":
                self.view = "details"
        elif k == "A" and self.st:
            self.ask_all()
        elif k in ("s", "x", "r", "d", "D", "a", "u", "w") and self.view in ("apps", "pane", "details"):
            g = self.current()
            if g:
                self.ask(g, k)

    # -- drawing ----------------------------------------------------------------------
    @staticmethod
    def wrap(text, width, style="", indent=0, head=None):
        """Wrapped Text lines; head=(label, style) sits in the indent of the first line."""
        lines = textwrap.wrap(str(text), max(10, width - indent), break_long_words=True, break_on_hyphens=False) or [""]
        out = []
        for n, line in enumerate(lines):
            t = Text(no_wrap=True, overflow="ellipsis")
            if indent:
                label, label_style = head if head and n == 0 else ("", "")
                t.append(f"{label:<{indent}}"[:indent], style=label_style)
            t.append(line, style=style)
            out.append(t)
        return out

    def panel(self, title, lines, width, height, color="grey37", scroll=None):
        room = height - 2
        if scroll is not None:
            self.scroll = max(0, min(scroll, len(lines) - room))
            if len(lines) > room:
                title += f"  (↑↓ {self.scroll + 1}-{self.scroll + room} of {len(lines)})"
            lines = lines[self.scroll:]
        return Panel(Group(*lines[:room]), title=Text(f" {title} ", style="bold"), title_align="left",
                     border_style=color, box=box.ROUNDED, width=width, height=height, padding=(0, 1))

    def list_panel(self, rows, width, height):
        items, selected, last = [], 0, None
        for section, g in self.lines(rows):
            if section != last:
                items.append((section, None))
                last = section
            if g["id"] == self.sel:
                selected = len(items)
            items.append((None, g))
        room = max(1, height - 3)
        self.top = max(0, min(max(min(self.top, selected - 1), selected - room + 1), len(items) - room))
        table = Table(box=None, padding=(0, 1), pad_edge=False, header_style="bold grey62")
        login = width >= 40
        name_w = max(10, width - 4 - 9 - (11 if login else 0) - 5)
        table.add_column("  APP", width=name_w, no_wrap=True, overflow="ellipsis")
        table.add_column("NOW", width=9, no_wrap=True)
        if login:
            table.add_column("AT LOGIN", width=11, no_wrap=True, overflow="ellipsis")
        for section, g in items[self.top: self.top + room]:
            if g is None:
                count = sum(1 for s, _ in rows if s == section)  # apps, not parts
                cells = [Text(f"{section} ({count})", style="bold yellow" if section == "Needs a look" else "bold grey62")]
                cells += [""] * (2 if login else 1)
                table.add_row(*cells)
                continue
            mine = g["id"] == self.sel
            mark = ("› " if mine else "  ", KEY)
            if g.get("kind"):
                branch = ("  └─ " if g["last"] else "  ├─ ", "grey54")
                if g["kind"] == "entry":
                    e = g["entry"]
                    word = {"Task": "Scheduled task", "Run": "Login entry", "Startup": "Startup shortcut",
                            "Service": "Windows service", "WMI": "WMI trigger"}[e["source"]]
                    if ident.entry_leaf(e).lower() != g["parent"]["name"].lower():
                        word = f"{e['source']}: {ident.entry_leaf(e)}"
                    name = Text.assemble(mark, branch, (word, "grey70"))
                    state, extra = Text(""), Text("broken", style="red") if e.get("missing") else Text(
                        "off" if not e.get("enabled", True) else "new" if e["status"] == "new" else
                        "changed" if e["status"] == "changed" else "yes", style="grey70" if e["status"] == "ok" else "yellow")
                else:
                    name = Text.assemble(mark, branch, ("running now", "grey70"))
                    state, extra = Text(""), Text("")
                cells = [name, state] + ([extra] if login else [])
            else:
                arrow = ("▾ " if self.is_open(g) else "▸ ", "grey54") if g["entries"] or g["procs"] else ("  ", "")
                cells = [Text.assemble(mark, arrow, self.name_cell(g)), self.now_cell(g)] + ([self.login_cell(g)] if login else [])
            table.add_row(*cells, style=SELECT if mine else None)
        lines = [table]
        if not rows:
            lines = [Text(f"nothing matches '{self.query}'" if self.query else "nothing to show", style="yellow")]
        title = f"Search: {self.query}{'▏' if self.typing else ''}" if self.typing or self.query else "All apps" if self.show_all else "Apps"
        return Panel(Group(*lines), title=Text(f" {title} ", style="bold"), title_align="left", border_style="cyan",
                     box=box.ROUNDED, width=width, height=height, padding=(0, 1))

    def part_lines(self, g, w):
        app = g["parent"]
        out = self.wrap(f"Part of {app['name']}", w, "grey62")
        if g["kind"] == "entry":
            e = g["entry"]
            out += self.wrap(f"{SOURCE_WORD[e['source']]} named {e['name']}", w, "bold")
            out += self.wrap(f"It runs {when_word(e)}.", w)
        else:
            p = g["proc"]
            out += self.wrap(f"A running copy: {p['name']}, pid {p['pid']}", w, "bold")
            out += self.wrap(f"Up {self.sw.fmt_uptime(p.get('uptime'))}", w)
        for reason in plain_reasons(g):
            out += self.wrap(reason, w, "yellow", 2, ("!", "bold yellow"))
        out += self.file_lines(g, w)
        out += [Text(""), Text("WHAT YOU CAN DO", style="bold")]
        for k, text in self.actions(g) or [("", "Nothing to do here.")]:
            out += self.wrap(text, w, "", 4, (k, KEY))
        out += self.wrap("Full technical details", w, "grey62", 7, ("Enter", KEY))
        return out

    def self_lines(self, g, w):
        t = self.clock()
        out = [swhome.pulse(t, min(w, 34)), Text("")]
        out += self.wrap("This is svcwatch itself. It warns you when something new sets itself to start on this PC.", w)
        out += self.wrap("Its two scheduled tasks start the watcher and this window when you log in. Removing them turns that off.", w, "grey62")
        out += self.file_lines(g, w)
        out += [Text(""), Text("WHAT YOU CAN DO", style="bold")]
        for k, text in self.actions(g):
            out += self.wrap(text, w, "grey54" if k in ("d", "D") else "", 4, (k, KEY))
        return out

    def info_lines(self, g, w):
        if g.get("kind"):
            return self.part_lines(g, w)
        if self.is_self(g):
            return self.self_lines(g, w)
        out = []
        if g["procs"]:
            up = max((p.get("uptime") or 0) for p in g["procs"])
            out.append(Text(f"● Running for {self.sw.fmt_uptime(up)}", style="bold green", no_wrap=True))
        else:
            out.append(Text(self.now_cell(g).plain.strip().capitalize(), style="bold grey62", no_wrap=True))
        for reason in plain_reasons(g):
            high = reason.startswith("Suspicious")
            out += self.wrap(reason, w, "bold red" if high else "yellow", 2, ("!", "bold red" if high else "bold yellow"))
        approvals = [e["approval"].get("approved_at", "") for e in g["entries"] if e.get("approval")]
        if approvals and not plain_reasons(g):
            out += self.wrap(f"You marked this normal on {max(approvals)[:10]}.", w, "grey62")
        if self.starts_services(g):
            out += self.wrap(f"It only launches: {', '.join(self.starts_services(g))}.", w, "grey70")
        if g["entries"]:
            n = len(g["entries"])
            out.append(Text(""))
            out.append(Text(f"STARTS BY ITSELF{f', {n} WAYS' if n > 1 else ''}", style="bold"))
            for i, e in enumerate(g["entries"], 1):
                off = "" if e.get("enabled", True) else " (turned off)"
                out += self.wrap(f"{SOURCE_WORD[e['source']]}, {when_word(e)}{off}", w, "", 3, (str(i), "grey62"))
            files = {t for e in g["entries"] for t in e.get("targets", [])}
            if n > 1 and len(files) == 1:
                out += self.wrap(f"All run the same file: {os.path.basename(files.pop())}", w, "grey62")
        out += self.file_lines(g, w)
        out.append(Text(""))
        out.append(Text("WHAT YOU CAN DO", style="bold"))
        for k, text in self.actions(g) or [("", "Nothing to do here.")]:
            out += self.wrap(text, w, "", 4, (k, KEY))
        out += self.wrap("Full technical details", w, "grey62", 7, ("Enter", KEY))
        return out

    def box_lines(self, w):
        b = self.box
        out = self.wrap(b["title"], w, "bold yellow") + [Text("")]
        for line in b["lines"]:
            out += self.wrap(line, w)
        if "choices" in b:
            for i, (text, _) in enumerate(b["choices"], 1):
                out += self.wrap(text, w, "", 4, (str(i), KEY))
            foot = Text.assemble(("1-9", KEY), " choose    ", ("Esc", KEY), " cancel")
        elif "word" in b:
            foot = Text.assemble("Type ", (b["word"], "bold red"), " + Enter: ", (b["typed"] + "▏", "bold white"),
                                 "   ", ("Esc", KEY), " cancel", no_wrap=True)
        else:
            foot = Text.assemble((" y ", "bold black on yellow"), " Yes, do it    ", ("Esc", KEY), " cancel")
        return out, foot

    def box_panel(self, width, height):
        lines, foot = self.box_lines(width - 4)
        room = max(1, height - 4)
        self.scroll = max(0, min(self.scroll, len(lines) - room))
        body = lines[self.scroll: self.scroll + room]
        more = f"  (↑↓ more: {len(lines) - room - self.scroll})" if len(lines) - room > self.scroll else ""
        return Panel(Group(*body, Text(""), foot), title=Text(f" Please confirm{more} ", style="bold yellow"), title_align="left",
                     border_style="yellow", box=box.HEAVY, width=width, height=height, padding=(0, 1))

    def detail_lines(self, g, w):
        out = []

        def add(label, value, style=""):
            if value:
                out.extend(self.wrap(value, w, style, 13, (label, "bold grey62")))

        for reason in plain_reasons(g):
            add("why", reason, "yellow")
        for e in g["entries"]:
            out.append(Text(""))
            out.append(Text(f"{SOURCE_WORD[e['source']]}: {e['name']}", style="bold"))
            add("runs", e["value"])
            add("when", when_word(e))
            add("runs as", e.get("user"))
            add("your OK", f"{e['approval'].get('approved_at')} ({e['approval'].get('via', 'v1')})" if e.get("approval") else "not given")
            if e["status"] == "changed":
                add("was", e["approval"].get("value"), "red")
            add("missing", ", ".join(e.get("missing", [])), "bold red")
            add("where", e["key"], "grey54")
        for p in g["procs"]:
            out.append(Text(""))
            out.append(Text(f"Running program: {p['name']} (pid {p['pid']})", style="bold"))
            add("command", p.get("cmd"))
            add("program", p.get("exe"))
            add("hidden code", p.get("decoded"), "grey70")
            add("up for", self.sw.fmt_uptime(p.get("uptime")) if p.get("uptime") else "")
            add("ports", ", ".join(map(str, p.get("ports", []))))
            add("started by", " ← ".join(f"{x['name']} ({x['pid']})" for x in p.get("parents", [])) or "its parent has exited")
            add("flagged", "; ".join(p.get("reasons", [])), "yellow")
            add("trusted", p.get("trust_reason"))
            add("maybe", ", ".join(x["key"] for x in p.get("links", []) if x["confidence"] != "high"), "grey54")
        return out

    def history(self, width, height):
        events = list(reversed(self.events))
        self.hsel = max(0, min(self.hsel, len(events) - 1))
        lower = max(6, height // 3)
        room = height - lower - 2
        self.htop = max(0, min(max(min(self.htop, self.hsel), self.hsel - room + 1), len(events) - room))
        lines = []
        for i, e in enumerate(events[self.htop: self.htop + room], self.htop):
            t = Text(no_wrap=True, overflow="ellipsis", style=SELECT if i == self.hsel else "")
            t.append(f"{time.strftime('%d %b %H:%M', time.localtime(e.get('ts', 0)))}  ", style="grey62")
            t.append(clean(e.get("title", "")), style="yellow" if e.get("sev") in ("high", "medium", "warn") else "")
            lines.append(t)
        picked = events[self.hsel] if events else {}
        detail = self.wrap(picked.get("title", ""), width - 4, "bold") + self.wrap(clean(picked.get("detail", "")), width - 4, "grey70")
        return Group(self.panel("History, newest first", lines or [Text("nothing yet")], width, height - lower, "cyan"),
                     self.panel("Selected", detail, width, lower))

    def help_lines(self, w):
        out = []
        for head, rows in HELP:
            out.append(Text(head, style="bold"))
            for k, text in rows:
                out += self.wrap(text, w, "", 14, (k, KEY))
            out.append(Text(""))
        return out

    def animating(self):
        if self.view == "home":
            return True
        if self.view in ("apps", "pane") and not self.box:
            g = self.current()
            return bool(g) and self.is_self(g)
        return False

    def render(self):
        width, height = self.console.size
        body_h = max(6, height - 3)
        stale = self.st is None or time.time() - float(self.st.get("ts", 0)) > STALE_AFTER
        header = Text(no_wrap=True, overflow="ellipsis")
        header.append(" svcwatch ", style="bold black on cyan")
        rows = self.apps()
        if not self.outdated() and self.st:
            running = sum(1 for g in self.groups if g["procs"])
            look = sum(1 for g in self.groups if plain_reasons(g))
            header.append(f"  {running} running   ")
            header.append(f"{look} need a look" if look else "all good", style="bold yellow" if look else "bold green")
        header.append("    ● offline" if stale else "    ● live", style="bold red" if stale else "green")
        g = self.current(self.lines(rows))
        if self.view == "home" and not self.outdated():
            since = self.sw.fmt_uptime((self.st or {}).get("daemon", {}).get("uptime", 0))
            stats = (sum(1 for _, x in rows if x["procs"]), sum(1 for _, x in rows if plain_reasons(x)),
                     len(rows), since)
            return Panel(swhome.home(self.clock(), width - 4, height - 2, stats, not stale), box=box.ROUNDED,
                         border_style="cyan", width=width, height=height, padding=(0, 1))

        if self.st is None:
            body = self.panel("Waiting", [Text("Waiting for the watcher…  schtasks /Run /TN ServiceWatch", style="yellow")], width, body_h)
        elif self.outdated():
            body = self.panel("Restart the watcher", [Text(t) for t in ("The running watcher is an old version.", "schtasks /End /TN ServiceWatch",
                                                                       "schtasks /Run /TN ServiceWatch")], width, body_h, "yellow")
        elif self.box and (width < 90 or self.view in ("details", "history", "help")):
            body = self.box_panel(width, body_h)
        elif self.view == "help":
            body = self.panel("Help", self.help_lines(width - 4), width, body_h, "cyan", self.scroll)
        elif self.view == "history":
            body = self.history(width, body_h)
        elif self.view == "details" and g:
            body = self.panel(f"{g['name']}: full details", self.detail_lines(g, width - 4), width, body_h, "cyan", self.scroll)
        elif self.view == "pane" and g:
            body = self.panel(g["name"], self.info_lines(g, width - 4), width, body_h, "cyan")
        elif width < 90:
            body = self.list_panel(rows, width, body_h)
        else:
            left = max(52, min(62, width * 52 // 100))
            right = width - left
            side = (self.box_panel(right, body_h) if self.box else
                    self.panel(g["name"] if g else "", self.info_lines(g, right - 4) if g else [], right, body_h))
            body = Table.grid()
            body.add_column(width=left)
            body.add_column(width=right)
            body.add_row(self.list_panel(rows, left, body_h), side)

        if self.box:
            keys = [("y", "yes"), ("Esc", "cancel")]
        elif self.typing:
            keys = [("Enter", "keep"), ("Esc", "clear")]
        elif self.view in ("details", "help", "pane"):
            keys = [("↑↓", "scroll"), ("Esc", "back"), ("h", "help"), ("q", "quit")]
        elif self.view == "history":
            keys = [("↑↓", "choose"), ("Tab", "apps"), ("Esc", "back"), ("q", "quit")]
        else:
            keys = [("↑↓", "choose"), ("Space", "open/close"), ("Enter", "details"), ("/", "search"), ("i", "home"), ("Tab", "history"), ("h", "help"), ("q", "quit")]
        foot = Text(" ", no_wrap=True, overflow="crop")
        for k, d in keys:
            foot.append(k, style=KEY)
            foot.append(f" {d}  ", style="grey62")
        status = Text(" ", no_wrap=True, overflow="ellipsis")
        if self.result:
            status.append(self.result[0], style=self.result[1])
        return Group(header, body, foot, status)


HELP = [
    ("THE SCREEN", [("list", "One row per app. 'Needs a look' is on top."),
                    ("NOW", "Whether it is running right now."),
                    ("AT LOGIN", "Whether it starts by itself. '2 ways' means two separate startup entries for the same app.")]),
    ("WAYS TO START", [("Scheduled task", "Windows Task Scheduler runs it."),
                       ("Login entry", "A registry 'Run key' runs it when you sign in."),
                       ("Service", "A background program Windows starts with the PC.")]),
    ("ACTIONS", [("x", "Stop it now. It still starts at next login."), ("s  r", "Start, restart."),
                 ("d", "Remove one startup entry. A copy is saved; files stay."),
                 ("D", "Remove completely: stop it and delete every startup entry. Files stay."),
                 ("w", "Watch it: warn me if it stops. Press again to stop watching."),
                 ("a", "This is normal: stop flagging it."), ("u", "Undo that. Nothing is stopped or deleted."),
                 ("A", "Mark everything as normal. Shows the list first."),
                 ("f", "Open the folder holding the app's files. Works inside the confirm box too."),
                 ("y / Esc", "Every change asks first. Start is the only one that does not.")]),
    ("MOVING", [("↑↓  Enter", "Choose a row, open full details."), ("Space", "Open or close an app to see its parts. Keys act on whatever is highlighted."), ("Esc", "Back."), ("/", "Search by name, file or command."),
                ("g", "Also show routine Windows and vendor apps."), ("i", "Home screen."), ("Tab", "History of what happened."), ("q", "Close. The watcher keeps running.")]),
]


# -- input / main loop ------------------------------------------------------------------
ARROWS = {"H": "up", "P": "down", "I": "pgup", "Q": "pgdn", "G": "home", "O": "end", ";": "f1"}
CONTROL_CHARS = {"\r": "enter", "\x1b": "esc", "\x08": "backspace", "\t": "tab"}


def read_key():
    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):
        return ARROWS.get(msvcrt.getwch(), "")
    return CONTROL_CHARS.get(ch, ch)


def read_events(sw, n=1500):
    try:
        with sw.EVENTS_FILE.open("rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 700_000))
            lines = f.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[-n:]:
        try:
            out.append(sw.json.loads(line))
        except Exception:
            pass
    return out


def run(sw):
    if os.environ.get("SVCWATCH_TUI_ONCE"):
        # one static frame for testing; SVCWATCH_TUI_KEYS="2,enter,esc" presses keys first
        console = Console(width=int(os.environ.get("SVCWATCH_TUI_WIDTH", "130")),
                          height=int(os.environ.get("SVCWATCH_TUI_HEIGHT", "30")), legacy_windows=False)
        app = App(sw, console)
        app.set_data(sw.load_json(sw.STATE_FILE), read_events(sw))
        for k in filter(None, os.environ.get("SVCWATCH_TUI_KEYS", "").split(",")):
            app.key(" " if k == "space" else k)
            app.render()
            app.render()
        console.print(app.render())
        return 0

    console = Console()
    app = App(sw, console)
    app.view = "home"
    sw._ensure_daemon()
    mtime, st, events, last_events, last_spawn = -1.0, None, [], 0.0, time.time()
    try:
        with Live(console=console, screen=True, auto_refresh=False) as live:
            last_draw, last_size = 0.0, None
            dirty = True
            while not app.quit:
                t = time.time()
                try:
                    m = sw.STATE_FILE.stat().st_mtime
                except OSError:
                    m = 0.0
                if m != mtime:
                    new = sw.load_json(sw.STATE_FILE)
                    if isinstance(new, dict):
                        mtime, st, dirty = m, new, True
                if t - last_events > 2.0:
                    events, last_events = read_events(sw), t
                app.set_data(st, events)
                if (st is None or t - float(st.get("ts", 0)) > STALE_AFTER) and t - last_spawn > 10.0:
                    sw._ensure_daemon()
                    last_spawn = t
                for rid, sent in list(app.pending.items()):
                    if t - sent["sent"] > 45:
                        del app.pending[rid]
                        app.result = ("✕ No answer from the watcher. Is it running?", "bold red")
                frame = 0.12 if app.animating() else 1.0
                if dirty or t - last_draw >= frame or console.size != last_size:
                    live.update(app.render(), refresh=True)
                    last_draw, last_size, dirty = t, console.size, False
                deadline = time.time() + (0.1 if app.animating() else 0.2)
                while time.time() < deadline and not app.quit:
                    if not msvcrt.kbhit():
                        time.sleep(0.02)
                        continue
                    k = read_key()
                    if k:
                        app.key(k)
                        dirty = True
                    if not msvcrt.kbhit():
                        break
    except KeyboardInterrupt:
        pass
    console.print("svcwatch view closed — watcher keeps running in the background (reopen with: svcwatch)")
    return 0
