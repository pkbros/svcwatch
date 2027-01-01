"""End-to-end tests with fake collectors: nothing on the PC is read or changed.

Run:  python -m unittest discover -s tests   (from the svcwatch folder)
"""
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="svcwatch-test-")
os.environ["SVCWATCH_DATA"] = TMP
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rich.console import Console  # noqa: E402

import svcwatch as sw  # noqa: E402
import swtui  # noqa: E402

sw.TRUSTED_ANCESTORS = {"opencode.exe", "opencode-pty.exe"}

PYW = r"C:\Users\x\AppData\Local\Programs\Python\Python312\pythonw.exe"
SCRIPT = r"C:\Users\x\.local\share\water-reminder\water_reminder.pyw"
CMD = f'{PYW} {SCRIPT}'
RUN_KEY = r"run:HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WaterReminder"


def proc(pid, ppid, name, cmd, exe="", started=None):
    exe = exe or name
    return {"pid": pid, "ppid": ppid, "name": name, "exe": exe, "cmd": cmd, "started": started or time.time() - 60,
            "ports": [], "dev": name.lower() in sw.DEV_NAMES, "sig": sw.make_sig(name, exe, cmd),
            "legacy_sig": sw.legacy_sig(name, exe, cmd), "trusted": False, "trust_reason": ""}


class Fake(sw.Watcher):
    entries, procs = [], []

    def collect(self):
        return [dict(e) for e in self.entries], [dict(p) for p in self.procs]


class Base(unittest.TestCase):
    def setUp(self):
        for f in Path(TMP).rglob("*"):
            if f.is_file():
                f.unlink()
        sw.UNKNOWN_ALIVE = 0
        self.w = Fake()
        self.other = self.w.auto_entry("Run", "Other", r"C:\tools\other.exe --tray")
        self.w.entries, self.w.procs = [self.other], []
        self.w.tick()

    def install_water(self):
        self.task = self.w.auto_entry("Task", r"\WaterReminder", CMD)
        self.run_ = self.w.auto_entry("Run", r"HKCU\Run\WaterReminder", f'"{PYW}" "{SCRIPT}"')
        self.run_["key"] = RUN_KEY
        self.w.entries = [self.other, self.task, self.run_]
        self.w.procs = [proc(29672, 2508, "pythonw.exe", CMD, PYW)]
        return self.w.tick()

    def app(self, width=100, height=30):
        a = swtui.App(sw, Console(width=width, height=height, file=io.StringIO(), legacy_windows=False))
        a.set_data(sw.load_json(sw.STATE_FILE), swtui.read_events(sw))
        return a

    def text(self, a):
        a.console.file = io.StringIO()
        a.console.print(a.render())
        return a.console.file.getvalue()

    def press(self, a, *keys):
        for k in keys:
            a.key(k)
            a.render()

    def reload(self, a):
        st = self.w.tick()
        a.set_data(st, swtui.read_events(sw))
        return st


class Incident(Base):
    def test_three_findings_then_clean_removal(self):
        st = self.install_water()
        self.assertEqual(len(st["alerts"]), 3)
        self.assertEqual([(g["app"], len(g["keys"])) for g in st["incidents"]], [("WaterReminder", 3)])
        self.w.entries, self.w.procs = [self.other], []
        st = self.w.tick()
        self.assertEqual(st["alerts"], [])
        self.assertTrue(any("Autostart removed" in e["title"] for e in st["events_tail"]))

    def test_revoked_process_reflags_at_once(self):
        self.install_water()
        sig = self.w.procs[0]["sig"]
        self.w.apply_command({"action": "approve", "items": [{"type": "process", "id": sig}]}, self.w.entries, self.w.procs)
        sw.UNKNOWN_ALIVE = 999
        self.w.apply_command({"action": "revoke", "items": [{"type": "process", "id": sig}]}, self.w.entries, self.w.procs)
        st = self.w.tick()
        self.assertIn("proc:" + sig, [a["key"] for a in st["alerts"]])

    def test_changed_value_is_not_approved_blind(self):
        self.install_water()
        item = {"type": "autostart", "id": RUN_KEY, "value_hash": sw.sha1("something else")}
        ok, msg = self.w.apply_command({"action": "approve", "items": [item]}, self.w.entries, [])
        self.assertFalse(ok)
        self.assertNotIn(RUN_KEY, self.w.base_auto)

    def test_approve_all_keeps_stopped_process_approvals(self):
        self.install_water()
        self.w.approve_everything(self.w.entries, self.w.procs)
        sig = self.w.procs[0]["sig"]
        self.w.approve_everything(self.w.entries, [])
        self.assertIn(sig, self.w.base_proc)

    def test_daemon_restart_does_not_relog_alerts(self):
        self.install_water()
        lines = len(sw.EVENTS_FILE.read_text("utf-8").splitlines())
        again = Fake()
        again.entries, again.procs = self.w.entries, self.w.procs
        self.assertEqual(len(again.tick()["alerts"]), 3)
        self.assertEqual(len(sw.EVENTS_FILE.read_text("utf-8").splitlines()), lines)


class Trust(Base):
    ENC = "dAByAGEAcAB7AGUAeABpAHQAIAAxAH0AOwAkAGUAbgB2ADoAUABTAE0AbwBkAHUAbABlAFAAYQB0AGgA"  # trap{exit 1};$env:PSModulePath

    def shell(self, pid, ppid):
        cmd = f"powershell.exe -NoProfile -EncodedCommand {self.ENC}"
        return proc(pid, ppid, "powershell.exe", cmd)

    def test_trust_survives_parent_exit(self):
        t = time.time()
        root = proc(10, 1, "opencode.exe", "opencode.exe serve", started=t - 100)
        mid = proc(11, 10, "cmd.exe", "cmd.exe /d", started=t - 90)
        sh = self.shell(12, 11)
        self.w.procs = [root, mid, sh]
        self.assertEqual(self.w.tick()["alerts"], [])
        self.w.procs = [root, sh]
        self.assertEqual(self.w.tick()["alerts"], [])

    def test_never_seen_orphan_is_downgraded_not_hidden(self):
        self.w.procs = [proc(10, 1, "opencode.exe", "opencode.exe serve"), self.shell(12, 999)]
        alerts = self.w.tick()["alerts"]
        self.assertEqual([a["sev"] for a in alerts], ["low"])

    def test_orphan_without_opencode_stays_high(self):
        self.w.procs = [self.shell(12, 999)]
        self.assertEqual([a["sev"] for a in self.w.tick()["alerts"]], ["high"])

    def test_reused_parent_pid_gives_no_trust(self):
        newer = proc(10, 1, "opencode.exe", "opencode.exe serve", started=time.time())
        self.w.procs = [newer, self.shell(12, 10)]
        sw.mark_trusted(self.w.procs, {})
        self.assertFalse(self.w.procs[1]["trusted"])


class Signatures(Base):
    def test_long_commands_no_longer_collide(self):
        a, b = "p -enc " + "A" * 900 + "1", "p -enc " + "A" * 900 + "2"
        self.assertNotEqual(sw.make_sig("p", "p", a), sw.make_sig("p", "p", b))
        self.assertEqual(sw.legacy_sig("p", "p", a), sw.legacy_sig("p", "p", b))

    def test_v1_baseline_is_carried_over(self):
        cmd = "python.exe " + "x" * 700
        old = sw.legacy_sig("python.exe", "python.exe", cmd)
        sw.atomic_write(sw.BASELINE_FILE, {"version": 1, "autostart": {}, "processes": {old: {"name": "python.exe", "exe": "python.exe", "approved_at": "then"}}})
        sw.BASELINE_V1_COPY.unlink(missing_ok=True)
        w = Fake()
        w.entries, w.procs = [], [proc(5, 1, "python.exe", cmd)]
        self.assertEqual(w.tick()["alerts"], [])
        self.assertIn(w.procs[0]["sig"], w.base_proc)
        self.assertTrue(sw.BASELINE_V1_COPY.exists())


class Apps(Base):
    def water(self, a):
        return next(g for _, g in a.apps() if g["name"] == "WaterReminder")

    def test_one_app_row_with_its_parts_nested(self):
        self.install_water()
        a = self.app(100, 24)
        self.assertEqual([g["name"] for _, g in a.apps()].count("WaterReminder"), 1)
        g = self.water(a)
        self.assertEqual((len(g["entries"]), len(g["procs"]), len(g["alerts"])), (2, 1, 3))
        screen = self.text(a)
        for words in ("Needs a look", "WaterReminder", "STARTS BY ITSELF, 2 WAYS", "Scheduled task", "Login entry", "running now"):
            self.assertIn(words, screen)
        self.press(a, " ")
        self.assertNotIn("running now", self.text(a))

    def test_stop_asks_in_a_box_and_reports_the_result(self):
        self.install_water()
        a = self.app(100, 24)
        a.sel = self.water(a)["id"]
        self.press(a, "x")
        self.assertIn("Yes, do it", self.text(a))
        self.assertFalse(sw.CONTROL_FILE.exists())
        self.press(a, "y")
        sent = json.loads(sw.CONTROL_FILE.read_text("utf-8"))
        self.assertEqual((sent["action"], sent["target"]["pids"][0][0]), ("stop", 29672))
        self.assertIn("working", self.text(a))
        self.w.procs = []
        st = self.w.tick()
        st["last_control"] = {"id": sent["id"], "ok": True, "msg": ""}
        a.set_data(st, [])
        self.assertIn("Stopped WaterReminder", self.text(a))

    def test_stop_that_did_not_work_says_so(self):
        self.install_water()
        a = self.app()
        a.sel = self.water(a)["id"]
        self.press(a, "x", "y")
        sent = json.loads(sw.CONTROL_FILE.read_text("utf-8"))
        st = self.w.tick()
        st["last_control"] = {"id": sent["id"], "ok": True, "msg": ""}
        a.set_data(st, [])
        self.assertIn("still running", self.text(a))

    def test_one_part_can_be_removed_alone(self):
        self.install_water()
        a = self.app()
        g = self.water(a)
        a.sel = g["id"] + "|" + RUN_KEY
        self.press(a, "d")
        self.assertEqual([i["id"] for i in a.box["commands"][0]["items"]], [RUN_KEY])
        self.press(a, "esc")
        a.sel = g["id"]
        self.press(a, "d")
        self.assertEqual(len(a.box["choices"]), 2)
        self.press(a, "2")
        self.assertEqual(len(a.box["commands"][0]["items"]), 1)

    def test_remove_completely_lists_everything_first(self):
        self.install_water()
        a = self.app()
        a.sel = self.water(a)["id"]
        self.press(a, "D")
        self.assertEqual([c["action"] for c in a.box["commands"]], ["stop", "delete"])
        self.assertEqual(len(a.box["commands"][1]["items"]), 2)
        self.press(a, "esc")
        self.assertIsNone(a.box)
        self.assertFalse(sw.CONTROL_FILE.exists())

    def test_normal_and_flag_again(self):
        self.install_water()
        a = self.app()
        a.sel = self.water(a)["id"]
        self.press(a, "a", "y")
        self.assertEqual(self.reload(a)["alerts"], [])
        self.assertIn("Marked as normal", a.result[0])
        a.sel = self.water(a)["id"]
        self.press(a, "u", "y")
        self.assertEqual(len(self.reload(a)["alerts"]), 3)

    def test_approve_all_lists_then_applies(self):
        self.install_water()
        a = self.app()
        self.press(a, "A")
        self.assertIn("WaterReminder", self.text(a))
        self.press(a, "y")
        self.assertEqual(self.reload(a)["alerts"], [])

    def test_location_is_shown_and_opens(self):
        from unittest import mock
        self.install_water()
        a = self.app(120, 40)
        a.sel = self.water(a)["id"]
        self.assertIn("WHERE ITS FILES ARE", self.text(a))
        self.assertEqual(a.files_of(a.current()), [SCRIPT])
        self.press(a, "D")
        self.assertIn("Files stay here", self.text(a))
        with mock.patch.object(swtui.subprocess, "Popen") as popen:
            self.press(a, "f")
        self.assertTrue(popen.call_args[0][0].startswith("explorer "))
        self.assertNotIn("pythonw", popen.call_args[0][0])
        self.assertIsNotNone(a.box)

    def test_every_view_fits(self):
        self.install_water()
        for size in ((80, 24), (100, 30), (120, 20), (60, 16)):
            for keys in ((), ("enter",), ("x",), ("D",), ("tab",), ("h",), ("down", "down"), ("/", "w")):
                a = self.app(*size)
                self.press(a, *keys)
                lines = self.text(a).rstrip("\n").split("\n")
                self.assertLessEqual(len(lines), size[1], (size, keys))
                self.assertLessEqual(max(map(len, lines)), size[0], (size, keys))

    def test_module_apps_get_separate_selectable_rows(self):
        self.w.entries = [self.other]
        py = r"C:\Program Files\Python312\python.exe"
        self.w.procs = [
            proc(101, 1, "python.exe", "python.exe -m uvicorn app_one:app --port 8001", py),
            proc(202, 1, "python.exe", "python.exe -m uvicorn app_two:app --port 8002", py),
        ]
        self.w.tick()
        a = self.app(100, 24)
        rows = a.lines()
        unapproved = [(i, g) for i, (_, g) in enumerate(rows) if g["name"].lower() == "uvicorn"]
        self.assertEqual(len(unapproved), 2)
        self.assertEqual(len({g["id"] for _, g in unapproved}), 2)
        self.assertTrue(all(len(g["procs"]) == 1 for _, g in unapproved))
        self.w.apply_command({"action": "approve", "items": [{"type": "process", "id": self.w.procs[1]["sig"]}]},
                             self.w.entries, self.w.procs)
        self.w.tick()
        a = self.app(100, 24)
        rows = a.lines()
        uvicorns = [(i, g) for i, (_, g) in enumerate(rows) if g["name"].lower() == "uvicorn"]
        self.assertEqual(len(uvicorns), 2)
        self.assertEqual(len({g["id"] for _, g in uvicorns}), 2)
        a.sel = uvicorns[0][1]["id"]
        self.press(a, "down")
        self.press(a, "down")
        self.assertEqual(a.sel, uvicorns[1][1]["id"])
        self.assertEqual(a.pos, uvicorns[1][0])
        self.assertEqual(self.text(a).count("›"), 1)

    def test_search_help_history(self):
        self.install_water()
        a = self.app()
        self.press(a, "/", *"water_rem", "enter")
        self.assertEqual([g["name"] for _, g in a.apps()], ["WaterReminder"])
        self.press(a, "esc", "h")
        self.assertIn("Remove completely", self.text(a))
        self.press(a, "esc", "tab")
        self.assertIn("History", self.text(a))


class AppControl(Base):
    def test_stops_a_real_child_process_only_if_start_time_matches(self):
        import subprocess
        child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(60)"])
        try:
            started = sw.psutil.Process(child.pid).create_time()
            self.assertFalse(sw.stop_processes([[child.pid, started - 500]])[0])
            self.assertIsNone(child.poll())
            ok, msg = sw.run_app("stop", {"pids": [[child.pid, started]]})
            self.assertTrue(ok, msg)
            child.wait(5)
        finally:
            child.kill()


class Delete(Base):
    KEY = r"Software\svcwatch_test\Run"

    def test_run_value_is_backed_up_and_deleted(self):
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.KEY) as k:
            winreg.SetValueEx(k, "gone", 0, winreg.REG_SZ, r"C:\nowhere\gone.py")
        sw.RUN_KEYS.append(("HKCU", winreg.HKEY_CURRENT_USER, self.KEY))
        try:
            entry = next(e for e in sw.collect_run_keys() if e["name"].endswith("gone"))
            self.w.entries = [entry]
            row = self.w.tick()["autostart"][0]
            self.assertEqual(row["missing"], [r"c:\nowhere\gone.py"])
            a = self.app()
            a.show_all = True
            a.sel = a.apps()[0][1]["id"]
            self.assertIn("broken", self.text(a))
            self.press(a, "d")
            self.assertFalse(list(sw.COMMAND_DIR.glob("*.json")) if sw.COMMAND_DIR.is_dir() else [])
            self.press(a, "y")
            self.reload(a)
            self.assertIn("Removed the startup entry", a.result[0])
            self.assertFalse([e for e in sw.collect_run_keys() if e["name"].endswith("gone")])
            self.assertIn("gone.py", next((sw.DATA / "removed").glob("*.json")).read_text("utf-8"))
        finally:
            sw.RUN_KEYS.pop()
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.KEY)
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\svcwatch_test")

    def test_startup_shortcut_is_moved_not_lost(self):
        f = Path(TMP) / "x.lnk"
        f.write_text("link")
        ok, msg = sw.remove_entry({"source": "Startup", "name": "x.lnk", "detail": TMP, "key": "startup:x.lnk"})
        self.assertTrue(ok, msg)
        self.assertFalse(f.exists())
        self.assertTrue(list((sw.DATA / "removed").glob("*x.lnk*")))

    def test_task_not_deleted_without_backup_and_self_refused(self):
        from unittest import mock
        with mock.patch.object(sw.subprocess, "run", return_value=mock.Mock(returncode=1, stdout=b"", stderr=b"no")) as run:
            self.assertFalse(sw.remove_entry({"source": "Task", "name": r"\x", "key": "task:x"})[0])
            self.assertEqual(run.call_count, 1)



class GoneAtOnce(Base):
    def test_deleted_entry_leaves_the_same_snapshot(self):
        from unittest import mock
        self.install_water()
        item = {"type": "autostart", "id": RUN_KEY, "value_hash": sw.sha1(self.run_["value"])}
        sw.COMMAND_DIR.mkdir(exist_ok=True)
        sw.atomic_write(sw.COMMAND_DIR / "1.json", {"id": "1", "action": "delete", "items": [item]})
        with mock.patch.object(sw, "remove_entry", return_value=(True, "ok")):
            st = self.w.tick()
        self.assertNotIn(RUN_KEY, [e["key"] for e in st["autostart"]])
        self.assertNotIn("auto:" + RUN_KEY, [a["key"] for a in st["alerts"]])


class ItSelf(Base):
    def install_self(self):
        own = str(sw.BASE / "svcwatch.py")
        tasks = [self.w.auto_entry("Task", "\\" + n, f'pythonw.exe "{own}" daemon') for n in ("ServiceWatch", "ServiceWatch UI")]
        self.w.entries = tasks
        for t in tasks:
            self.w.approve_entry(t, "test")
        self.w.tick()

    def select(self, a):
        a.sel = next(g["id"] for _, g in a.apps() if a.is_self(g))

    def test_removal_needs_the_typed_word(self):
        self.install_self()
        a = self.app(110, 30)
        self.select(a)
        self.assertIn("This is svcwatch itself", self.text(a))
        self.assertNotIn("delete me", self.text(a))
        self.press(a, "D", "y", "enter")
        self.assertIsNotNone(a.box)
        self.assertFalse(sw.COMMAND_DIR.is_dir() and list(sw.COMMAND_DIR.glob("*.json")))
        self.press(a, *"remove", "enter")
        sent = json.loads(next(sw.COMMAND_DIR.glob("*.json")).read_text("utf-8"))
        self.assertEqual([i["force"] for i in sent["items"]], [True, True])

    def test_choosing_one_part_is_guarded_too(self):
        self.install_self()
        a = self.app()
        self.select(a)
        self.press(a, "d", "1")
        self.assertEqual(a.box["word"], "remove")

    def test_daemon_refuses_without_force_and_a_borrowed_name_is_not_self(self):
        own = str(sw.BASE / "svcwatch.py")
        entry = {"source": "Task", "name": "\\ServiceWatch", "value": f'pythonw.exe "{own}" daemon', "key": "task:x"}
        self.assertFalse(sw.remove_entry(entry)[0])
        self.assertFalse(sw.is_own_entry(r"C:\evil\bad.exe ServiceWatch"))

    def test_home_screen_does_not_mention_removal(self):
        a = self.app(110, 32)
        a.view = "home"
        screen = self.text(a).lower()
        for word in ("delete", "remove", "uninstall"):
            self.assertNotIn(word, screen)

    def test_home_screen_fits_and_leaves_on_enter(self):
        self.install_self()
        for size in ((110, 32), (80, 24), (60, 16), (40, 12)):
            for t in (0.0, 1.3):
                a = self.app(*size)
                a.clock = lambda: t
                a.view = "home"
                lines = self.text(a).rstrip("\n").split("\n")
                self.assertLessEqual(len(lines), size[1], size)
                self.assertLessEqual(max(map(len, lines)), size[0], size)
        self.assertTrue(a.animating())
        self.press(a, "enter")
        self.assertEqual(a.view, "apps")


class Watching(Base):
    def tearDown(self):
        sw.SERVICES_FILE.unlink(missing_ok=True)
        sw.reload_services()

    def test_nothing_is_watched_out_of_the_box(self):
        self.assertEqual(sw.SERVICES, [])

    def test_watch_a_real_program_then_stop_watching(self):
        import subprocess
        child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(60)", "watch me"])
        try:
            started = sw.psutil.Process(child.pid).create_time()
            ok, msg = self.w.apply_command({"action": "watch", "name": "My App", "pid": child.pid, "started": started}, [], [])
            self.assertTrue(ok, msg)
            svc = sw.SERVICES_BY_ID["my-app"]
            self.assertEqual(svc["start"]["args"][-1], "watch me")
            running = sw.collect_processes()
            self.assertIn(child.pid, [p["pid"] for p in running
                                      if sw.re.search(svc["pattern"], p["name"] + " " + p["cmd"], sw.re.I)])
            self.assertTrue(self.w.apply_command({"action": "unwatch", "sid": "my-app"}, [], [])[0])
            self.assertEqual(sw.SERVICES, [])
        finally:
            child.kill()
            child.wait()

    def test_broken_config_is_not_overwritten(self):
        sw.SERVICES_FILE.write_text("{ not json", encoding="utf-8")
        ok, _ = self.w.apply_command({"action": "unwatch", "sid": "x"}, [], [])
        self.assertFalse(ok)
        self.assertEqual(sw.SERVICES_FILE.read_text("utf-8"), "{ not json")

    def test_w_key_asks_then_sends(self):
        self.install_water()
        a = self.app()
        a.sel = next(g["id"] for _, g in a.apps() if g["name"] == "WaterReminder")
        self.press(a, "w", "y")
        sent = json.loads(next(sw.COMMAND_DIR.glob("*.json")).read_text("utf-8"))
        self.assertEqual((sent["action"], sent["pid"], sent["task"]), ("watch", 29672, "\\WaterReminder"))

    def test_pattern_with_exe_matches_program_started_by_bare_name(self):
        # "cloudflared tunnel run brain2" has no ".exe" in its command line, but the full
        # executable path is known, so a hand-written "cloudflared\.exe ... tunnel" pattern matches.
        svc = {"id": "tunnel", "name": "Tunnel", "critical": True,
               "pattern": r"cloudflared\.exe\"?\s+tunnel\s+run\s+brain2"}
        p = proc(7, 0, "cloudflared.exe", "cloudflared tunnel run brain2",
                 r"C:\Program Files (x86)\cloudflared\cloudflared.exe")
        p["cmd_exe"] = p["exe"] + " tunnel run brain2"
        self.assertTrue(sw.service_matches(svc, p))
        other = proc(8, 0, "cloudflared.exe", "cloudflared tunnel run other", p["exe"])
        other["cmd_exe"] = other["exe"] + " tunnel run other"
        self.assertFalse(sw.service_matches(svc, other))

    def test_watched_service_launched_by_bare_name_is_up_not_down(self):
        svc = {"id": "tunnel", "name": "Tunnel", "critical": True,
               "pattern": r"cloudflared\.exe\"?\s+tunnel\s+run\s+brain2"}
        p = proc(7, 0, "cloudflared.exe", "cloudflared tunnel run brain2",
                 r"C:\Program Files (x86)\cloudflared\cloudflared.exe")
        p["cmd_exe"] = p["exe"] + " tunnel run brain2"
        old_services, old_start = sw.SERVICES[:], self.w.start
        try:
            sw.SERVICES[:] = [svc]
            sw.SERVICES_BY_ID.clear()
            sw.SERVICES_BY_ID[svc["id"]] = svc
            self.w.entries, self.w.procs = [], [p]
            self.w.new_baseline, self.w.start = False, time.time() - 1000
            self.w.tick()
            row = next(r for r in self.w.service_rows if r["id"] == "tunnel")
            self.assertEqual(row["status"], "up")
            self.assertEqual(row["pids"], [7])
            self.assertNotIn("svc:tunnel", self.w.active_alerts)
        finally:
            sw.SERVICES[:] = old_services
            sw.reload_services()
            self.w.start = old_start


class OnlyWhatRunsIt(Base):
    """Stop and Delete act on an app's processes, so merely mentioning its file must not make one."""

    def bystanders(self):
        return [
            proc(1, 0, "notepad.exe", f"notepad.exe {SCRIPT}", r"C:\Windows\notepad.exe"),
            proc(2, 0, "bash.exe", f"bash.exe -c echo {SCRIPT}"),
            proc(3, 0, "powershell.exe", f"powershell.exe -Command Get-Content {SCRIPT}"),
            proc(4, 0, "code.exe", f"code.exe {SCRIPT}", r"C:\Tools\code.exe"),
        ]

    def test_bystanders_are_not_part_of_the_app(self):
        self.install_water()
        self.w.procs += self.bystanders()
        a = self.app()
        a.set_data(self.w.tick(), [])
        g = next(g for _, g in a.apps() if g["name"] == "WaterReminder")
        self.assertEqual([p["pid"] for p in g["procs"]], [29672])

    def test_script_run(self):
        run = sw.ident.script_run
        self.assertEqual(run("pythonw.exe", f"{PYW} {SCRIPT}"), SCRIPT)
        self.assertEqual(run("powershell.exe", r"powershell.exe -File C:\t\a.ps1"), r"C:\t\a.ps1")
        self.assertEqual(run("cmd.exe", r"cmd.exe /c C:\t\a.bat"), r"C:\t\a.bat")
        for p in self.bystanders():
            self.assertEqual(run(p["name"], p["cmd"]), "", p["cmd"])


class StartupEntries(Base):
    FOLDER1 = r"C:\Users\x\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    FOLDER2 = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"

    def test_same_name_in_both_folders_gets_distinct_keys(self):
        from unittest import mock
        data = {"tasks": [], "wmi": [], "startup": [
            {"folder": self.FOLDER1, "name": "x.lnk", "target": r"C:\a.exe"},
            {"folder": self.FOLDER2, "name": "x.lnk", "target": r"C:\b.exe"},
        ]}
        with mock.patch.object(sw, "collect_run_keys", return_value=[]), \
                mock.patch.object(sw, "collect_auto_services", return_value=[]), \
                mock.patch.object(sw, "run_ps_helper", return_value=data):
            entries = self.w.collect_autostart()
        starts = [e for e in entries if e["source"] == "Startup"]
        self.assertEqual(len(starts), 2)
        self.assertEqual(len({e["key"] for e in starts}), 2)
        self.assertEqual([e["name"] for e in starts], ["x.lnk", "x.lnk"])

    def test_old_startup_baseline_key_keeps_approval(self):
        folder, name, value = self.FOLDER1, "x.lnk", r"C:\old.exe"
        key = sw.startup_key(folder, name)
        sw.atomic_write(sw.BASELINE_FILE, {"version": 2, "autostart": {"startup:x.lnk": {"value": value, "name": name}},
                                           "processes": {}, "revoked": {}})
        w = Fake()
        entry = w.auto_entry("Startup", name, value, detail=folder, key=key)
        w.migrate_startup_keys([entry])
        self.assertIn(key, w.base_auto)
        self.assertNotIn("startup:x.lnk", w.base_auto)

    def test_old_startup_baseline_key_survives_changed_value_as_changed(self):
        folder, name = self.FOLDER1, "x.lnk"
        key = sw.startup_key(folder, name)
        sw.atomic_write(sw.BASELINE_FILE, {"version": 2, "autostart": {"startup:x.lnk": {"value": r"C:\old.exe", "name": name}},
                                           "processes": {}, "revoked": {}})
        w = Fake()
        entry = w.auto_entry("Startup", name, r"C:\new.exe", detail=folder, key=key)
        w.migrate_startup_keys([entry])
        self.assertEqual(w.base_auto[key]["value"], r"C:\old.exe")
        self.assertNotIn("startup:x.lnk", w.base_auto)

    def launch(self, target):
        from unittest import mock
        key = sw.startup_key(self.FOLDER1, "x.lnk")
        path = key.split(":", 1)[1]
        sw.atomic_write(sw.BASELINE_FILE, {"version": 2, "autostart": {key: {"value": r"C:\old.exe"}},
                                           "processes": {}, "revoked": {}})
        data = {"tasks": [], "wmi": [], "startup": [
            {"folder": self.FOLDER1, "name": "x.lnk", "target": target, "path": path}]}
        with mock.patch.object(sw, "run_ps_helper", return_value=data), \
                mock.patch.object(sw.os, "startfile", create=True) as startfile:
            ok, msg = sw.run_app("start", {"launch": {"key": key}})
        return ok, msg, startfile

    def test_startup_launch_runs_unchanged_shortcut(self):
        ok, msg, startfile = self.launch(r"C:\old.exe")
        self.assertTrue(ok, msg)
        startfile.assert_called_once()

    def test_startup_launch_refuses_changed_shortcut(self):
        ok, msg, startfile = self.launch(r"C:\evil\new.exe")
        self.assertFalse(ok)
        self.assertIn("changed", msg)
        startfile.assert_not_called()


class Launch(Base):
    def test_unapproved_entry_is_never_launched(self):
        from unittest import mock
        with mock.patch.object(sw, "collect_run_keys", return_value=[{"key": "run:x", "value": "calc.exe"}]), \
                mock.patch.object(sw.subprocess, "Popen") as popen:
            ok, _ = sw.run_app("start", {"launch": {"key": "run:x"}})
        self.assertFalse(ok)
        popen.assert_not_called()


class Control(unittest.TestCase):
    def test_start_stop_a_dummy_service(self):
        svc = {"id": "dummy", "name": "dummy", "pattern": "svcwatch_dummy_marker", "stop": True,
               "start": {"type": "exe", "path": sys.executable, "args": ["-c", "import time;time.sleep(60)#svcwatch_dummy_marker"]}}
        sw.SERVICES_BY_ID["dummy"] = svc
        try:
            ok, msg = sw.perform_control("start", "dummy")
            self.assertTrue(ok, msg)
            ok, msg = sw.perform_control("restart", "dummy")
            self.assertTrue(ok, msg)
        finally:
            ok, msg = sw.perform_control("stop", "dummy")
            del sw.SERVICES_BY_ID["dummy"]
        self.assertTrue(ok, msg)

    def test_service_stop_refuses_when_the_shown_process_changed(self):
        from unittest import mock
        svc = {"id": "x", "name": "X", "pattern": "svcwatch_marker", "stop": True}
        current = [{"pid": 10, "started": 100.0, "name": "x.exe", "cmd": "x.exe svcwatch_marker"}]
        with mock.patch.object(sw, "collect_processes", return_value=current), \
                mock.patch.object(sw, "stop_processes", return_value=(True, "Stopped 1 process(es)")) as stop:
            ok, msg = sw.stop_service(svc, [[10, 100.0]])
            self.assertTrue(ok, msg)
            stop.assert_called_once_with([(10, 100.0)])
            ok, msg = sw.stop_service(svc, [[10, 50.0]])
            self.assertFalse(ok)
            self.assertIn("changed", msg)
            ok, msg = sw.stop_service(svc, [[11, 100.0]])
            self.assertFalse(ok)
            self.assertIn("changed", msg)
            self.assertEqual(stop.call_count, 1)


if __name__ == "__main__":
    unittest.main()
