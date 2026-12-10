from contextlib import ExitStack
import datetime as dt
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "linux"))
import campus_login as app
import local_store as store


class LocalTest(unittest.TestCase):
    def setUp(self):
        directory = self.enter(tempfile.TemporaryDirectory())
        self.root = Path(directory)
        self.enter(patch.dict(os.environ, {
            "XDG_CONFIG_HOME": str(self.root / "config"), "XDG_STATE_HOME": str(self.root / "state"),
            "XDG_RUNTIME_DIR": str(self.root), "XDG_DATA_HOME": str(self.root / "data"),
            "DISPLAY": "", "WAYLAND_DISPLAY": "", "DBUS_SESSION_BUS_ADDRESS": "",
        }))
        self.secrets = {}
        self.enter(patch.object(store, "keyring", self.keyring))

    def enter(self, cm):
        result = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return result

    def keyring(self, action, profile, slot, password=None):
        key = profile["key"], slot
        if action == "store":
            self.secrets[key] = password
        if action == "clear":
            self.secrets.pop(key)
        return self.secrets.get(key, "")

    def setup_school(self, name="Campus A", url="https://portal.example/srun_portal_pc?ac_id=1", password=""):
        cfg = store.read_config()
        p = store.add_school(cfg, name, url)
        store.save(cfg, p, "demo", bool(password), password)
        return cfg

    def test_private_files_and_per_school_keyring(self):
        self.setup_school(password="synthetic-A")
        cfg = self.setup_school("Campus B", password="synthetic-B")
        a, b = cfg["schools"]
        self.assertEqual(a["url"], b["url"])
        self.assertNotEqual(a["key"], b["key"])
        self.assertEqual(len(self.secrets), 2)
        store.save(cfg, b, b["username"], False)
        self.assertEqual(list(self.secrets.values()), ["synthetic-A"])
        current = store.read_config()
        self.assertFalse(store.active(current)["remember"])
        file = store.config_dir() / "settings.json"
        self.assertNotIn("synthetic-", file.read_text())
        self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(file.parent.stat().st_mode), 0o700)
        revision = current["revision"]
        store.save(current, store.active(current), "demo", False)
        self.assertEqual(store.read_config()["revision"], revision)
        cfg["active"] = a["key"]
        store.save(cfg)
        with self.assertRaises(ValueError):
            store.save(current)

    def test_clock(self):
        when = dt.datetime.fromisoformat
        self.assertTrue(app.quiet(when("2026-01-01 00:30"), 30, 480))
        self.assertFalse(app.quiet(when("2026-01-01 08:00"), 30, 480))
        self.assertEqual(app.next_check(when("2026-01-01 00:25"), 30, 480), when("2026-01-01 08:00"))
        self.assertEqual(app.next_check(when("2026-01-01 23:59"), 1380, 300), when("2026-01-02 05:00"))
        self.assertEqual(app.next_check(when("2026-01-01 23:59"), 300, 300), when("2026-01-02 00:00"))
        self.assertEqual(app.next_check(when("2026-01-01 09:24:43"), 30, 480), when("2026-01-01 09:25"))
        moments = iter([when("2026-01-01 00:30:01"), when("2026-01-01 09:24:43")])
        wake = unittest.mock.Mock()
        wake.is_set.return_value = False
        app.wait_until(when("2026-01-01 08:00"), wake, clock=lambda: next(moments))
        wake.wait.assert_called_once_with(60)

    def test_headless_password_no_persistence_and_pre_submit_guards(self):
        cfg = self.setup_school()
        p = store.active(cfg)
        session = {"tag": app.credential_tag(p), "password": "synthetic-ephemeral", "paused": False}
        noon = lambda: dt.datetime(2026, 1, 1, 12)
        self.enter(patch.object(app, "internet_available", return_value=False))
        get = self.enter(patch.object(app.protocol, "status", return_value="offline"))
        submit = self.enter(patch.object(app.protocol, "login"))
        self.assertEqual(app.check(cfg, now=lambda: dt.datetime(2026, 1, 1, 1)), "QuietHours")
        self.assertEqual(app.check(cfg, now=noon), "PasswordNotSaved")
        get.assert_not_called()
        self.assertEqual(app.check(cfg, read_only=True, now=noon), "OfflineCheckOnly")
        submit.assert_not_called()

        def race(profile, user, secret, guard):
            self.assertEqual(secret, session["password"])
            self.assertIs(guard(), True)
            self.setup_school("Campus B")
            return guard()

        submit.side_effect = race
        self.assertEqual(app.check(cfg, session=session, now=noon), "SchoolChanged")
        self.assertEqual(self.secrets, {})
        self.assertNotIn(session["password"], (store.config_dir() / "settings.json").read_text())

    def test_persistent_bad_password_hold(self):
        cfg = self.setup_school(password="synthetic-bad")
        self.enter(patch.object(app.protocol, "status", return_value="offline"))
        self.enter(patch.object(app, "internet_available", return_value=False))
        login = self.enter(patch.object(app.protocol, "login", return_value="CredentialRejected"))
        now = lambda: dt.datetime(2026, 1, 1, 12)
        self.assertEqual(app.check(cfg, now=now), "CredentialRejected")
        self.assertEqual(app.check(store.read_config(), now=now), "AccountNeedsAttention")
        self.assertEqual(login.call_count, 1)
        p = store.active(cfg)
        store.save(cfg, p, p["username"], True, "synthetic-replacement")
        login.return_value = "Authenticated"
        self.assertEqual(app.check(cfg, now=now), "Authenticated")

    def test_autostart_and_application_launcher(self):
        store.set_autostart(True)
        self.assertTrue(store.is_autostart())
        self.assertIn('"monitor"', store.startup_file().read_text())
        with store.startup_file().open("a") as entry:
            entry.write("Hidden=true\n")
        self.assertFalse(store.is_autostart())
        store.set_autostart(True)
        with store.startup_file().open("a") as entry:
            entry.write("X-GNOME-Autostart-enabled=false\n")
        self.assertFalse(store.is_autostart())
        self.assertIn('"settings"', store.install_desktop().read_text())
        store.set_autostart(False)
        self.assertFalse(store.is_autostart())

    def test_cli_monitor_duplicate_and_stop_only_loopback_status(self):
        request_paths = []

        class Portal(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                u = urlsplit(self.path)
                request_paths.append(u.path)
                cb = parse_qs(u.query).get("callback", [""])[0]
                data = json.dumps({"error": "ok", "online_ip": "127.0.0.1", "user_name": "demo"})
                body = (f"{cb}({data})" if cb else data).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with ThreadingHTTPServer(("127.0.0.1", 0), Portal) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                cfg = self.setup_school(url=f"http://127.0.0.1:{server.server_port}/srun_portal_pc?ac_id=1")
                cfg["start"] = cfg["end"] = 0
                store.save(cfg)
                command = [sys.executable, str(store.SCRIPT)]
                with subprocess.Popen(command + ["monitor", "--session-password"], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
                    try:
                        child.stdin.write("synthetic-from-stdin\n")
                        child.stdin.flush()
                        deadline = time.monotonic() + 7
                        while app.control("status") != "AlreadyOnline":
                            if child.poll() is not None or time.monotonic() > deadline:
                                self.fail("monitor did not report online")
                            time.sleep(0.05)
                        duplicate = subprocess.run(command + ["monitor"], capture_output=True, text=True, timeout=4)
                        self.assertEqual(duplicate.stdout.strip(), "AlreadyRunning")
                        self.assertEqual(app.control("stop"), "Stopping")
                        self.assertEqual(child.wait(timeout=4), 0)
                        self.assertNotIn("synthetic-from-stdin", child.stdout.read() + child.stderr.read())
                    finally:
                        if child.poll() is None:
                            child.kill()
                self.assertEqual(app.control("status"), "NotRunning")
                self.assertEqual(request_paths, ["/cgi-bin/rad_user_info"])
                self.assertNotIn("synthetic-from-stdin", (store.state_dir() / "status.log").read_text())
            finally:
                server.shutdown()
                thread.join(timeout=2)


class SecretToolArguments(unittest.TestCase):
    def test_secret_passed_only_to_stdin(self):
        profile = {"key": "test-profile", "name": "Campus"}
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
            store.keyring("store", profile, "test-slot", "fixture-secret")
            self.assertNotIn("fixture-secret", " ".join(run.call_args.args[0]))
            self.assertEqual(run.call_args.kwargs["input"], b"fixture-secret")


@unittest.skipUnless(os.environ.get("DISPLAY"), "requires an X display")
class TkControls(unittest.TestCase):
    def test_selected_school_password_toggle_forget_and_save(self):
        try:
            import tkinter as tk
            from tkinter import ttk
            import settings_ui
        except ImportError:
            self.skipTest("tkinter is not installed")
        try:
            probe = tk.Tk()
            probe.withdraw()
            probe.destroy()
        except tk.TclError:
            self.skipTest("display unavailable")

        tc = self

        class TestRoot(tk.Tk):
            def __init__(self):
                super().__init__()
                self.withdraw()

            def mainloop(self, *_):
                def widgets(parent):
                    for child in parent.winfo_children():
                        yield child
                        yield from widgets(child)

                try:
                    self.update_idletasks()
                    all_widgets = list(widgets(self))
                    combo = next(w for w in all_widgets if isinstance(w, ttk.Combobox))
                    pw = next(w for w in all_widgets if isinstance(w, ttk.Entry) and w.get() == "fixture-B")
                    toggle = next(w for w in all_widgets if isinstance(w, ttk.Button) and w["text"] == "隐藏")
                    remember = next(w for w in all_widgets if isinstance(w, ttk.Checkbutton) and w["text"] == "记住密码")
                    save = next(w for w in all_widgets if isinstance(w, ttk.Button) and w["text"] == "保存")
                    tc.assertEqual(pw["show"], "")
                    toggle.invoke()
                    tc.assertTrue(pw["show"])
                    combo.current(0)
                    combo.event_generate("<<ComboboxSelected>>")
                    self.update()
                    tc.assertEqual(pw.get(), "fixture-A")
                    tc.assertTrue(pw["show"])
                    toggle.invoke()
                    remember.invoke()
                    tc.assertEqual(pw.get(), "")
                    tc.assertTrue(pw.instate(["disabled"]))
                    save.invoke()
                    tc.assertFalse(store.active(store.read_config())["remember"])
                finally:
                    self.destroy()

        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {
            "XDG_CONFIG_HOME": td + "/config", "XDG_STATE_HOME": td + "/state", "XDG_RUNTIME_DIR": td,
        }):
            keys = {}

            def keyring(action, p, slot, password=None):
                identity = p["key"], slot
                if action == "store":
                    keys[identity] = password
                elif action == "clear":
                    return keys.pop(identity)
                return keys[identity]

            with ExitStack() as stack:
                stack.enter_context(patch.object(store, "keyring", keyring))
                stack.enter_context(patch.object(tk, "Tk", TestRoot))
                stack.enter_context(patch.object(settings_ui.messagebox, "showerror", side_effect=AssertionError("unexpected GUI error")))
                cfg = store.read_config()
                for school, pw in (("A", "fixture-A"), ("B", "fixture-B")):
                    p = store.add_school(cfg, school, "https://portal.example/")
                    store.save(cfg, p, school, True, pw)
                settings_ui.open_settings()
                self.assertEqual(list(keys.values()), ["fixture-B"])


if __name__ == "__main__":
    unittest.main()
