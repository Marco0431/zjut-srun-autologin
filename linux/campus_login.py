#!/usr/bin/env python3
"""SRun desktop settings and per-user monitor. Requires Python 3.9+ on Linux."""
import argparse
import datetime as dt
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import threading

import local_store as store
import srun_protocol as protocol


def quiet(now, start, end):
    minute = now.hour * 60 + now.minute
    return start <= minute < end if start <= end else minute >= start or minute < end


def next_check(now, start, end):
    due = now.replace(second=0, microsecond=0) + dt.timedelta(minutes=5 - now.minute % 5)
    if quiet(now, start, end) or quiet(due, start, end):
        reference = now if quiet(now, start, end) else due
        due = reference.replace(hour=end // 60, minute=end % 60, second=0, microsecond=0)
        if due <= reference:
            due += dt.timedelta(days=1)
    return due


def wait_until(due, wake, clock=dt.datetime.now):
    # A monotonic wait on Linux can pause during suspend. Re-read wall time at least
    # once per minute of awake time, even when the whole quiet window is still ahead.
    while not wake.is_set():
        remaining = (due - clock()).total_seconds()
        if remaining <= 0:
            return
        wake.wait(min(remaining, 60))


def internet_available():
    probes = (("https://connect.rom.miui.com/generate_204", 204, b""),
              ("http://www.msftconnecttest.com/connecttest.txt", 200, b"Microsoft Connect Test"))
    return any(protocol.probe(url, code, body) for url, code, body in probes)


def credential_tag(profile):
    return (profile["key"], profile["username"], profile["remember"], profile["slot"])


def hold(profile, value=None):
    file = store.state_dir() / ("pause-" + profile["key"])
    if value is not None:
        store.write_file(file, json.dumps(value))
        return
    try:
        return tuple(json.loads(file.read_text(encoding="utf-8"))) == credential_tag(profile)
    except FileNotFoundError:
        return False


def check(config, *, read_only=False, session=None, can_continue=lambda: True, now=dt.datetime.now):
    profile = store.active(config)
    if quiet(now(), config["start"], config["end"]):
        return "QuietHours"
    if not profile:
        return "SchoolSetupNeeded"
    tag = credential_tag(profile)
    use_session = session is not None and session["tag"] == tag
    if not read_only:
        if not profile["username"]:
            return "AccountSetupNeeded"
        if not use_session and (not profile["remember"] or not profile["slot"]):
            return "PasswordNotSaved"
    current = protocol.status(profile)
    if current == "online":
        return "AlreadyOnline"
    if current != "offline":
        return "PortalStatusUnknown"
    if internet_available():
        return "InternetAvailable"
    if read_only:
        return "OfflineCheckOnly"
    if use_session:
        if session["paused"]:
            return "AccountNeedsAttention"
        password = session["password"]
    else:
        if hold(profile):
            return "AccountNeedsAttention"
        try:
            password = store.keyring("lookup", profile, profile["slot"])
        except ValueError:
            return "KeyringUnavailable"
    if not password:
        return "PasswordNotSaved"

    def before_submit():
        if not can_continue():
            return "LoginNotSubmitted"
        latest = store.read_config()
        if quiet(now(), latest["start"], latest["end"]):
            return "QuietHours"
        selected = store.active(latest)
        if not selected or (selected["key"], selected["url"]) != (profile["key"], profile["url"]):
            return "SchoolChanged"
        if latest["revision"] != config["revision"]:
            return "AccountChanged"
        return True

    permission = before_submit()
    if permission is not True:
        return permission
    result = protocol.login(profile, profile["username"], password, before_submit)
    if result in {"CredentialRejected", "AccountLocked", "PasswordChangeRequired"}:
        if use_session:
            session["paused"] = True
        else:
            hold(profile, tag)
    return result


def socket_path():
    return str(store.runtime_dir() / "monitor.sock")


def control(action):
    if action not in ("status", "stop", "reload"):
        raise ValueError("无效的监控操作")
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        try:
            client.connect(socket_path())
            client.sendall((action + "\n").encode())
            return client.recv(256).decode().strip()
        except (FileNotFoundError, ConnectionRefusedError):
            return "NotRunning"


def log(status):
    # A portal response must never put arbitrary text or credentials in local logs.
    status = status if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,55}", status) else "CheckError"
    file = store.state_dir() / "status.log"
    if file.exists() and file.stat().st_size > 131072:
        file.replace(file.with_suffix(".log.1"))
    fd = os.open(file, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as out:
        out.write(f"[{dt.datetime.now():%Y-%m-%d %H:%M:%S}] {status}\n")
    return status


def start_detached(arg):
    subprocess.Popen([sys.executable, str(store.SCRIPT), arg], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def serve_monitor(session=None):
    runtime = store.runtime_dir()
    with (runtime / "monitor.lock").open("a") as lock:
        os.fchmod(lock.fileno(), 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "AlreadyRunning"
        path = Path(socket_path())
        path.unlink(missing_ok=True)
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(path))
            path.chmod(0o600)
            server.listen(4)
            stopped, wake = threading.Event(), threading.Event()
            last = "Starting"

            def stop(*_):
                stopped.set()
                wake.set()

            def serve():
                while not stopped.is_set():
                    try:
                        connection, _ = server.accept()
                    except OSError:
                        return
                    with connection:
                        connection.settimeout(1)
                        try:
                            action = connection.recv(64).strip()
                            reply = last if action == b"status" else "UnknownCommand"
                            if action == b"stop":
                                reply = "Stopping"
                                stop()
                            elif action == b"reload":
                                reply = "Reloading"
                                wake.set()
                            connection.sendall((reply + "\n").encode())
                        except OSError:
                            pass

            signal.signal(signal.SIGINT, stop)
            signal.signal(signal.SIGTERM, stop)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            indicator = None
            try:
                if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
                    try:
                        from tray_indicator import start_indicator
                        indicator = start_indicator(lambda: start_detached("settings"), store.set_autostart,
                                                    stop, store.is_autostart)
                    except (ImportError, RuntimeError, OSError):
                        pass
                while not stopped.is_set():
                    wake.clear()
                    try:
                        config = store.read_config()
                        result = check(config, session=session, can_continue=lambda: not stopped.is_set())
                    except (ValueError, OSError, RuntimeError):
                        result = "CheckError"
                        config = {"start": 30, "end": 480}
                    last = log(result)
                    due = next_check(dt.datetime.now(), config["start"], config["end"])
                    wait_until(due, wake)
            finally:
                stop()
                server.shutdown(socket.SHUT_RDWR)
                thread.join(timeout=2)
                if indicator is not None:
                    indicator.close()
                path.unlink(missing_ok=True)
        return "Stopped"


def read_password():
    value = getpass.getpass("校园网密码：") if sys.stdin.isatty() else sys.stdin.readline(8193).removesuffix("\n").removesuffix("\r")
    if not value or len(value) > 8192 or any(c in value for c in "\r\n\0"):
        raise ValueError("请输入有效密码。")
    return value


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="SRun campus login")
    subs = parser.add_subparsers(dest="cmd")
    for name in ("settings", "check", "status", "stop", "install-desktop", "list"):
        subs.add_parser(name)
    monitor = subs.add_parser("monitor")
    monitor.add_argument("--session-password", action="store_true", help="在终端或 stdin 输入，仅在本进程内保留")
    cfg = subs.add_parser("configure")
    cfg.add_argument("--school", help="新增或选择学校的名称")
    cfg.add_argument("--url", help="新增学校的官方认证网址")
    cfg.add_argument("--username")
    group = cfg.add_mutually_exclusive_group()
    group.add_argument("--remember-password", action="store_true", help="从终端或 stdin 输入密码，保存在密钥环")
    group.add_argument("--forget-password", action="store_true")
    cfg.add_argument("--quiet-start")
    cfg.add_argument("--quiet-end")
    cfg.add_argument("--autostart", choices=("on", "off"))
    args = parser.parse_args(argv)
    if args.cmd in (None, "settings"):
        from settings_ui import open_settings
        open_settings()
        return
    if args.cmd in {"stop", "status"}:
        print(control(args.cmd))
        return
    if args.cmd == "install-desktop":
        print(store.install_desktop())
        return
    config = store.read_config()
    if args.cmd == "list":
        for p in config["schools"]:
            print(("* " if p["key"] == config["active"] else "  ") + p["name"] + "  " + p["url"])
    elif args.cmd == "check":
        print(check(config, read_only=True))
    elif args.cmd == "monitor":
        session = None
        if args.session_password:
            p = store.active(config)
            if not p or not p["username"]:
                raise ValueError("请先配置学校与账号。")
            session = {"tag": credential_tag(p), "password": read_password(), "paused": False}
        print(serve_monitor(session))
    elif args.cmd == "configure":
        p = store.active(config)
        if args.school is not None:
            p = next((i for i in config["schools"] if i["name"].casefold() == args.school.strip().casefold()), None)
            if p is None:
                if not args.url:
                    raise ValueError("新增学校需要 --url。")
                p = store.add_school(config, args.school, args.url)
            elif args.url and store.canonical_url(args.url) != p["url"]:
                raise ValueError("该名称已绑定其他认证网址，请另取学校名称。")
            config["active"] = p["key"]
        elif args.url:
            raise ValueError("新增学校需要 --school。")
        if p is None and (args.username is not None or args.remember_password or args.forget_password):
            raise ValueError("请先配置学校。")
        for key, arg in (("start", args.quiet_start), ("end", args.quiet_end)):
            if arg is not None:
                config[key] = store.parse_time(arg)
        password = read_password() if args.remember_password else ""
        username = args.username if args.username is not None else (p or {}).get("username", "")
        remember = args.remember_password or ((p or {}).get("remember", True) and not args.forget_password)
        store.save(config, p, username, remember, password)
        if args.autostart is not None:
            store.set_autostart(args.autostart == "on")
        control("reload")
        print("Saved")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, ImportError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
