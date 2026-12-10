"""Private per-user settings, Secret Service and XDG desktop entries."""
import fcntl
import configparser
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from srun_protocol import canonical_url


APP = "srun-campus-login"
SCRIPT = Path(__file__).resolve().with_name("campus_login.py")


def xdg(variable, default):
    value = Path(os.environ.get(variable) or default).expanduser()
    return value if value.is_absolute() else Path(default).expanduser()


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise ValueError("用户数据目录不安全")
    path.chmod(0o700)
    return path


def config_dir():
    return private_dir(xdg("XDG_CONFIG_HOME", "~/.config") / APP)


def state_dir():
    return private_dir(xdg("XDG_STATE_HOME", "~/.local/state") / APP)


def runtime_dir():
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    base = Path(runtime)
    if runtime and base.is_absolute() and base.is_dir() and base.stat().st_uid == os.getuid():
        return private_dir(base / APP)
    return private_dir(state_dir() / "runtime")


def write_file(path, data):
    fd, staging = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(staging, path)
    finally:
        Path(staging).unlink(missing_ok=True)


def read_config():
    file = config_dir() / "settings.json"
    if not file.exists():
        return {"version": 1, "revision": "", "schools": [], "active": "", "start": 30, "end": 480}
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data["version"] != 1 or not isinstance(data["revision"], str):
            raise ValueError
        if any(type(data[k]) is not int or not 0 <= data[k] < 1440 for k in ("start", "end")):
            raise ValueError
        schools = data["schools"]
        if not isinstance(schools, list) or len(schools) > 64:
            raise ValueError
        keys, names = set(), set()
        for p in schools:
            if not isinstance(p, dict) or any(not isinstance(p[k], str) for k in ("key", "name", "url", "username", "slot")):
                raise ValueError
            if len(p["key"]) != 32 or uuid.UUID(p["key"]).hex != p["key"] or p["key"] in keys:
                raise ValueError
            if (not p["name"].strip() or len(p["name"]) > 64 or p["name"].casefold() in names
                    or canonical_url(p["url"]) != p["url"] or type(p["remember"]) is not bool):
                raise ValueError
            if p["slot"] and (not p["remember"] or not p["username"] or uuid.UUID(p["slot"]).hex != p["slot"]):
                raise ValueError
            keys.add(p["key"])
            names.add(p["name"].casefold())
        if (schools and data["active"] not in keys) or (not schools and data["active"]):
            raise ValueError
        return data
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ValueError("学校设置格式无效，请修复 settings.json 后再试。") from exc


def active(config):
    return next((p for p in config["schools"] if p["key"] == config["active"]), None)


def add_school(config, name, url):
    name = name.strip()
    if not 1 <= len(name) <= 64 or any(ord(c) < 32 for c in name):
        raise ValueError("请填写有效学校名称（最多 64 个字符）。")
    if len(config["schools"]) >= 64 or any(p["name"].casefold() == name.casefold() for p in config["schools"]):
        raise ValueError("学校名称已被使用或学校数量已达上限。")
    profile = {"key": uuid.uuid4().hex, "name": name, "url": canonical_url(url.strip()),
               "username": "", "remember": True, "slot": ""}
    config["schools"].append(profile)
    config["active"] = profile["key"]
    return profile


def keyring(action, profile, slot, password=None):
    cmd = ["secret-tool", action]
    if action == "store":
        cmd += ["--label", "SRun campus login · " + profile["name"]]
    cmd += ["application", APP, "profile", profile["key"], "slot", slot]
    try:
        result = subprocess.run(cmd, input=(password or "").encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("密钥环不可用。请安装 secret-tool 并解锁密钥环，或用 monitor --session-password。") from exc
    if result.returncode:
        raise ValueError("无法访问该校密钥环条目。请解锁密钥环或重新输入密码。")
    return result.stdout.decode().removesuffix("\n") if action == "lookup" else ""


def save(config, profile=None, username="", remember=False, password=""):
    """Store a new secret first; publish only a revision that references a complete entry."""
    if "\n" in password or "\r" in password or "\0" in password:
        raise ValueError("密码中不能包含换行或空字符。")
    username = username.strip()
    if profile and password and not username:
        raise ValueError("请输入账号。")
    with (config_dir() / "settings.lock").open("a") as lock:
        os.fchmod(lock.fileno(), 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = read_config()
        if current["revision"] != config["revision"]:
            raise ValueError("设置已在其他窗口更改，请重新打开。")
        old_slot = profile["slot"] if profile else ""
        slot = old_slot if remember else ""
        created = None
        if profile and remember and password:
            created = slot = uuid.uuid4().hex
            keyring("store", profile, slot, password)
        if profile:
            if slot and not username:
                raise ValueError("已保存密码的学校需要账号。")
            updated = dict(profile, username=username, remember=remember, slot=slot)
            schools = [updated if p["key"] == profile["key"] else p for p in config["schools"]]
        else:
            schools = config["schools"]
        published = dict(config, schools=schools)
        if published == current:
            return
        published["revision"] = uuid.uuid4().hex
        try:
            write_file(config_dir() / "settings.json", json.dumps(published, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            if created:
                keyring("clear", profile, created)
            raise
        config.update(published)
        if old_slot and old_slot != slot:
            try:
                keyring("clear", profile, old_slot)
            except ValueError as exc:
                raise ValueError("设置已保存，但旧密钥环条目未能删除。请在系统密钥环中移除旧条目。") from exc


def parse_time(value):
    if len(value) != 5 or value[2] != ":" or not (value[:2] + value[3:]).isascii() or not (value[:2] + value[3:]).isdigit():
        raise ValueError("时间格式为 HH:mm。")
    hour, minute = int(value[:2]), int(value[3:])
    if hour > 23 or minute > 59:
        raise ValueError("请输入有效的 24 小时时间。")
    return hour * 60 + minute


def format_time(minute):
    return f"{minute // 60:02d}:{minute % 60:02d}"


def desktop_command(arg):
    def quote(word):
        if any(ord(ch) < 32 for ch in word):
            raise ValueError("启动器路径不能包含控制字符。")
        escaped = "".join("\\" + ch if ch in '\\"$`' else ch for ch in word.replace("%", "%%"))
        return '"' + escaped.replace("\\", "\\\\") + '"'
    return " ".join(quote(str(word)) for word in (sys.executable, SCRIPT, arg))


def desktop_entry(arg):
    return ("[Desktop Entry]\nType=Application\nName=SRun Campus Login\nName[zh_CN]=校园网自动登录\n"
            "Terminal=false\nIcon=network-wireless\nCategories=Network;\nExec=" + desktop_command(arg) + "\n")


def startup_file():
    return xdg("XDG_CONFIG_HOME", "~/.config") / "autostart" / (APP + ".desktop")


def is_autostart():
    config = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        with startup_file().open(encoding="utf-8") as source:
            config.read_file(source)
        entry = config["Desktop Entry"]
        return not entry.getboolean("Hidden", False) and entry.getboolean("X-GNOME-Autostart-enabled", True)
    except (FileNotFoundError, KeyError, ValueError, configparser.Error):
        return False


def set_autostart(enabled):
    file = startup_file()
    if enabled:
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_file(file, desktop_entry("monitor"))
    else:
        file.unlink(missing_ok=True)


def install_desktop():
    file = xdg("XDG_DATA_HOME", "~/.local/share") / "applications" / (APP + ".desktop")
    file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_file(file, desktop_entry("settings"))
    return file
