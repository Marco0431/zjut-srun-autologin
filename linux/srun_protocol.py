"""Single-stack SRun account login. The monitor owns credentials, timing and retry policy."""

import ast
import base64
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import socket
import threading
import time
from html.parser import HTMLParser
from urllib.parse import urlencode, urlsplit


_ALPHABET = b"LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
_BASE64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_MASK = 0xFFFFFFFF
_LIMIT = 262144
_TIMEOUT = 3.5
_CONFIRM_SECONDS = 18
_LOCK = threading.Lock()
_BUSY = set()
_DNS_SLOTS = threading.BoundedSemaphore(2)


def _authority(url):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or any(c in u.netloc for c in "@%\\"):
        raise ValueError("Invalid portal address")
    if u.netloc.startswith("["):
        if not re.fullmatch(r"\[[0-9a-fA-F: .]+\](?::[0-9]+)?", u.netloc):
            raise ValueError("Invalid IPv6 address")
        host = "[" + str(ipaddress.IPv6Address(u.hostname)) + "]"
    else:
        if u.netloc.endswith(":"):
            raise ValueError("Invalid port")
        host = u.hostname.encode("idna").decode("ascii").lower()
        if len(host) > 254 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
                                      for p in host.rstrip(".").split(".")):
            raise ValueError("Invalid hostname")
    port = u.port
    if port == 0:
        raise ValueError("Invalid port")
    suffix = "" if port in (None, 443 if u.scheme == "https" else 80) else f":{port}"
    return u.scheme + "://" + host + suffix


def canonical_url(raw_url):
    """Validate an account-page address and remove transient network identifiers."""
    if not isinstance(raw_url, str):
        raise ValueError("Expected a portal URL")
    url = raw_url.strip()
    if len(url) > 4096 or any(ord(c) <= 32 or ord(c) == 127 or c in "#\\" for c in url):
        raise ValueError("Invalid portal URL")
    origin = _authority(url)
    u = urlsplit(url)
    unreserved = r"[A-Za-z0-9_.~-]"

    def decode(match):
        c = chr(int(match.group(1), 16))
        if not re.fullmatch(unreserved, c):
            raise ValueError("Unexpected encoded path separator")
        return c

    path = re.sub(r"%([0-9A-Fa-f]{2})", decode, u.path)
    if not re.fullmatch(r"[A-Za-z0-9/_.~-]*", path) or "//" in path:
        raise ValueError("Invalid login-page path")
    for segment in path.lower().split("/"):
        slug = re.sub(r"[-_.]", "", segment)
        if segment in (".", "..", "cgi-bin") or any(k in slug for k in ("logout", "logoff", "signout")):
            raise ValueError("Expected a login-page path")
    if path in ("", "/", "/srun_portal_success", "/srun_portal_success/"):
        path = "/srun_portal_pc"
    options, seen = {}, set()
    for part in u.query.split("&") if u.query else ():
        key, sep, value = part.partition("=")
        if not sep or key in seen:
            raise ValueError("Invalid query parameters")
        seen.add(key)
        if key == "ac_id" and re.fullmatch(r"[0-9]{1,10}", value):
            options[key] = str(int(value))
        elif key == "theme" and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
            options[key] = value
        elif key not in ("wlanuserip", "wlanacip", "user_ip", "nas_ip", "wlanusermac", "client_ip"):
            raise ValueError("Unexpected query parameter")
    query = urlencode(sorted(options.items()))
    return origin + path + ("?" + query if query else "")


class _Stop(Exception):
    def __init__(self, result):
        self.result = result


def _guard(can_submit):
    result = can_submit()
    if result is not True:
        raise _Stop(result if isinstance(result, str) and result else "LoginNotSubmitted")


def _connect(address, timeout, source_address=None):
    """Share one timeout across DNS and all IPs, retaining the original hostname for TLS."""
    host, port = address
    deadline = time.monotonic() + timeout
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # libc name lookup ignores Python socket timeouts. Limit stalled queries as well as caller wait.
        if not _DNS_SLOTS.acquire(blocking=False):
            raise TimeoutError("Name resolver busy")
        answers = []
        done = threading.Event()

        def resolve():
            try:
                answers.extend(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
            except OSError:
                pass
            finally:
                _DNS_SLOTS.release()
                done.set()

        threading.Thread(target=resolve, daemon=True).start()
        if not done.wait(max(0, deadline - time.monotonic())):
            raise TimeoutError("Name resolution timed out")
    else:
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        answers = [(family, socket.SOCK_STREAM, 0, "", (str(ip), port))]
    for family, kind, proto, _, endpoint in answers:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(remaining)
            if source_address:
                sock.bind(source_address)
            sock.connect(endpoint)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Connection timed out")
            sock.settimeout(remaining)
            return sock
        except OSError:
            sock.close()
    raise OSError("Portal unavailable")


def _direct_connection(url, timeout):
    parsed = urlsplit(url)
    transport = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    connection = transport(parsed.hostname, parsed.port, timeout=timeout)
    connection._create_connection = _connect
    return connection


def probe(url, expected_status, expected_body):
    """Check one public GET endpoint directly. Match a short body exactly, without following redirects."""
    if not isinstance(expected_body, bytes) or len(expected_body) > 64:
        return False
    try:
        raw = urlsplit(url)
        if raw.query or raw.fragment:
            return False
        safe = canonical_url(url)
        path = "/" if raw.path in ("", "/") else urlsplit(safe).path
        deadline = time.monotonic() + _TIMEOUT
        with contextlib.closing(_direct_connection(safe, _TIMEOUT)) as connection:
            connection.connect()
            sock = connection.sock
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            sock.settimeout(remaining)

            def expire():
                # Also bound slowly streamed headers/bodies: socket timeouts by themselves are per read.
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

            timer = threading.Timer(remaining, expire)
            timer.daemon = True
            timer.start()
            try:
                connection.request("GET", path, headers={"Cache-Control": "no-cache", "Connection": "close"})
                with connection.getresponse() as response:
                    return response.status == expected_status and response.read(65) == expected_body
            finally:
                timer.cancel()
    except (OSError, ValueError, TypeError, http.client.HTTPException):
        return False


class _Session:
    def __init__(self, url):
        u = urlsplit(url)
        self.origin = _authority(url)
        self.page = u.path + ("?" + u.query if u.query else "")
        self.ac = dict(part.split("=", 1) for part in u.query.split("&") if part).get("ac_id")
        self.http = _direct_connection(url, _TIMEOUT)

    def close(self):
        self.http.close()

    def get(self, path, can_submit=None):
        # HTTPConnection goes directly to the configured origin and never follows redirects.
        # Reconnect once for read-only GETs if a server has closed an idle connection.
        credential_request = can_submit is not None
        attempts = 1 if credential_request else 2
        for attempt in range(attempts):
            try:
                deadline = time.monotonic() + _TIMEOUT
                if credential_request:
                    _guard(can_submit)
                    if self.http.sock is None:
                        self.http.connect()
                        _guard(can_submit)
                self.http.request("GET", path, headers={"Cache-Control": "no-cache", "User-Agent": "CampusLogin/1"})
                with self.http.getresponse() as resp:
                    if resp.status != 200:
                        self.close()
                        return resp.status, ""
                    data = bytearray()
                    while len(data) <= _LIMIT and time.monotonic() < deadline:
                        chunk = resp.read1(min(16384, _LIMIT + 1 - len(data)))
                        if not chunk:
                            return 200, data.decode("utf-8-sig")
                        data.extend(chunk)
                    raise ValueError("Portal response exceeds limits")
            except (OSError, ValueError, http.client.HTTPException):
                self.close()
                if attempt + 1 == attempts:
                    return 0, ""

    def api(self, path, params=None, jsonp=False, can_submit=None):
        query = dict(params or {})
        if jsonp:
            query["callback"] = "campusStatus"
        query["_"] = str(time.time_ns())
        code, body = self.get(path + "?" + urlencode(query), can_submit)
        if code != 200:
            return code, {}
        if jsonp:
            wrapped = re.fullmatch(r"\s*campusStatus\((.*)\)\s*;?\s*", body, re.S)
            if not wrapped:
                return code, {}
            body = wrapped.group(1)
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return code, {}
        return code, data if isinstance(data, dict) else {}

    def status(self):
        _, data = self.api("/cgi-bin/rad_user_info", jsonp=True)
        error = data.get("error")
        return "online" if error == "ok" else "offline" if error == "not_online_error" else "unknown"

    def require_offline(self, guard):
        _guard(guard)
        state = self.status()
        _guard(guard)
        if state != "offline":
            raise _Stop("AlreadyOnline" if state == "online" else "PortalStatusUnknown")


def status(profile):
    """Read this client's portal status without opening a form or loading credentials."""
    try:
        with contextlib.closing(_Session(canonical_url(profile["url"]))) as session:
            return session.status()
    except (KeyError, ValueError, TypeError):
        return "unknown"


def _encoded_info(info, token):
    # JavaScript packs UTF-16 charCodeAt values (including surrogate pairs) into little-endian words.
    raw = info.encode("utf-16-le")
    chars = [int.from_bytes(raw[i:i + 2], "little") for i in range(0, len(raw), 2)]
    words = [0] * ((len(chars) + 3) // 4)
    for i, char in enumerate(chars):
        words[i // 4] |= (char << (8 * (i % 4))) & _MASK
    words.append(len(chars))
    key_raw = token.encode("ascii")[:16].ljust(16, b"\0")
    key = [int.from_bytes(key_raw[i:i + 4], "little") for i in range(0, 16, 4)]
    z, total = words[-1], 0
    for _ in range(6 + 52 // len(words)):
        total = (total + 0x9E3779B9) & _MASK
        for i in range(len(words)):
            y = words[(i + 1) % len(words)]
            mix = ((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4) ^ (total ^ y))
            mix += key[(i & 3) ^ ((total >> 2) & 3)] ^ z
            z = words[i] = (words[i] + mix) & _MASK
    binary = b"".join(n.to_bytes(4, "little") for n in words)
    return "{SRBX1}" + base64.b64encode(binary).translate(bytes.maketrans(_BASE64, _ALPHABET)).decode("ascii")


def _login_params(username, password, ip, ac, nas, token):
    info = {"username": username, "password": password, "ip": ip, "acid": ac, "enc_ver": "srun_bx1"}
    encoded = _encoded_info(json.dumps(info, ensure_ascii=False, separators=(",", ":")), token)
    digest = hmac.new(token.encode("ascii"), password.encode(), hashlib.md5).hexdigest()
    checked = [username, digest, str(ac), ip, "200", "1", encoded]
    checksum = hashlib.sha1("".join(token + x for x in checked).encode()).hexdigest()
    return {"action": "login", "username": username, "password": "{MD5}" + digest, "os": "Linux",
            "name": "Linux", "nas_ip": nas, "double_stack": "0", "chksum": checksum, "info": encoded,
            "ac_id": str(ac), "ip": ip, "n": "200", "type": "1", "captchaVal": ""}


class _Form(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.script = False
        self.user = self.password = self.button = 0
        self.invalid = self.extra = self.captcha = self.agreement = self.classic = False

    def handle_starttag(self, tag, attributes):
        a = dict(attributes)
        if tag == "script":
            self.script = not a.get("src")
            return
        if tag not in ("input", "button", "a"):
            return
        names = {(a.get("id") or "").lower(), (a.get("name") or "").lower()}
        kind = (a.get("type") or "").lower()
        if names & {"logout", "logout-account"}:
            self.invalid = True
        if "username" in names:
            self.user += 1
            self.invalid |= tag != "input" or kind not in ("", "text", "email")
        elif "password" in names:
            self.password += 1
            self.invalid |= tag != "input" or kind != "password"
        elif "protocol" in names:
            self.agreement = True
        elif names & {"captcha", "captcha-code"}:
            self.captcha |= "required" in a
        elif tag == "input" and "required" in a and kind not in ("hidden", "button", "submit"):
            self.extra = True
        if (a.get("id") or "").lower() in ("login-account", "login", "login-btn", "login-button"):
            self.button += 1
            self.classic |= a["id"].lower() != "login-account"
            self.invalid |= tag != "a" and kind not in ("", "button", "submit")

    def handle_endtag(self, tag):
        if tag == "script":
            self.script = False

    def handle_data(self, data):
        if self.script:
            self.scripts.append(data)


_NAME = re.compile(r"""\s*(?:([\w$]+)|'([\w$]+)'|"([\w$]+)")\s*:\s*""", re.ASCII)
_CONFIG = re.compile(r"(?<![\w$])CONFIG\s*=\s*(?=\{)")


def _properties(source):
    """Extract object members as data. Never evaluate the site's JavaScript."""
    if not source.startswith("{"):
        raise _Stop("UnsupportedPortal")
    fields = {}
    i = 1
    while i < len(source):
        if source[i].isspace():
            i += 1
            continue
        if source[i] == "}":
            return fields
        name = _NAME.match(source, i)
        if not name:
            break
        key = next(s for s in name.groups() if s is not None)
        start = i = name.end()
        nesting, quote = 0, None
        while i < len(source):
            c = source[i]
            if quote:
                if c == "\\":
                    i += 1
                elif c == quote:
                    quote = None
            elif c in ('"', "'"):
                quote = c
            elif c in "{[(":
                nesting += 1
            elif nesting == 0 and c in ",}":
                break
            elif c in "}])":
                nesting -= 1
                if nesting < 0:
                    raise _Stop("UnsupportedPortal")
            i += 1
        if i >= len(source) or key in fields:
            break
        fields[key] = source[start:i].strip()
        if source[i] == "}":
            return fields
        i += 1
    raise _Stop("UnsupportedPortal")


def _literal(fields, names, default=None):
    for name in names:
        if name not in fields:
            continue
        raw = fields[name]
        try:
            value = ast.literal_eval(raw) if raw.startswith("'") else json.loads(raw)
        except (ValueError, SyntaxError, RecursionError):
            raise _Stop("UnsupportedPortal") from None
        if type(value) not in (str, int, bool):
            raise _Stop("UnsupportedPortal")
        return value
    return default


def _flag(fields, name, default=False):
    value = _literal(fields, [name], default)
    if type(value) not in (bool, int) or value not in (0, 1):
        raise _Stop("UnsupportedPortal")
    return bool(value)


def _parse_page(body, session):
    form = _Form()
    form.feed(body)
    form.close()
    assignment = next(((s, m.end()) for s in form.scripts for m in [_CONFIG.search(s)] if m), None)
    if not assignment:
        raise _Stop("PortalChanged")
    script, begin = assignment
    fields = _properties(script[begin:])
    if _literal(fields, ["page"]) != "account" or form.extra:
        raise _Stop("UnsupportedPortal")
    if form.invalid or (form.user, form.password, form.button) != (1, 1, 1):
        raise _Stop("PortalChanged")
    policy = _properties(fields.get("portal", ""))
    if _flag(fields, "isIPV6") or any(_flag(policy, k) for k in
            ("DoubleStackPC", "RequireOTP", "RequireSMS", "RequireSSO", "RequireCAS")):
        raise _Stop("UnsupportedPortal")
    for k in ("AuthIP", "AuthIP6"):
        auth = _literal(policy, [k], "")
        if not isinstance(auth, str):
            raise _Stop("UnsupportedPortal")
        if auth:
            address = auth if "://" in auth else session.origin.split("://")[0] + "://" + auth
            try:
                if (urlsplit(address).path not in ("", "/") or urlsplit(address).query or urlsplit(address).fragment
                        or _authority(address) != session.origin):
                    raise _Stop("UnsupportedPortal")
            except ValueError:
                raise _Stop("UnsupportedPortal") from None
    ac = _literal(fields, ["acid", "ac_id", "acId"], "")
    if ac == "":
        ac = session.ac
    if type(ac) not in (int, str) or not re.fullmatch(r"[0-9]{1,10}", str(ac)):
        raise _Stop("PortalChanged")
    if session.ac is not None and int(ac) != int(session.ac):
        raise _Stop("AcIdMismatch")
    ip = _literal(fields, ["ip", "user_ip", "client_ip"], "")
    nas = _literal(fields, ["nas", "nas_ip"], "")
    if not isinstance(ip, str) or not isinstance(nas, str):
        raise _Stop("PortalChanged")
    if ip:
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            raise _Stop("PortalChanged") from None
    if form.captcha:
        raise _Stop("CaptchaRequired")
    return ac, ip, nas, _flag(policy, "UserAgreeSwitch", form.agreement), form.classic or "/themes/classic/" in body


def _ok(reply):
    return type(reply.get("code")) is int and reply["code"] == 0 and "data" in reply


def _agreement(session, user, guard):
    _, latest = session.api("/v1/srun_portal_agree_new", {"agree_type": "1"})
    _, history = session.api("/v1/srun_portal_agrees", {"user_name": user}, can_submit=guard)
    if not _ok(latest) or not _ok(history) or not isinstance(latest["data"], dict) or not isinstance(history["data"], list):
        raise _Stop("AgreementStatusUnknown")
    current = latest["data"].get("id")
    if type(current) not in (str, int) or not str(current).strip():
        raise _Stop("AgreementStatusUnknown")
    if not any(type(x) is type(current) and x == current for x in history["data"]):
        raise _Stop("AgreementRequired")


def _failure(reply):
    codes = [reply.get(k) for k in ("error", "ecode", "error_msg", "ploy_msg", "res", "suc_msg")]
    for code in (x for x in codes if isinstance(x, str)):
        if code == "account_locked" or re.match(r"E2533\b", code):
            return "AccountLocked"
        if code == "user_must_modify_password":
            return "PasswordChangeRequired"
        if (re.match(r"(?:E2531|E2553|E6506|E7001)\b", code) or "bindUser2:LdapBindError" in code
                or re.fullmatch(r"E2901:\(ThirdParty(?:1|-200)\)ldapFirstEntryError", code)):
            return "CredentialRejected"
        if code == "vcode_error":
            return "CaptchaRequired"
    if reply and reply.get("error") != "ok" and "ip_already_online_error" not in codes:
        return "LoginFailed"
    return None


def _authenticate(session, user, password, guard):
    session.require_offline(guard)
    for attempt in range(2):
        code, body = session.get(session.page)
        try:
            if code != 200:
                raise _Stop("LoginHelperError")
            ac, ip, nas, agreement, classic = _parse_page(body, session)
            break
        except _Stop as exc:
            session.require_offline(guard)
            if attempt or exc.result not in ("PortalChanged", "LoginHelperError"):
                raise
    if agreement:
        _agreement(session, user, guard)

    def challenge():
        _, data = session.api("/cgi-bin/get_challenge", {"username": user, "ip": ip}, jsonp=True, can_submit=guard)
        token, client_ip = data.get("challenge"), data.get("client_ip")
        if data.get("error") != "ok" or not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,256}", token):
            raise _Stop("LoginNotSubmitted")
        if ip and client_ip and ip != client_ip:
            raise _Stop("LoginNotSubmitted")
        try:
            address = str(ipaddress.IPv4Address(ip or client_ip))
        except (ValueError, TypeError):
            raise _Stop("LoginNotSubmitted") from None
        return token, address

    token = None
    if not ip:
        token, ip = challenge()
    code, captcha = session.api("/v2/srun_portal_captcha_image_info", {"user_name": user, "ip": ip}, can_submit=guard)
    if not (classic and code == 404):
        if not _ok(captcha) or type(captcha["data"]) not in (str, int) or str(captcha["data"]) not in ("0", "1"):
            raise _Stop("LoginNotSubmitted")
        if str(captcha["data"]) == "1":
            raise _Stop("CaptchaRequired")
    if token is None:
        token, ip = challenge()
    fields = _login_params(user, password, ip, ac, nas, token)
    session.require_offline(guard)
    _, reply = session.api("/cgi-bin/srun_portal", fields, jsonp=True, can_submit=guard)
    failure = _failure(reply)
    until = time.monotonic() + _CONFIRM_SECONDS
    while True:
        _guard(guard)
        result = session.status()
        _guard(guard)
        if result == "online":
            return "Authenticated"
        if failure:
            return failure
        if time.monotonic() >= until:
            return "SubmittedUnconfirmed"
        time.sleep(0.5)


def login(profile, username, password, can_submit):
    """Send at most one login for this origin. The guard revalidates time, account and selection."""
    try:
        _guard(can_submit)
        if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or not password:
            return "AccountUnreadable"
        url = canonical_url(profile["url"])
        origin = _authority(url)
        with _LOCK:
            if origin in _BUSY:
                return "CheckInProgress"
            _BUSY.add(origin)
        try:
            with contextlib.closing(_Session(url)) as session:
                return _authenticate(session, username.strip(), password, can_submit)
        finally:
            with _LOCK:
                _BUSY.remove(origin)
    except _Stop as exc:
        return exc.result
    except (TypeError, ValueError, KeyError, UnicodeError, RecursionError):
        return "LoginHelperError"
