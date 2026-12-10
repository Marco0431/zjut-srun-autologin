"""Run with python3 -m unittest discover -s tests -p test_linux_protocol.py."""

import concurrent.futures
import contextlib
import json
import pathlib
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import srun_protocol as protocol


class Portal:
    def __init__(self, ac="1"):
        self.ac = ac
        self.online = False
        self.mode = "normal"
        self.calls = []
        self.ports = set()
        self.logins = []
        self.challenge_seen = False
        self.release = threading.Event()
        self.waiting = threading.Event()
        self.docs = 0
        self.other_origin = ""

    def response(self, path, args):
        self.calls.append(path)
        if path == "/generate_204":
            return 204, "text/plain", b""
        if path == "/connecttest.txt":
            return 200, "text/plain", b"Microsoft Connect Test"
        if path == "/oversize":
            return 200, "text/plain", b"x" * 4096
        if path == "/redirect":
            return 302, "text/plain", b""
        if path == "/cgi-bin/rad_user_info":
            if self.mode == "race" and self.challenge_seen:
                self.online = True
            return {"error": "ok" if self.online else "not_online_error"}
        if path == "/srun_portal_pc":
            self.docs += 1
            if self.mode == "bad-form" or self.mode == "second-page" and self.docs == 1:
                return 200, "text/html", b"<p>Loading</p>"
            auth = self.other_origin if self.mode == "cross-origin" else ""
            policy = {"DoubleStackPC": self.mode == "dual", "AuthIP": auth, "UserAgreeSwitch": self.mode == "agreement"}
            ip = "" if self.mode == "classic" else "198.51.100.30"
            cfg = {"page": "sso" if self.mode == "sso" else "account", "ac_id": self.ac,
                   "ip": ip, "portal": policy}
            name = "login" if self.mode == "classic" else "login-account"
            pw = '<input name="password" type="password">'
            extra = '<input id="otp" required>' if self.mode == "otp" else ""
            body = f'<script>var CONFIG={json.dumps(cfg)};</script><input name=username>{pw}{extra}<button id="{name}">Login</button>'
            return 200, "text/html", body.encode()
        if path == "/v1/srun_portal_agree_new":
            return {"code": 0, "data": {"id": 2}}
        if path == "/v1/srun_portal_agrees":
            return {"code": 0, "data": [1]}
        if path == "/v2/srun_portal_captcha_image_info":
            if self.mode in ("classic", "unavailable-captcha"):
                return 404, "text/plain", b""
            return {"code": 0, "data": "1" if self.mode == "captcha" else "0"}
        if path == "/cgi-bin/get_challenge":
            self.challenge_seen = True
            if self.mode == "slow":
                self.waiting.set()
                self.release.wait(2)
            return {"error": "ok", "challenge": "0123456789abcdef" * 4, "client_ip": "198.51.100.30"}
        if path == "/cgi-bin/srun_portal" and args.get("action") == "login":
            self.logins.append(args)
            if self.mode == "reject":
                return {"error": "reject", "ecode": "E2531"}
            if self.mode == "locked":
                return {"error": "account_locked"}
            if self.mode == "redirect":
                return 302, "text/plain", b""
            self.online = self.mode != "unconfirmed"
            return {"error": "ok"}
        return 403, "text/plain", b""


@contextlib.contextmanager
def portal(ac="1"):
    fixture = Portal(ac)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            parsed = urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            fixture.ports.add(self.client_address[1])
            response = fixture.response(parsed.path, query)
            if isinstance(response, tuple):
                code, mime, body = response
            else:
                text = json.dumps(response)
                if query.get("callback"):
                    text = query["callback"] + "(" + text + ");"
                code, mime, body = 200, "text/plain", text.encode()
            self.send_response(code)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            if code == 302:
                self.send_header("Location", fixture.other_origin + "/unexpected")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        fixture.profile = {"name": "Fixture", "key": "fixture", "url": f"http://127.0.0.1:{server.server_port}/srun_portal_pc"}
        try:
            yield fixture
        finally:
            fixture.release.set()
            server.shutdown()
            thread.join()


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        getaddrinfo = socket.getaddrinfo

        def loopback(host, *args, **kwargs):
            self.assertEqual(host, "127.0.0.1")
            return getaddrinfo(host, *args, **kwargs)

        self.addCleanup(patch.stopall)
        patch("socket.getaddrinfo", side_effect=loopback).start()

    @staticmethod
    def login(mock, guard=lambda: True):
        return protocol.login(mock.profile, "fixture-user", "synthetic secret", guard)

    def test_canonical_address(self):
        self.assertEqual(protocol.canonical_url("https://Example.test:443/srun_portal_success?theme=pro&ac_id=01&user_ip=discard"),
                         "https://example.test/srun_portal_pc?ac_id=1&theme=pro")
        self.assertEqual(protocol.canonical_url("http://[::1]:8080/"), "http://[::1]:8080/srun_portal_pc")
        for url in ("http://user@host/", "http://host/cgi-bin/srun_portal", "http://host/?action=logout",
                    "http://host/%6cogout", "http://host/%2fsub", "http://host/../sub", "https://host/?token=x",
                    "http://host/?ac_id=2&ac_id=4", "file:///tmp/index", "http://host/#credentials"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                protocol.canonical_url(url)

    def test_synthetic_wire_vectors(self):
        # Fixed protocol vectors with synthetic input and an RFC 5737 documentation IP.
        cases = [
            ("fixture-user", "password & /? 123!", "81ea81602820f8f26ba532a1255c1d3f",
             "021d6cda843322ab46c8f3984c204f196375600e",
             "K+wOp5OKS2vqSPlFqzHLCWswRNtZYhO6ERmxbloCKG9oAoGhBAORmmSxFjEWywxsuvgLuDb6syzmfvPJ5rIdEILa6nTKrwBioU5IPDa3mPa8Y81B/ReB60FtRNKna5ScES4F79vWPhR6jceby44ixc6W7g+="),
            ("用戶-xy", '密碼" \\𐀀之外✓', "975d4d67bcd8802bcfac61609708b996",
             "7b9fc34eaeba9b39be85412b14f14f72c7a65c1a",
             "hmndibWfCdY+4q5pS761p9PbXaFqvhS9pwY0W+NbEtA5lXFG8f4mPYTCI8b5P4Ci2FGr1Nv11UozYgwghONvtz1o7mvITdU1nh8/zDPhkE7DP2uV0YelLTmvZ5YGVuBOqLstLL9v3/4="),
        ]
        for user, secret, md5, sha1, info in cases:
            result = protocol._login_params(user, secret, "198.51.100.30", "1", "", "0123456789abcdef" * 4)
            self.assertEqual((result["password"], result["chksum"], result["info"]), ("{MD5}" + md5, sha1, "{SRBX1}" + info))

    def test_two_outages_and_connection_reuse(self):
        with portal() as fixture:
            for _ in range(2):
                fixture.online = False
                before = len(fixture.ports)
                self.assertEqual(self.login(fixture), "Authenticated")
                self.assertEqual(len(fixture.ports), before + 1)
                self.assertEqual(self.login(fixture), "AlreadyOnline")
            self.assertEqual(len(fixture.logins), 2)
            self.assertEqual(fixture.calls.count("/cgi-bin/srun_portal"), 2)
            self.assertNotIn("/cgi-bin/rad_user_dm", fixture.calls)

    def test_quiet_and_status(self):
        with portal() as fixture:
            self.assertEqual(self.login(fixture, lambda: "QuietHours"), "QuietHours")
            self.assertEqual(fixture.calls, [])
            self.assertEqual(protocol.status(fixture.profile), "offline")
            fixture.online = True
            self.assertEqual(protocol.status(fixture.profile), "online")
            self.assertEqual(set(fixture.calls), {"/cgi-bin/rad_user_info"})

    def test_lookup_deadline(self):
        release = threading.Event()
        try:
            with patch("socket.getaddrinfo", side_effect=lambda *args, **kwargs: (release.wait(1), [])[1]):
                with self.assertRaises(TimeoutError):
                    protocol._connect(("fixture.invalid", 80), 0.03)
        finally:
            release.set()

    def test_bounded_public_probes(self):
        with portal() as fixture, portal() as other:
            origin = fixture.profile["url"].rsplit("/", 1)[0]
            fixture.other_origin = other.profile["url"].rsplit("/", 1)[0]
            self.assertTrue(protocol.probe(origin + "/generate_204", 204, b""))
            self.assertTrue(protocol.probe(origin + "/connecttest.txt", 200, b"Microsoft Connect Test"))
            self.assertFalse(protocol.probe(origin + "/connecttest.txt", 200, b"Microsoft"))
            self.assertFalse(protocol.probe(origin + "/generate_204", 200, b""))
            self.assertFalse(protocol.probe(origin + "/oversize", 200, b"x" * 64))
            self.assertFalse(protocol.probe(origin + "/redirect", 204, b""))
            self.assertEqual(other.calls, [])
            before = list(fixture.calls)
            self.assertFalse(protocol.probe(origin + "/logout", 200, b""))
            self.assertFalse(protocol.probe(origin + "/connecttest.txt?secret=x", 200, b""))
            self.assertFalse(protocol.probe(origin + "/oversize", 200, b"x" * 65))
            self.assertEqual(fixture.calls, before)
        release = threading.Event()
        try:
            with patch("socket.getaddrinfo", side_effect=lambda *a, **kw: (release.wait(1), [])[1]), \
                    patch.object(protocol, "_TIMEOUT", 0.03):
                self.assertFalse(protocol.probe("https://fixture.invalid/test", 204, b""))
        finally:
            release.set()

    def test_refusals_and_preflight_retry(self):
        cases = {"bad-form": "PortalChanged", "captcha": "CaptchaRequired", "unavailable-captcha": "LoginNotSubmitted",
                 "agreement": "AgreementRequired", "sso": "UnsupportedPortal", "dual": "UnsupportedPortal",
                 "otp": "UnsupportedPortal", "race": "AlreadyOnline"}
        for mode, expect in cases.items():
            with self.subTest(mode=mode), portal() as fixture:
                fixture.mode = mode
                self.assertEqual(self.login(fixture), expect)
                self.assertEqual(fixture.logins, [])
                self.assertNotIn("/v1/srun_portal_agree_bind", fixture.calls)
        with portal() as fixture:
            fixture.mode = "second-page"
            self.assertEqual(self.login(fixture), "Authenticated")
            self.assertEqual(fixture.docs, 2)

    def test_two_origins_and_ac_types(self):
        with portal(37) as first, portal("037") as second:
            for fixture in (first, second):
                fixture.mode = "classic"
                fixture.profile["url"] += "?ac_id=37"
                self.assertEqual(self.login(fixture), "Authenticated")
                self.assertEqual(fixture.logins[0]["ac_id"], str(fixture.ac))
                self.assertEqual(fixture.logins[0]["ip"], "198.51.100.30")
            self.assertNotEqual(first.logins[0]["info"], second.logins[0]["info"])
            first.online = False
            first.mode = "cross-origin"
            first.other_origin = second.profile["url"].rsplit("/", 1)[0]
            count = len(second.calls)
            self.assertEqual(self.login(first), "UnsupportedPortal")
            self.assertEqual(len(second.calls), count)
            first.mode = "normal"
            first.profile["url"] = first.profile["url"].replace("ac_id=37", "ac_id=8")
            self.assertEqual(self.login(first), "AcIdMismatch")

    def test_guard_after_challenge_and_login_reply(self):
        with portal() as fixture:
            self.assertEqual(self.login(fixture, lambda: "AccountChanged" if fixture.challenge_seen else True), "AccountChanged")
            self.assertEqual(fixture.logins, [])
            fixture.mode = "reject"
            self.assertEqual(self.login(fixture, lambda: "SchoolChanged" if fixture.logins else True), "SchoolChanged")
            self.assertEqual(len(fixture.logins), 1)
            self.assertNotIn("/cgi-bin/rad_user_dm", fixture.calls)

    def test_concurrent_and_failure_responses(self):
        with portal() as fixture, concurrent.futures.ThreadPoolExecutor() as executor:
            fixture.mode = "slow"
            first = executor.submit(self.login, fixture)
            self.assertTrue(fixture.waiting.wait(1.5))
            self.assertEqual(self.login(fixture), "CheckInProgress")
            fixture.release.set()
            self.assertEqual(first.result(3), "Authenticated")
            self.assertEqual(len(fixture.logins), 1)
        for mode, expect in (("reject", "CredentialRejected"), ("locked", "AccountLocked"),
                             ("unconfirmed", "SubmittedUnconfirmed"), ("redirect", "SubmittedUnconfirmed")):
            with self.subTest(mode=mode), portal() as fixture, patch.object(protocol, "_CONFIRM_SECONDS", 0):
                fixture.mode = mode
                self.assertEqual(self.login(fixture), expect)
                self.assertEqual(len(fixture.logins), 1)
                self.assertNotIn("/unexpected", fixture.calls)


if __name__ == "__main__":
    unittest.main()
