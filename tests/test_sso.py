"""The SSO module: the one place that says whether the student is signed in and how sites take it over.

The fake sites below follow the shapes recorded with a real login in `references/login.md`.
"""

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _sso_fakes  # noqa: E402
from snu_core import auth, cli, mcp_server, paths, security, sso  # noqa: E402

STATE = {"cookies": [
    {"name": "JSESSIONID", "value": "s1", "domain": "nsso.snu.ac.kr", "path": "/"},
    {"name": "pni_token", "value": "t1", "domain": ".snu.ac.kr", "path": "/"},
    {"name": "PHPSESSID", "value": "lib", "domain": "lib.snu.ac.kr", "path": "/"},
]}

FRM_SSO = ('<form name="frmSSO" method="post" action="https://nsso.snu.ac.kr/sso/usr/login/link">'
           '<input type="hidden" name="agt_id" value="a"></form><script>document.frmSSO.submit();</script>')


def back_to(url):
    return (f'<form name="loginForm" method="post" action="{url}"><input type="hidden" name="pni_data" value="TOKEN">'
            '<input type="hidden" name="pni_login_type" value="x"></form>')


LOGIN_VIEW = ("https://nsso.snu.ac.kr/sso/usr/snu/mfa/login/view", '<input type="password" name="pw">')


class _Resp(io.BytesIO):
    def __init__(self, url, body):
        super().__init__(body.encode())
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeWeb:
    """Routes requests by (method, url without query) to (final url, body) or an exception."""

    def __init__(self, routes):
        self.routes = routes
        self.seen = []  # (method, url, referer, data)

    def build(self, *handlers, **kw):
        self.allowed = kw.get("allowed_hosts")
        web = self

        class Opener:
            def open(self, req, timeout=None):
                key = (req.get_method(), req.full_url.split("?")[0])
                web.seen.append((req.get_method(), req.full_url, req.get_header("Referer"), req.data))
                got = web.routes.get(key)
                if got is None:
                    raise AssertionError(f"unexpected request {key}")
                if isinstance(got, Exception):
                    raise got
                if callable(got):
                    got = got(req)
                return _Resp(*got)

        return Opener()


class _Data(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        p = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._tmp.name})
        p.start()
        self.addCleanup(p.stop)
        paths.write_private_json(paths.browser_state_file(), STATE)

    def web(self, routes):
        w = FakeWeb(routes)
        p = mock.patch.object(security, "build_safe_opener", side_effect=w.build)
        p.start()
        self.addCleanup(p.stop)
        return w


MY = "https://my.snu.ac.kr/SSOService.do"
LINK = "https://nsso.snu.ac.kr/sso/usr/login/link"


class ProbeTest(_Data):
    def test_token_handed_back_means_alive(self):
        self.web({("GET", MY): (MY, FRM_SSO), ("POST", LINK): (LINK, back_to(MY))})
        self.assertEqual(sso.check()["state"], sso.ALIVE)

    def test_login_screen_means_signed_out(self):
        self.web({("GET", MY): (MY, FRM_SSO), ("POST", LINK): LOGIN_VIEW})
        self.assertEqual(sso.check()["state"], sso.SIGNED_OUT)

    def test_anything_else_is_unknown_never_signed_out(self):
        for routes in (
            {("GET", MY): (MY, "<html>점검 중</html>")},
            {("GET", MY): urllib.error.URLError("down")},
            {("GET", MY): (MY, FRM_SSO), ("POST", LINK): (LINK, "<html>?</html>")},
        ):
            self.web(routes)
            self.assertEqual(sso.check()["state"], sso.UNKNOWN)

    def test_only_sso_cookies_are_sent(self):
        w = self.web({("GET", MY): (MY, FRM_SSO), ("POST", LINK): (LINK, back_to(MY))})
        sso.check()
        self.assertEqual(w.allowed, {"my.snu.ac.kr", "nsso.snu.ac.kr"})
        self.assertNotIn("lib", json.dumps([c for c in sso.saved_cookies()]))

    def test_no_saved_login_is_signed_out_without_a_request(self):
        paths.write_private_json(paths.browser_state_file(), {"cookies": []})
        w = self.web({})
        self.assertEqual(sso.check()["state"], sso.SIGNED_OUT)
        self.assertEqual(w.seen, [])

    def test_every_check_asks_the_server(self):
        # a kept answer could belong to an older moment or to another login
        w = self.web({("GET", MY): (MY, FRM_SSO), ("POST", LINK): (LINK, back_to(MY))})
        sso.check()
        sso.check()
        self.assertEqual(len(w.seen), 4)

    def test_unreadable_saved_login_is_unknown_not_signed_out(self):
        w = self.web({})
        paths.browser_state_file().write_text("{broken", encoding="utf-8")
        self.assertEqual(sso.check()["state"], sso.UNKNOWN)
        with self.assertRaises(sso.CheckFailed):
            sso.saved_cookies()
        self.assertEqual(w.seen, [])

    def test_cookies_actually_sent_are_the_sso_ones(self):
        # through the real cookie handling: the library cookie in the same file never goes out
        sent = []

        class Opener:
            def __init__(self, cookie_proc):
                self.cookie_proc = cookie_proc

            def open(self, req, timeout=None):
                self.cookie_proc.http_request(req)
                sent.append((urllib.parse.urlsplit(req.full_url).hostname, req.get_header("Cookie") or ""))
                if req.get_method() == "GET":
                    return _Resp(MY, FRM_SSO)
                return _Resp(LINK, back_to(MY))

        def build(*handlers, **kw):
            proc = next(h for h in handlers if isinstance(h, urllib.request.HTTPCookieProcessor))
            return Opener(proc)

        with mock.patch.object(security, "build_safe_opener", side_effect=build):
            self.assertEqual(sso.check()["state"], sso.ALIVE)
        self.assertEqual([h for h, _ in sent], ["my.snu.ac.kr", "nsso.snu.ac.kr"])
        self.assertTrue(all("PHPSESSID" not in c for _, c in sent))
        self.assertIn("JSESSIONID=s1", sent[1][1])


SITE = "https://site.snu.ac.kr"


def relay_site(**kw):
    return sso.Site(key="t", name="시험 사이트", hosts=frozenset({"site.snu.ac.kr"}),
                    start=lambda w: w.fetch(f"{SITE}/SSOService.do"),
                    done=lambda w, p: p.path == "/home", **kw)


class EnterTest(_Data):
    def test_relay_there_and_back(self):
        w = self.web({
            ("GET", f"{SITE}/SSOService.do"): (f"{SITE}/SSOService.do", FRM_SSO),
            ("POST", LINK): (LINK, back_to(f"{SITE}/SSOService.do")),
            ("POST", f"{SITE}/SSOService.do"): (f"{SITE}/home", "<html>환영</html>"),
        })
        cookies = sso.enter(relay_site())
        self.assertIsInstance(cookies, list)
        self.assertEqual(w.allowed, {"site.snu.ac.kr", "nsso.snu.ac.kr"})
        # every step after the first carries a Referer as a browser would: across sites only the
        # origin, so nothing in an address's query travels to the next site
        self.assertEqual([s[2] for s in w.seen], [None, f"{SITE}/", "https://nsso.snu.ac.kr/"])
        self.assertIn(b"pni_data=TOKEN", w.seen[2][3])

    def test_login_screen_on_the_way_is_a_new_login(self):
        self.web({("GET", f"{SITE}/SSOService.do"): (f"{SITE}/SSOService.do", FRM_SSO), ("POST", LINK): LOGIN_VIEW})
        with self.assertRaises(sso.SignedOut):
            sso.enter(relay_site())

    def test_passni_error_code_is_judged_by_the_sso(self):
        page = "<script>var err_code = 'EOP001'; if (err_code != '') { location.href = '/passni/sso/error.php'; } else { document.location.href = '/ok'; }</script>"
        for fake, err in ((_sso_fakes.alive, sso.SiteRefused), (_sso_fakes.signed_out, sso.SignedOut),
                          (lambda: _sso_fakes.sso_says(sso.UNKNOWN), sso.CheckFailed)):
            self.web({("GET", f"{SITE}/SSOService.do"): (f"{SITE}/passni/sso/spLoginData.php", page)})
            with self.subTest(err=err.__name__), fake(), self.assertRaises(err) as ctx:
                sso.enter(relay_site())
            if err is sso.SiteRefused:
                self.assertIn("EOP001", str(ctx.exception))

    def test_passni_success_branch_is_taken_not_the_first_address(self):
        page = "<script>var err_code = ''; if (err_code != '') { location.href = '/passni/sso/error.php'; } else { document.location.href = '/home'; }</script>"
        self.web({
            ("GET", f"{SITE}/SSOService.do"): (f"{SITE}/passni/sso/spLoginData.php", page),
            ("GET", f"{SITE}/home"): (f"{SITE}/home", "ok"),
        })
        sso.enter(relay_site())

    def test_form_whose_target_the_script_sets(self):
        page = ('<form name="loginForm" method="post" action=""><input type="hidden" name="paramFrom" value="/x"></form>'
                "<script>$('form[name=loginForm]').attr('action', '/SSOService.do').submit();</script>")
        self.web({
            ("GET", f"{SITE}/start"): (f"{SITE}/start", page),
            ("POST", f"{SITE}/SSOService.do"): (f"{SITE}/home", "ok"),
        })
        site = sso.Site(key="t", name="시험", hosts=frozenset({"site.snu.ac.kr"}), start=lambda w: w.fetch(f"{SITE}/start"),
                        done=lambda w, p: p.path == "/home", auto_forms=("loginForm",))
        sso.enter(site)

    def test_a_hop_off_the_allowed_hosts_is_refused(self):
        evil = '<form name="frmSSO" method="post" action="https://evil.example/steal"><input name="a" value="1"></form>'
        page = '<form name="ssoLoginForm" method="post" action="https://evil.example/x"></form>'
        self.web({("GET", f"{SITE}/SSOService.do"): (f"{SITE}/SSOService.do", page + evil)})
        with _sso_fakes.alive(), self.assertRaises(sso.SiteRefused):
            sso.enter(relay_site(auto_forms=("ssoLoginForm",)))  # not followed; the walk stops instead

    def test_stuck_walk_is_decided_by_the_sso(self):
        routes = {("GET", f"{SITE}/SSOService.do"): (f"{SITE}/SSOService.do", "<html>점검 중</html>")}
        for fake, err in ((_sso_fakes.alive, sso.SiteRefused), (_sso_fakes.signed_out, sso.SignedOut)):
            self.web(routes)
            with fake(), self.assertRaises(err):
                sso.enter(relay_site())
        self.web(routes)
        with _sso_fakes.sso_says(sso.UNKNOWN), self.assertRaises(sso.CheckFailed):
            sso.enter(relay_site())

    def test_network_trouble_is_not_a_login_problem(self):
        self.web({("GET", f"{SITE}/SSOService.do"): urllib.error.URLError("timed out")})
        with self.assertRaises(RuntimeError) as ctx:
            sso.enter(relay_site())
        self.assertNotIsInstance(ctx.exception, (auth.AuthRequiredError, sso.SiteRefused))

    def test_no_saved_login(self):
        paths.write_private_json(paths.browser_state_file(), {"cookies": []})
        with self.assertRaises(sso.SignedOut):
            sso.enter(relay_site())


LIB = "https://lib.snu.ac.kr"
SIGNED_IN_HOME = '<script>var gourl = "https://snu-primo.hosted.exlibrisgroup.com/pds?func=remote-login";</script>'
SP_LINK = '<a href="/passni/sso/spLogin.php?returl=https%3A%2F%2Flib.snu.ac.kr%2Flogin%2F%3Flogintype%3Dsso&amp;x=1">통합 로그인</a>'


class LibraryHomeTest(_Data):
    """The proxy's homepage login, as traced with a real login (homepage cookies removed)."""

    def test_already_signed_in_costs_one_request(self):
        w = self.web({("GET", f"{LIB}/login/"): (f"{LIB}/login/", SIGNED_IN_HOME)})
        sso.enter(sso.LIB_HOME)
        self.assertEqual(len(w.seen), 1)

    def test_signed_out_homepage_follows_the_sso_link(self):
        data_page = "<script>var err_code = ''; if (err_code != '') { location.href = '/passni/sso/error.php'; } else { document.location.href = '/login/?logintype=sso'; }</script>"
        w = self.web({
            ("GET", f"{LIB}/login/"): lambda req: (req.full_url, SIGNED_IN_HOME if "logintype=sso" in req.full_url else SP_LINK),
            ("GET", f"{LIB}/passni/sso/spLogin.php"): (f"{LIB}/passni/sso/spLogin.php", FRM_SSO),
            ("POST", LINK): (LINK, back_to(f"{LIB}/passni/sso/spLoginData.php")),
            ("POST", f"{LIB}/passni/sso/spLoginData.php"): (f"{LIB}/passni/sso/spLoginData.php", data_page),
        })
        sso.enter(sso.LIB_HOME)
        self.assertEqual([m for m, *_ in w.seen], ["GET", "GET", "POST", "POST", "GET"])
        self.assertIn("&x=1", w.seen[1][1])  # the link's &amp; read as &


class _Browser:
    def __init__(self, urls, prompt=False):
        self.urls, self.prompt = list(urls), prompt

    def get_url(self):
        return self.urls.pop(0) if len(self.urls) > 1 else self.urls[0]

    def eval_js(self, *_a, **_k):
        return self.prompt


class SettleBrowserTest(_Data):
    def _settle(self, b, **kw):
        return sso.settle_browser(b, "시험", wait=lambda _s: None, **kw)

    def test_passes_relays_and_returns_the_page(self):
        b = _Browser([LINK, "https://site.snu.ac.kr/home"])
        self.assertEqual(self._settle(b), "https://site.snu.ac.kr/home")

    def test_login_screen_or_fields_are_confirmed_with_the_sso(self):
        for b in (_Browser(["https://nsso.snu.ac.kr/sso/usr/snu/mfa/login/view"]), _Browser([LINK], prompt=True)):
            with _sso_fakes.signed_out(), self.assertRaises(sso.SignedOut):
                self._settle(b)
        # the SSO says alive: the browser didn't take the saved cookies, the login is fine
        with _sso_fakes.alive(), self.assertRaises(auth.BrowserUnavailableError):
            self._settle(_Browser(["https://nsso.snu.ac.kr/sso/usr/snu/mfa/login/view"]))

    def test_stuck_on_a_hand_off_step_is_judged_by_the_sso(self):
        handoff = lambda host, path: host == "lib.snu.ac.kr" and path.startswith("/login")  # noqa: E731
        for fake, err in ((_sso_fakes.alive, sso.SiteRefused), (_sso_fakes.signed_out, sso.SignedOut)):
            with self.subTest(err=err.__name__), fake(), self.assertRaises(err):
                self._settle(_Browser([f"{LIB}/login/"]), handoff=handoff)


class LibraryProxyTest(_Data):
    """Library pages through the off-campus proxy: the homepage login is mended only when it ended."""

    PROXY = "https://libproxy.snu.ac.kr/link.n2s?url=https://journal.example/"

    class Browser:
        def __init__(self, landings):
            self.landings, self.opened, self.loaded = list(landings), [], 0
            self.cur = ""

        def open_url(self, url, wait_sec=0):
            self.opened.append(url)
            self.cur = self.landings.pop(0)

        def get_url(self):
            return self.cur

        def eval_js(self, expr, *a, **k):
            return "spLogin.php" in expr and self.cur.startswith("https://lib.snu.ac.kr/login")

        def load_state(self, fp):
            self.loaded += 1
            return True

        def wait(self, _s):
            pass

    def test_signed_in_homepage_needs_nothing_more(self):
        from snu_core import library

        b = self.Browser(["https://journal-example.libproxy.snu.ac.kr/"])
        with mock.patch.object(library, "_library_home_session", side_effect=AssertionError("not needed")):
            self.assertIn("libproxy", library._open_library_page(b, self.PROXY, "시험"))
        self.assertEqual(len(b.opened), 1)

    def test_ended_homepage_login_is_mended_and_the_page_reopened(self):
        from snu_core import library

        b = self.Browser(["https://lib.snu.ac.kr/login/?returl=x", "https://journal-example.libproxy.snu.ac.kr/"])
        with mock.patch.object(library, "_library_home_session") as mend, _sso_fakes.no_network_probe():
            self.assertIn("libproxy", library._open_library_page(b, self.PROXY, "시험"))
        mend.assert_called_once()
        self.assertEqual((len(b.opened), b.loaded), (2, 1))

    def test_still_stopped_after_mending_is_judged_by_the_sso(self):
        from snu_core import library

        b = self.Browser(["https://lib.snu.ac.kr/login/", "https://lib.snu.ac.kr/login/"])
        with mock.patch.object(library, "_library_home_session"), _sso_fakes.alive(), self.assertRaises(sso.SiteRefused):
            library._open_library_page(b, self.PROXY, "시험")


def _der_int(n):
    b = n.to_bytes((n.bit_length() + 8) // 8 or 1, "big")
    return b"\x02" + _der_len(len(b)) + b


def _der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _test_key():
    p, q, e = 2**521 - 1, 2**607 - 1, 65537  # two known (Mersenne) primes: a key only for this test
    n, d = p * q, pow(e, -1, (p - 1) * (q - 1))
    body = b"".join(_der_int(x) for x in (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)))
    der = b"\x30" + _der_len(len(body)) + body
    pem = "-----BEGIN RSA PRIVATE KEY-----" + base64.b64encode(der).decode() + "-----END RSA PRIVATE KEY-----"
    return n, e, pem


class EtlCryptTest(unittest.TestCase):
    def test_decrypts_what_jsencrypt_would(self):
        n, e, pem = _test_key()
        k = (n.bit_length() + 7) // 8
        msg = b"one-time"
        block = b"\x00\x02" + b"\x07" * (k - 3 - len(msg)) + b"\x00" + msg
        cipher = base64.b64encode(pow(int.from_bytes(block, "big"), e, n).to_bytes(k, "big")).decode()
        self.assertEqual(sso.rsa_pkcs1_decrypt(cipher, pem), "one-time")

    def _enc(self, block):
        n, e, pem = _test_key()
        k = (n.bit_length() + 7) // 8
        return base64.b64encode(pow(int.from_bytes(block, "big"), e, n).to_bytes(k, "big")).decode(), pem, k

    def test_short_padding_cut_key_and_wrong_length_are_refused(self):
        n, _, pem = _test_key()
        k = (n.bit_length() + 7) // 8
        cipher, pem, k = self._enc(b"\x00\x02" + b"\x07" * 3 + b"\x00" + b"m" * (k - 6))  # 3 padding bytes < 8
        with self.assertRaises(ValueError):
            sso.rsa_pkcs1_decrypt(cipher, pem)
        body = pem.split("-----")[2]
        cut = "-----BEGIN RSA PRIVATE KEY-----" + body[: len(body) // 3] + "-----END RSA PRIVATE KEY-----"
        for bad_pem in (cut, "-----BEGIN RSA PRIVATE KEY-----MAQ=-----END RSA PRIVATE KEY-----"):
            with self.assertRaises(ValueError):
                sso.rsa_pkcs1_decrypt(cipher, bad_pem)
        with self.assertRaises(ValueError):
            sso.rsa_pkcs1_decrypt(base64.b64encode(b"\x01" * (k - 1)).decode(), pem)

    def test_garbage_is_refused(self):
        _, _, pem = _test_key()
        with self.assertRaises(ValueError):
            sso.rsa_pkcs1_decrypt(base64.b64encode(b"\x01\x02").decode(), pem)
        with self.assertRaises(ValueError):
            sso.rsa_pkcs1_decrypt("AAAA", "-----BEGIN RSA PRIVATE KEY-----AAAA-----END RSA PRIVATE KEY-----")


class SessionCacheTest(_Data):
    def test_a_session_is_kept_for_the_login_it_came_from(self):
        cache = sso.SessionCache(lambda: Path(self._tmp.name) / "site.json", lambda c: True)
        fp = sso.fingerprint()
        cache.save([{"name": "S", "value": "1", "domain": "site.snu.ac.kr"}], fp)
        self.assertEqual(cache.load()[0]["value"], "1")
        paths.write_private_json(paths.browser_state_file(), {"cookies": [dict(STATE["cookies"][1], value="t2")]})
        self.assertIsNone(cache.load())  # another login
        cache.save([{"name": "S", "value": "2", "domain": "site.snu.ac.kr"}], fp)  # opened from the old one
        self.assertIsNone(cache.load())

    def test_session_errors_are_let_through_partial_answers(self):
        for exc in (sso.SignedOut("x"), sso.SiteRefused("s", "d"), sso.CheckFailed("x")):
            self.assertIsInstance(exc, sso.SESSION_ERRORS)


class FrontEndTest(_Data):
    def _cli(self, exc):
        args = type("A", (), {"func": staticmethod(lambda a: (_ for _ in ()).throw(exc)), "json": False, "module": "mysnu"})()
        parser = mock.Mock()
        parser.parse_args.return_value = args
        err = io.StringIO()
        with mock.patch.object(cli, "build_parser", return_value=parser), contextlib.redirect_stderr(err):
            code = cli.main([])
        return code, err.getvalue()

    def test_three_answers_on_the_command_line(self):
        self.assertEqual(self._cli(sso.SignedOut(sso.RELOGIN_MESSAGE))[0], 3)
        code, out = self._cli(sso.SiteRefused("마이스누 학사정보", "세션을 받지 못했어"))
        self.assertEqual(code, 1)
        self.assertIn("[사이트 문제]", out)
        self.assertIn("다시 로그인할 필요는 없어", out)
        code, out = self._cli(sso.CheckFailed("확인 못 함"))
        self.assertEqual(code, 1)
        self.assertIn("[확인 불가]", out)

    def test_three_answers_over_mcp(self):
        spec = mock.Mock(schema={"type": "object", "properties": {}, "additionalProperties": False}, returns_images=False,
                         access_tier="public", read_only=True, destructive=False)
        for exc, label in ((sso.SignedOut("x"), "[재로그인 필요]"), (sso.SiteRefused("s", "d"), "[사이트 문제]"), (sso.CheckFailed("x"), "[확인 불가]")):
            spec.handler = mock.Mock(side_effect=exc)
            with mock.patch.dict(mcp_server.TOOL_MAP, {"career_my": spec}):
                res = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "career_my", "arguments": {}}})
            self.assertTrue(res["result"]["content"][0]["text"].startswith(label))


class NoBrowserForSitesTest(_Data):
    def test_site_sessions_never_open_a_browser(self):
        from snu_core import career, extracurricular, mysnu, sugang_account

        with mock.patch("snu_core.adapters.browser.get_browser_adapter", side_effect=AssertionError("browser")), \
                mock.patch.object(sso, "enter", side_effect=sso.SignedOut("x")):
            for mod in (mysnu, career, sugang_account, extracurricular):
                with self.assertRaises(sso.SignedOut):
                    mod._establish_cookies()


if __name__ == "__main__":
    unittest.main()
