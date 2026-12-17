"""Library token renewal without a browser.

Primo's own "silent login" asks the Ex Libris login relay (PDS), which answers from its own session
cookie without the SNU SSO. Done over plain HTTP that takes well under a second instead of a headless
browser's 15-60 s, needs no Chrome, and keeps working after the school ends the SSO session as long
as the relay's session lives. Any unexpected hop falls back to the browser path.
"""

from __future__ import annotations

import contextlib
import http.cookiejar
import io
import json
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from snu_core import auth, paths, security

PRIMO = "https://snu-primo.hosted.exlibrisgroup.com"
PDS = "https://apac-pds.hosted.exlibrisgroup.com"
LOGIN_ID = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"


def jwt_for(user: str, **claims) -> str:
    import base64

    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

    return f"{part({'alg': 'none'})}.{part({'user': user, 'exp': 4102444800, **claims})}.sig"


TOKEN = jwt_for("student-a")
GOTO = (
    f"{PDS}/goto/logon/https://snu-primo.hosted.exlibrisgroup.com:443/primo_library/libweb/pdsLogin"
    "?targetURL=x&amp;section=overview&amp;lang=ko_KR&amp;from-new-ui=1&amp;authenticationProfile=82SNUProfile"
    "&amp;pds_handle=1234"
)
ACCOUNT = f"{PRIMO}/primo-explore/account?vid=82SNU&section=overview&lang=ko_KR&loginId={LOGIN_ID}"

STATE = {
    "cookies": [
        {"name": "PDS_HANDLE", "value": "old", "domain": ".hosted.exlibrisgroup.com", "path": "/", "secure": True},
        {"name": "JSESSIONID", "value": "sso", "domain": "nsso.snu.ac.kr", "path": "/", "secure": True},
    ],
    "origins": [],
}


class _Resp(io.BytesIO):
    def __init__(self, url: str, body: str):
        super().__init__(body.encode())
        self._url = url
        self.status = 200

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _FakeSite:
    """Plays the relay: each request URL maps to (final URL after redirects, body)."""

    def __init__(self, pds_body: str | None = None, account: str = ACCOUNT, token: str = TOKEN):
        self.pds_body = pds_body if pds_body is not None else f"<script>location = '{GOTO}';</script>"
        self.account = account
        self.token = token
        self.urls: list[str] = []
        self.jar: http.cookiejar.CookieJar | None = None

    def build(self, *handlers, **kw):
        for h in handlers:
            if isinstance(h, urllib.request.HTTPCookieProcessor):
                self.jar = h.cookiejar
        self.allowed_hosts = kw.get("allowed_hosts")
        site = self

        class Opener:
            def open(self, req, timeout=None):
                return site.respond(req.full_url)

        return Opener()

    def respond(self, url: str) -> _Resp:
        self.urls.append(url)
        if "/primoExploreLogin" in url:
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            assert q["authenticationProfile"] == ["Profile 1"], q["authenticationProfile"]  # 82SNUProfile tokens get 401s
            assert q["isSilent"] == ["false"]
            return _Resp(f"{PDS}/pds?func=load-login&calling_system=primo&institute=82SNU&lang=kor&url=x", self.pds_body)
        if url.startswith(f"{PDS}/goto/logon/"):
            assert "&amp;" not in url
            assert self.jar is not None
            self.jar.set_cookie(http.cookiejar.Cookie(
                0, "PDS_HANDLE", "new", None, False, ".hosted.exlibrisgroup.com", True, True, "/", True, True,
                None, False, None, None, {}))
            return _Resp(self.account, "<html>primo</html>")
        if "/loginJwtCache/" in url:
            return _Resp(url, f'"{self.token}"')
        raise AssertionError(f"unexpected request {url}")


class _Dir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.state_fp = self.dir / "browser_state.json"
        self.auth_fp = self.dir / "auth.json"
        self.state_fp.write_text(json.dumps(STATE), encoding="utf-8")
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        st.enter_context(mock.patch.object(paths, "get_data_dir", return_value=self.dir))
        st.enter_context(mock.patch.object(paths, "browser_state_file", return_value=self.state_fp))
        st.enter_context(mock.patch.object(paths, "auth_file", return_value=self.auth_fp))
        st.enter_context(mock.patch.object(paths, "browser_operation_lock", contextlib.nullcontext))

    def _run(self, site: _FakeSite, verified: bool = True):
        with mock.patch.object(security, "build_safe_opener", side_effect=site.build), \
                mock.patch.object(auth, "verify_candidate_user_jwt", return_value={"user": "u"} if verified else None):
            return auth._primo_jwt_over_http(self.state_fp)


class SilentLoginTest(_Dir):
    def test_token_from_the_relay_session(self):
        site = _FakeSite()
        got = self._run(site)
        self.assertIsNotNone(got)
        tok, cookies = got
        self.assertEqual(tok, TOKEN)
        self.assertTrue(site.urls[-1].startswith(f"{auth.PRIMO_REST}/v1/loginJwtCache/{LOGIN_ID}?"))
        self.assertEqual(site.allowed_hosts, {"snu-primo.hosted.exlibrisgroup.com", "apac-pds.hosted.exlibrisgroup.com",
                                              "lib.snu.ac.kr", "library.snu.ac.kr", "nsso.snu.ac.kr"})
        pds = [c for c in cookies if c["name"] == "PDS_HANDLE"]
        self.assertEqual([c["value"] for c in pds], ["new"])  # the relay's renewed handle replaces the old one
        self.assertTrue(any(c["name"] == "JSESSIONID" and c["domain"] == "nsso.snu.ac.kr" for c in cookies))

    def test_every_renewal_uses_a_new_url(self):
        # CloudFront caches the pdsLogin redirect: a repeated URL brings back a used loginId (null token)
        first, second = _FakeSite(), _FakeSite()
        self._run(first)
        self._run(second)
        self.assertNotEqual(first.urls[0], second.urls[0])
        target = urllib.parse.parse_qs(urllib.parse.urlparse(first.urls[0]).query)["target-url"][0]
        self.assertTrue(target.startswith(auth.PRIMO_ACCOUNT_URL + "&snu_nonce="))

    def test_relay_pointing_off_the_login_hosts(self):
        site = _FakeSite(pds_body="<script>location = 'https://evil.example/login?returl=x';</script>")
        self.assertIsNone(self._run(site))
        self.assertFalse(any("evil.example" in u for u in site.urls))

    def test_no_redirect_script(self):
        self.assertIsNone(self._run(_FakeSite(pds_body="<html>로그인</html>")))

    def test_back_without_login_id(self):
        self.assertIsNone(self._run(_FakeSite(account=f"{PRIMO}/primo-explore/account?vid=82SNU")))

    def test_odd_login_id_is_not_sent(self):
        site = _FakeSite(account=f"{PRIMO}/primo-explore/account?loginId=../../x")
        self.assertIsNone(self._run(site))
        self.assertFalse(any("loginJwtCache" in u for u in site.urls))

    def test_token_that_does_not_open_the_account(self):
        self.assertIsNone(self._run(_FakeSite(), verified=False))

    def test_blocked_hop_falls_back(self):
        site = _FakeSite()

        def blocked(url):
            raise security.SecurityPolicyError("redirect off the allowed hosts")

        site.respond = blocked
        self.assertIsNone(self._run(site))

    def test_network_error_falls_back(self):
        site = _FakeSite()

        def down(url):
            raise urllib.error.URLError("down")

        site.respond = down
        self.assertIsNone(self._run(site))


LIB = "https://lib.snu.ac.kr"
PDS_HANDOFF = (
    "<html><body onload='document.forms[0].submit()'><form method=\"get\" action=\"https://library.snu.ac.kr/user/login\">"
    "<input name=\"pds_handle\" value=\"GUEST\"><input name=\"url\" value=\"x\"></form></body></html>"
)
# the homepage writes a raw `&section=` into its hand-off URL: it must not be read as the `&sect` entity
GOURL_PAGE = '<script>var gourl = "https://snu-primo.hosted.exlibrisgroup.com/pds?func=remote-login&id=x&section=overview&url=y"; setTimeout("RedirectURL()", 10);</script>'
LIB_LOGIN = f'<a href="/passni/sso/spLogin.php?returl=https%3A%2F%2Flib.snu.ac.kr%2Flogin%2F%3Flogintype%3Dsso">통합 로그인</a>'
SP_LOGIN = ('<body onload="document.frmSSO.submit();"><form name="frmSSO" method="post" action="https://nsso.snu.ac.kr/sso/usr/login/link">'
            '<input type="hidden" name="agt_id" value="lib"></form></body>')
NSSO_OK = ('<body onload="document.forms[0].submit();"><form method="post" action="https://lib.snu.ac.kr/passni/sso/spLoginData.php">'
           '<input type="hidden" name="pni_data" value="d"></form></body>')
NSSO_LOGIN = '<form><input type="text" id="login_id"><input type="password" name="pw"></form>'


def sso_answer(err: str) -> str:
    return (f"<script>function fSSOInitialize() {{ var err_code = '{err}'; if (err_code != '') {{ location.href = '/passni/sample/error.php'; }}"
            " else { document.location.href = '/login/?logintype=sso&returl=x'; } }</script><body onload=\"fSSOInitialize();\">")


GUEST_TOKEN = jwt_for("anonymous", userGroup="GUEST")
REMOTE_LOGIN_PAGE = (
    "<script>location = 'https://snu-primo.hosted.exlibrisgroup.com/goto/logon/https://lib.snu.ac.kr/login/"
    "?cleanprimo=Y&amp;returl=r&amp;pds_handle=H';</script>"
)
GOURL_TO_PDSLOGIN = '<script>var gourl = "https://snu-primo.hosted.exlibrisgroup.com:443/primo_library/libweb/pdsLogin?targetURL=t&section=overview&pds_handle=H";</script>'
GOURL_TO_PDSLOGIN_NO_HANDLE = '<script>var gourl = "https://snu-primo.hosted.exlibrisgroup.com:443/primo_library/libweb/pdsLogin?targetURL=t&section=overview";</script>'


class _ChainSite:
    """PDS without a session, then the homepage, then the SSO, as the real sites answer.

    homepage: "none" (not signed in there), "hands_over" (signed in, hands the login to PDS),
    "remembers" (signed in, but thinks it already handed over: skips the hand-off -> guest token).
    """

    def __init__(self, homepage: str, sso: str = "alive"):
        self.homepage = homepage
        self.sso = sso
        self.urls: list[str] = []
        self.sent: list[tuple] = []
        self.jar = None
        self.guest = False

    def build(self, *handlers, **kw):
        self.jar = next(h.cookiejar for h in handlers if isinstance(h, urllib.request.HTTPCookieProcessor))
        site = self

        class Opener:
            def open(self, req, timeout=None):
                site.sent.append((req.full_url, req.get_method(), req.get_header("Referer")))
                return site.respond(req.full_url)

        return Opener()

    def _homepage_cookie(self) -> bool:
        return any(c.domain.lstrip(".") == "lib.snu.ac.kr" for c in self.jar)

    def respond(self, url: str) -> _Resp:
        self.urls.append(url)
        if "/primoExploreLogin" in url:
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            assert q["isSilent"] == ["false"]  # a silent login hands the homepage a GUEST handle
            return _Resp(f"{PDS}/pds?func=load-login", PDS_HANDOFF)
        if url.startswith("https://library.snu.ac.kr/user/login"):
            if self._homepage_cookie() and self.homepage == "hands_over":
                return _Resp(f"{LIB}/login/?pds_handle=&url=x", GOURL_PAGE)
            if self._homepage_cookie() and self.homepage == "remembers":
                return _Resp(f"{LIB}/login/?pds_handle=&url=x", GOURL_TO_PDSLOGIN_NO_HANDLE)
            return _Resp(f"{LIB}/login/?pds_handle=&url=x", LIB_LOGIN)
        if url.startswith(f"{LIB}/passni/sso/spLogin.php"):
            return _Resp(url, SP_LOGIN)
        if url.startswith("https://nsso.snu.ac.kr/sso/usr/login/link"):
            if self.sso == "dead":
                return _Resp("https://nsso.snu.ac.kr/sso/usr/snu/login/view", NSSO_LOGIN)
            return _Resp(url, NSSO_OK)
        if url.startswith(f"{LIB}/passni/sso/spLoginData.php"):
            return _Resp(url, sso_answer("E01" if self.sso == "refused" else ""))
        if url.startswith(f"{LIB}/login/?logintype=sso"):
            return _Resp(url, GOURL_PAGE)
        if url.startswith(f"{PRIMO}/pds?func=remote-login"):
            assert "&section=overview" in url, url
            return _Resp(url, REMOTE_LOGIN_PAGE)  # PDS served under Primo's host; its script moves on
        if url.startswith(f"{PRIMO}/goto/logon/"):
            assert "&amp;" not in url
            return _Resp(f"{LIB}/login/?cleanprimo=Y&returl=r&pds_handle=H", GOURL_TO_PDSLOGIN)
        if url.startswith(f"{PRIMO}:443/primo_library/libweb/pdsLogin"):
            self.guest = "pds_handle=H" not in url  # no hand-off: Primo signs in a guest
            return _Resp(ACCOUNT, "<html>primo</html>")
        if "/loginJwtCache/" in url:
            return _Resp(url, f'"{GUEST_TOKEN if self.guest else TOKEN}"')
        raise AssertionError(f"unexpected request {url}")


class LoginChainTest(_Dir):
    def _run(self, site, with_homepage_cookie=True):
        cookies = list(STATE["cookies"])
        if with_homepage_cookie:
            cookies.append({"name": "wordpress_logged_in_x", "value": "w", "domain": "lib.snu.ac.kr", "path": "/", "secure": True})
        self.state_fp.write_text(json.dumps({"cookies": cookies, "origins": []}), encoding="utf-8")
        with mock.patch.object(security, "build_safe_opener", side_effect=site.build), \
                mock.patch.object(auth, "verify_candidate_user_jwt", side_effect=lambda t: {"user": "u"} if t == TOKEN else None):
            return auth._primo_jwt_over_http(self.state_fp)

    def test_homepage_session_hands_over_to_pds(self):
        site = _ChainSite(homepage="hands_over")
        self.assertEqual(self._run(site)[0], TOKEN)
        self.assertFalse(any("nsso" in u for u in site.urls))

    def test_sso_session_through_the_homepage_login_link(self):
        site = _ChainSite(homepage="none")
        self.assertEqual(self._run(site, with_homepage_cookie=False)[0], TOKEN)
        self.assertTrue(any(u.startswith("https://nsso.snu.ac.kr/") for u in site.urls))

    def test_homepage_that_skips_the_hand_off_is_retried_through_the_sso(self):
        site = _ChainSite(homepage="remembers")
        got = self._run(site)
        self.assertEqual(got[0], TOKEN)
        self.assertTrue(any(u.startswith("https://nsso.snu.ac.kr/") for u in site.urls))
        self.assertFalse(any(c["domain"] == "lib.snu.ac.kr" and c["name"] == "wordpress_logged_in_x" for c in got[1]))

    def test_every_session_ended_is_a_lost_login_at_once(self):
        with self.assertRaises(auth.AuthRequiredError) as ctx:
            self._run(_ChainSite(homepage="none", sso="dead"), with_homepage_cookie=False)
        self.assertNotIsInstance(ctx.exception, auth.BrowserUnavailableError)
        self.assertIn("snu auth login --mobile", str(ctx.exception))

    def test_sso_error_code_is_left_to_the_browser_path(self):
        # it may be a passing server fault, not an ended login
        self.assertIsNone(self._run(_ChainSite(homepage="none", sso="refused"), with_homepage_cookie=False))

    def test_sso_steps_are_posts_and_referers_carry_no_query(self):
        site = _ChainSite(homepage="none")
        self._run(site, with_homepage_cookie=False)
        sent = {u.split("?")[0]: (m, ref) for u, m, ref in site.sent}
        self.assertEqual(sent["https://nsso.snu.ac.kr/sso/usr/login/link"][0], "POST")
        self.assertEqual(sent[f"{LIB}/passni/sso/spLoginData.php"][0], "POST")
        self.assertEqual(sent["https://nsso.snu.ac.kr/sso/usr/login/link"][1], "https://lib.snu.ac.kr/")
        self.assertTrue(all("?" not in (ref or "") for _u, _m, ref in site.sent))


class _Opened(Exception):
    pass


class RefreshUsesHttpFirstTest(_Dir):
    def _prev(self, user):
        self.auth_fp.write_text(json.dumps({"jwt": jwt_for(user)}), encoding="utf-8")

    def _refresh(self, relay, **kw):
        with mock.patch.object(auth, "_primo_jwt_over_http", return_value=relay) as m, \
                mock.patch.object(auth, "get_browser_adapter", side_effect=_Opened):
            try:
                return auth.refresh_user_jwt(**kw), m
            except _Opened:
                return "browser", m

    def test_no_browser_when_the_relay_answers_for_the_same_student(self):
        self._prev("student-a")
        got, _ = self._refresh((TOKEN, STATE["cookies"]))
        self.assertEqual(got, TOKEN)
        self.assertEqual(json.loads(self.auth_fp.read_text())["jwt"], TOKEN)
        self.assertEqual(json.loads(self.state_fp.read_text())["cookies"], STATE["cookies"])

    def test_another_students_token_is_not_taken(self):
        self._prev("student-b")
        got, _ = self._refresh((TOKEN, STATE["cookies"]))
        self.assertEqual(got, "browser")
        self.assertEqual(json.loads(self.auth_fp.read_text())["jwt"], jwt_for("student-b"))  # nothing saved

    def test_no_earlier_token_to_compare_with(self):
        got, _ = self._refresh((TOKEN, STATE["cookies"]))
        self.assertEqual(got, "browser")

    def test_save_right_after_a_login_goes_the_browser_way(self):
        self._prev("student-a")
        got, m = self._refresh((TOKEN, STATE["cookies"]), state_file=self.state_fp)
        self.assertEqual(got, "browser")
        m.assert_not_called()

    def test_browser_when_the_relay_has_no_session(self):
        self._prev("student-a")
        got, _ = self._refresh(None)
        self.assertEqual(got, "browser")


class _SetCookieResponse:
    def __init__(self, headers):
        import email.message
        self._m = email.message.Message()
        for h in headers:
            self._m["Set-Cookie"] = h

    def info(self):
        return self._m


class MergeTest(unittest.TestCase):
    SAVED = [
        {"name": "PDS_HANDLE", "value": "h1", "domain": ".hosted.exlibrisgroup.com", "path": "/", "secure": True,
         "httpOnly": True, "expires": 2000000000, "sameSite": "Lax", "extra": "kept"},
        {"name": "GONE", "value": "g", "domain": "apac-pds.hosted.exlibrisgroup.com", "path": "/", "secure": True},
        {"name": "JSESSIONID", "value": "s", "domain": "nsso.snu.ac.kr", "path": "/", "secure": True},
    ]

    def _relay(self, set_cookies):
        jar = auth._cookie_jar_from_cookies(self.SAVED)
        req = urllib.request.Request("https://apac-pds.hosted.exlibrisgroup.com/goto/logon/x")
        jar.extract_cookies(_SetCookieResponse(set_cookies), req)
        return {c["name"]: c for c in auth._merge_jar_cookies(self.SAVED, jar)}

    def test_untouched_cookies_keep_everything(self):
        got = self._relay([])
        self.assertEqual(got["PDS_HANDLE"]["value"], "h1")
        self.assertTrue(got["PDS_HANDLE"]["httpOnly"])
        self.assertEqual(got["PDS_HANDLE"]["sameSite"], "Lax")
        self.assertEqual(got["PDS_HANDLE"]["extra"], "kept")
        self.assertIn("JSESSIONID", got)

    def test_deleted_cookie_is_dropped(self):
        got = self._relay(["GONE=; Max-Age=0; Path=/; Secure"])
        self.assertNotIn("GONE", got)

    def test_new_expiry_and_flags_are_kept(self):
        got = self._relay(["PDS_HANDLE=h1; Domain=.hosted.exlibrisgroup.com; Path=/; Max-Age=86400; Secure"])
        self.assertNotEqual(got["PDS_HANDLE"]["expires"], 2000000000)
        self.assertFalse(got["PDS_HANDLE"]["httpOnly"])

    def test_server_dropping_samesite_and_lowercase_httponly(self):
        got = self._relay(["PDS_HANDLE=h3; Domain=.hosted.exlibrisgroup.com; Path=/; Secure; httponly"])
        self.assertNotIn("sameSite", got["PDS_HANDLE"])
        self.assertTrue(got["PDS_HANDLE"]["httpOnly"])

    def test_new_value(self):
        got = self._relay(["PDS_HANDLE=h2; Domain=.hosted.exlibrisgroup.com; Path=/; Secure; HttpOnly"])
        self.assertEqual(got["PDS_HANDLE"]["value"], "h2")
        self.assertTrue(got["PDS_HANDLE"]["httpOnly"])


class HalfSetUpTokenTest(_Dir):
    def test_a_refused_student_token_is_replaced_by_a_second_pass(self):
        site = _FakeSite()
        tokens = [jwt_for("student-a", userGroup="023", n=1), jwt_for("student-a", userGroup="023", n=2)]
        site.token = tokens[0]
        orig_respond = site.respond

        def respond(url):
            r = orig_respond(url)
            if "/loginJwtCache/" in url:
                site.token = tokens[1]
            return r

        site.respond = respond
        with mock.patch.object(security, "build_safe_opener", side_effect=site.build), \
                mock.patch.object(auth, "verify_candidate_user_jwt", side_effect=lambda t: {"user": "u"} if t == tokens[1] else None):
            got = auth._primo_jwt_over_http(self.state_fp)
        self.assertEqual(got[0], tokens[1])
        self.assertEqual(sum("/loginJwtCache/" in u for u in site.urls), 2)

    def test_two_refused_passes_give_up(self):
        site = _FakeSite(token=jwt_for("student-a", userGroup="023"))
        with mock.patch.object(security, "build_safe_opener", side_effect=site.build), \
                mock.patch.object(auth, "verify_candidate_user_jwt", return_value=None):
            self.assertIsNone(auth._primo_jwt_over_http(self.state_fp))
        self.assertEqual(sum("/loginJwtCache/" in u for u in site.urls), 2)


class RelayFormTest(unittest.TestCase):
    PAGE = "<body onload=\"document.f.submit()\"><form name='f' method='post' action='{action}'><input name='k' value='v'></form></body>"

    def test_known_hand_off_with_single_quotes(self):
        got = auth._relay_form(self.PAGE.format(action="https://nsso.snu.ac.kr/sso/usr/login/link"),
                               "https://lib.snu.ac.kr/passni/sso/spLogin.php?returl=x")
        self.assertEqual(got, ("https://nsso.snu.ac.kr/sso/usr/login/link", "post", {"k": "v"}))

    def test_other_forms_are_not_submitted(self):
        for page_url, action in (
            ("https://lib.snu.ac.kr/login/", "https://nsso.snu.ac.kr/sso/usr/login/link"),  # not from spLogin
            ("https://lib.snu.ac.kr/passni/sso/spLogin.php", "https://nsso.snu.ac.kr/sso/usr/snu/login/proc"),
            ("https://lib.snu.ac.kr/passni/sso/spLogin.php", "http://nsso.snu.ac.kr/sso/usr/login/link"),
        ):
            with self.subTest(page_url=page_url, action=action):
                self.assertIsNone(auth._relay_form(self.PAGE.format(action=action), page_url))

    def test_lookalike_attribute_and_longer_path_are_not_submitted(self):
        page = ("<body onload=\"document.f.submit()\"><form name='f' method='post' data-action='https://nsso.snu.ac.kr/sso/usr/login/link'"
                " action='https://nsso.snu.ac.kr/sso/usr/login/linkx'><input name='k' value='v'></form></body>")
        self.assertIsNone(auth._relay_form(page, "https://lib.snu.ac.kr/passni/sso/spLogin.php"))
        self.assertIsNone(auth._relay_form(self.PAGE.format(action="https://nsso.snu.ac.kr/sso/usr/login/link"),
                                           "https://lib.snu.ac.kr/passni/sso/spLogin.php.bak"))

    def test_wrong_method_is_not_submitted(self):
        page = self.PAGE.replace("method='post'", "method='get'").format(action="https://nsso.snu.ac.kr/sso/usr/login/link")
        self.assertIsNone(auth._relay_form(page, "https://lib.snu.ac.kr/passni/sso/spLogin.php"))


class BrowserFallbackSameStudentTest(_Dir):
    def test_someone_elses_token_from_the_browser_is_not_saved(self):
        self.auth_fp.write_text(json.dumps({"jwt": jwt_for("student-a")}), encoding="utf-8")
        other = jwt_for("student-b", userName="B")

        class Browser:
            def load_state(self, fp):
                return True

            def open_url(self, url, wait_sec=0):
                pass

            def get_url(self):
                return "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/account?vid=82SNU"

            def wait(self, s):
                pass

            def close(self):
                pass

        with mock.patch.object(auth, "_primo_jwt_over_http", return_value=None), \
                mock.patch.object(auth, "get_browser_adapter", return_value=Browser()), \
                mock.patch.object(auth, "_extract_jwt_from_adapter", return_value=other), \
                mock.patch.object(auth, "verify_candidate_user_jwt", return_value={"user": "student-b"}), \
                mock.patch.object(paths, "commit_primo_session_pair", side_effect=AssertionError("saved")):
            with self.assertRaises(auth.AuthRequiredError) as ctx:
                auth.refresh_user_jwt()
        self.assertIn("다른 계정", str(ctx.exception))
        self.assertEqual(json.loads(self.auth_fp.read_text())["jwt"], jwt_for("student-a"))


class RefusedTokenTest(unittest.TestCase):
    def _call(self, answers):
        import io as _io

        calls = []

        def http_json(url, token=None, method="GET", body=None, uncached=False):
            calls.append(token)
            a = answers.pop(0)
            if a == 401:
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, _io.BytesIO(b""))
            return a

        tokens = {"saved": jwt_for("s", t=0), "http": jwt_for("s", t=1), "browser": jwt_for("s", t=2)}
        self.tokens = tokens

        def get_user_jwt(force_refresh=False, *, browser=False):
            return tokens["browser"] if browser else (tokens["http"] if force_refresh else tokens["saved"])

        with mock.patch.object(auth, "http_json", side_effect=http_json), \
                mock.patch.object(auth, "get_user_jwt", side_effect=get_user_jwt):
            return auth.authed_primo_call("myaccount/counters"), calls

    def test_second_refusal_tries_a_browser_token(self):
        got, calls = self._call([401, 401, {"ok": 1}])
        self.assertEqual(got, {"ok": 1})
        self.assertEqual(calls, [self.tokens["saved"], self.tokens["http"], self.tokens["browser"]])

    def test_retry_for_another_student_is_not_sent(self):
        import io as _io

        sent = []

        def http_json(url, token=None, method="GET", body=None, uncached=False):
            sent.append(token)
            raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, _io.BytesIO(b""))

        def get_user_jwt(force_refresh=False, *, browser=False):
            return jwt_for("student-a") if not force_refresh else jwt_for("student-b")

        with mock.patch.object(auth, "http_json", side_effect=http_json), \
                mock.patch.object(auth, "get_user_jwt", side_effect=get_user_jwt):
            with self.assertRaises(auth.AuthRequiredError) as ctx:
                auth.authed_primo_call("myaccount/loans/renew", method="POST", body={})
        self.assertEqual(sent, [jwt_for("student-a")])  # nothing went out with student B's token
        self.assertIn("다른 계정", str(ctx.exception))

    def test_plain_words_when_every_token_is_refused(self):
        with self.assertRaises(RuntimeError) as ctx:
            self._call([401, 401, 401])
        self.assertIn("잠시 뒤", str(ctx.exception))


class AccountReadCacheTest(unittest.TestCase):
    def test_every_account_read_has_its_own_url(self):
        seen = []

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        def open_(req, timeout=None):
            seen.append(req.full_url)
            return Resp(b"{}")

        with mock.patch.object(auth._PRIMO_OPENER, "open", side_effect=open_), \
                mock.patch.object(security, "validate_external_url"), \
                mock.patch.object(auth, "get_user_jwt", return_value=TOKEN), \
                mock.patch.object(auth, "get_guest_jwt", return_value="guest.jwt.x"):
            auth.authed_primo_call("myaccount/counters?lang=ko_KR")
            auth.authed_primo_call("myaccount/counters?lang=ko_KR")
            auth.authed_primo_call("myaccount/loans")
            auth.authed_primo_call("myaccount/loans/renew", method="POST", body={"x": 1})
            auth.guest_primo_call(f"{auth.PRIMO_REST}/primo-explore/v1/pnxs?q=x")
        self.assertNotEqual(seen[0], seen[1])  # a cached 401 for the URL can't come back
        self.assertIn("?snu_nonce=", seen[2])
        self.assertNotIn("snu_nonce", seen[3])  # changes are sent exactly as before
        self.assertNotIn("snu_nonce", seen[4])  # guest searches may be cached


class UnescapeTest(unittest.TestCase):
    def test_only_terminated_references(self):
        self.assertEqual(auth._unescape_url("a?x=1&amp;section=2&sect=3&copy=4&#38;y=5"), "a?x=1&section=2&sect=3&copy=4&y=5")


class DamagedStateTest(_Dir):
    def test_cookies_not_a_list_falls_back(self):
        self.state_fp.write_text(json.dumps({"cookies": 1}), encoding="utf-8")
        self.assertIsNone(auth._primo_jwt_over_http(self.state_fp))


class PrimoCallsStayOnPrimoTest(unittest.TestCase):
    def test_other_hosts_refused(self):
        with mock.patch.object(security, "validate_external_url"), self.assertRaises(security.SecurityPolicyError):
            auth.http_json("https://example.com/primo_library/libweb/webservices/rest/v1/x")


class CommitTest(_Dir):
    def test_pair_written_together(self):
        cookies = [{"name": "PDS_HANDLE", "value": "new", "domain": ".hosted.exlibrisgroup.com", "path": "/"}]
        self.assertTrue(paths.commit_primo_state_pair(cookies, TOKEN))
        self.assertEqual(json.loads(self.state_fp.read_text())["cookies"], cookies)
        self.assertEqual(json.loads(self.auth_fp.read_text())["jwt"], TOKEN)
        self.assertEqual(list(self.dir.glob(".primo_pair.*")), [])

    def test_state_rolled_back_when_the_token_cannot_be_written(self):
        before = self.state_fp.read_text()
        cookies = [{"name": "PDS_HANDLE", "value": "new", "domain": ".hosted.exlibrisgroup.com", "path": "/"}]
        real_write = paths.write_private_json

        def fail_auth(fp, data):
            if Path(fp) == self.auth_fp:
                raise OSError("disk full")
            return real_write(fp, data)

        with mock.patch.object(paths, "write_private_json", side_effect=fail_auth):
            with self.assertRaises(OSError):
                paths.commit_primo_state_pair(cookies, TOKEN)
        self.assertEqual(json.loads(self.state_fp.read_text()), json.loads(before))


if __name__ == "__main__":
    unittest.main()
