"""A failure of the login itself reaches the student as such, through every feature.

Features that keep going after one failed request, to give a partial answer, must not turn an ended
login (or a site refusing an alive one, an SSO that can't be asked, a login that changed) into "this
program is closed" or "nothing found". These call the real feature functions with fake clients.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _sso_fakes  # noqa: E402
from snu_core import auth, career, etl, paths, scholarship, sso, student_status, sugang_account  # noqa: E402

_REAL_PROBE = sso.probe  # before any test replaces it
ERRORS = (sso.SignedOut("끊김"), sso.SiteRefused("사이트", "거절"), sso.CheckFailed("모름"), sso.LoginChanged())


class _Data(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        p = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._tmp.name})
        p.start()
        self.addCleanup(p.stop)
        for fake in (_sso_fakes.no_network_probe(), _sso_fakes.public_dns()):
            fake.start()
            self.addCleanup(fake.stop)


class PartialAnswersTest(_Data):
    def test_career_programs(self):
        for exc in ERRORS:
            class Client:
                def page(self, *a, **k):
                    raise exc

            with self.subTest(type(exc).__name__), self.assertRaises(type(exc)):
                career.career_programs(client=Client())

    def _shine(self, exc):
        class Shine:
            def call(self, path, body, pgm, **kw):
                # who the student is answers; every later read fails with `exc`
                if "findWebUserInfo" in path:
                    return {"USER_INFO": [{"loginUserNo": "1", "loginUserId": "student"}]}
                if "findUserRepRoleList" in path:
                    return {"USER_REP_ROLE_LIST": [{"roleCd": "R"}]}
                raise exc

        return Shine()

    def test_scholarships_and_status_changes(self):
        for exc in ERRORS:
            for fn in (scholarship.mysnu_scholarships, student_status.mysnu_status_changes):
                with self.subTest(fn=fn.__name__, exc=type(exc).__name__), self.assertRaises(type(exc)):
                    fn(client=self._shine(exc))


STATE_A = {"cookies": [{"name": "JSESSIONID", "value": "A", "domain": "nsso.snu.ac.kr", "path": "/"}]}
STATE_B = {"cookies": [{"name": "JSESSIONID", "value": "B", "domain": "nsso.snu.ac.kr", "path": "/"}]}


class LoginChangedTest(_Data):
    def setUp(self):
        super().setUp()
        paths.write_private_json(paths.browser_state_file(), STATE_A)

    def test_site_cookies_go_only_into_the_login_they_came_from(self):
        fp_a = sso.fingerprint()
        paths.write_private_json(paths.browser_state_file(), STATE_B)
        etl_cookie = [{"name": "_normandy_session", "value": "A's", "domain": "myetl.snu.ac.kr", "path": "/"}]
        with self.assertRaises(sso.LoginChanged):
            paths.merge_site_cookies(etl_cookie, {"myetl.snu.ac.kr"}, opened_from=fp_a)
        self.assertEqual(paths.read_private_json(paths.browser_state_file())["cookies"], STATE_B["cookies"])
        paths.merge_site_cookies(etl_cookie, {"myetl.snu.ac.kr"}, opened_from=sso.fingerprint())
        self.assertEqual(len(paths.read_private_json(paths.browser_state_file())["cookies"]), 2)

    def test_etl_renewal_for_an_older_login_does_nothing(self):
        with mock.patch.object(sso, "enter", side_effect=AssertionError("renewed anyway")):
            with self.assertRaises(sso.LoginChanged):
                auth.refresh_etl_session(opened_from="another login")

    def test_etl_retry_is_not_sent_under_a_new_login(self):
        sent = []

        class Resp:
            headers = {"Content-Type": "text/html"}

            def geturl(self):
                return "https://myetl.snu.ac.kr/login/canvas"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(self, req, timeout=None):
                sent.append(req.full_url)
                return Resp()

        def someone_else_logs_in(opened_from=""):
            paths.write_private_json(paths.browser_state_file(), STATE_B)

        with mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch.object(auth, "build_cookie_opener_from_cookies", return_value=Opener()), \
                mock.patch.object(auth, "refresh_etl_session", side_effect=someone_else_logs_in):
            with self.assertRaises(sso.LoginChanged):
                etl._myetl_request_raw("api/v1/courses")
        self.assertEqual(len(sent), 1)


class LibraryDownloadThroughBrowserTest(_Data):
    """Full text that HTTP alone can't fetch goes through the proxy in a browser: the whole path, with
    only the library and proxy sessions kept, into the login they were opened with."""

    PROXY = "https://libproxy.snu.ac.kr/link.n2s?url=https://pub.example/article/1"
    LANDED = "https://pub-example.libproxy.snu.ac.kr/article/1"

    def test_pdf_found_from_the_proxied_page(self):
        import json as _json

        from snu_core import library

        paths.write_private_json(paths.browser_state_file(), STATE_A)
        fp = sso.fingerprint()
        state = {"browser": False}

        class Browser:
            cur = ""

            def load_state(self, fp_):
                return True

            def open_url(self, url, wait_sec=0):
                self.cur = TestCase.LANDED

            def get_url(self):
                return self.cur

            def eval_js(self, expr, *a, **k):
                if "candidates" in expr:
                    return _json.dumps({"pageTitle": "논문", "candidates": [TestCase.LANDED + ".pdf"]})
                return False

            def page_cookies(self):
                # what the proxied page sees: its proxy session (and, say, a stray SSO cookie)
                return [*STATE_A["cookies"],
                        {"name": "ezp", "value": "proxy", "domain": "pub-example.libproxy.snu.ac.kr", "path": "/"}]

            def save_state(self, out):
                raise AssertionError("a full state dump stalls the server browser for ~30 s")

            def wait(self, _s):
                pass

            def close(self):
                pass

        TestCase = self

        def adapter(**_k):
            state["browser"] = True
            return Browser()

        def try_pdf(opener, url, dest, referer=""):
            if not state["browser"]:
                return False, url, ""  # plain HTTP fails first
            self.assertEqual(referer, self.LANDED)
            dest.write_bytes(b"%PDF-1.4\n%%EOF\n")
            return True, url, ""

        resolved = {"title": "논문", "direct_urls": [], "access_urls": [self.PROXY]}
        with mock.patch.object(library, "_library_resolve_raw", return_value=resolved), \
                mock.patch.object(library, "_try_http_pdf_download", side_effect=try_pdf), \
                mock.patch.object(library, "get_browser_adapter", side_effect=adapter), \
                mock.patch.object(library.pdf, "get_pdf_info", return_value={"pages": 1, "size_mb": 0.0}):
            r = library.library_download("논문")
        self.assertTrue(r["ok"])
        self.assertEqual(r["method"], "browser_session_http")
        saved = paths.read_private_json(paths.browser_state_file())
        self.assertEqual(sso.fingerprint(), fp)
        self.assertEqual(sorted(c["domain"] for c in saved["cookies"]), ["nsso.snu.ac.kr", "pub-example.libproxy.snu.ac.kr"])


class WritesStayWithTheirLoginTest(_Data):
    """A session that ends while another student's login is being saved: the retry is made with the
    login the action started with (its snapshot), never with the one saved meanwhile (a course drop
    went out under the other student's login before 1.4.0's review)."""

    def setUp(self):
        super().setUp()
        paths.write_private_json(paths.browser_state_file(), STATE_A)

    def _switch(self):
        paths.write_private_json(paths.browser_state_file(), STATE_B)

    def _establish_records(self, entered, cookie):
        def establish():
            # what `sso.enter` would hand the site: the action's snapshot, not the saved file
            bound = sso._ACTIVE.get()
            entered.append([c["value"] for c in (bound.cookies if bound else sso.saved_cookies())])
            return [cookie]
        return establish

    def test_course_registration(self):
        sent, entered = [], []

        def transport(method, url, data, headers, jar):
            sent.append(method)
            if len(sent) == 1:
                self._switch()  # the site ends the session as B's login is saved
                return (302, "", b"", "")
            return (200, "application/json", b'{"LIST": []}', url)

        c = sugang_account.SugangClient(
            establish=self._establish_records(entered, {"domain": "sugang.snu.ac.kr", "name": "JSESSIONID", "value": "s", "path": "/"}),
            transport=transport,
        )
        c.call(lambda: c.json("/sugang/ca/ca501ajax.action", {"workType": "D"}))
        self.assertEqual(entered, [["A"], ["A"]])  # first session and the reopen: both A's login
        self.assertFalse(sugang_account.state_file().exists())  # A's session isn't kept under B

    def test_mysnu(self):
        import io

        from snu_core import mysnu

        sent, entered = [], []

        class R(io.BytesIO):
            def geturl(self):
                return "https://shine.snu.ac.kr/x"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(inner, req, timeout=None):
                sent.append(req.full_url)
                if len(sent) == 1:
                    self._switch()
                    return R(b"<html>login</html>")
                return R(b'{"ok": 1}')

        c = mysnu.ShineClient(
            establish=self._establish_records(entered, {"domain": "shine.snu.ac.kr", "name": "JSESSIONID", "value": "s", "path": "/"}),
            opener_factory=lambda cookies: Opener())
        self.assertEqual(c.call("/x.action", {}, "S"), {"ok": 1})
        self.assertEqual(entered, [["A"], ["A"]])

    def test_a_whole_command_is_one_login(self):
        # a check and the write it leads to (an assignment read, then a comment on it) can't be split
        from snu_core import etl_acts

        sent = []

        class Resp:
            headers = {"Content-Type": "application/json"}

            def geturl(self):
                return "https://myetl.snu.ac.kr/api/v1/courses/1/assignments/2"

            def read(self, n=-1):
                return b'{"id": 2}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(inner, req, timeout=None):
                sent.append(req.get_method())
                return Resp()

        c = etl_acts.CanvasClient()
        with mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch.object(auth, "build_cookie_opener_from_cookies", return_value=Opener()):
            self.assertEqual(c.get("api/v1/courses/1/assignments/2"), {"id": 2})  # A's
            self._switch()  # B is saved before the write
            with self.assertRaises(sso.LoginChanged):
                c.send("PUT", "api/v1/courses/1/assignments/2/submissions/self", json_body={"comment": {"text_comment": "x"}})
        self.assertEqual(sent, ["GET"])

    def test_library_check_and_change_are_one_student(self):
        from snu_core import library

        users = iter(["A", "B"])
        with mock.patch.object(auth, "get_user_jwt", side_effect=lambda force_refresh=False: _jwt(next(users))), \
                mock.patch.object(auth, "http_json", return_value={"ok": 1}):
            with sso.Binding().active():
                auth.authed_primo_call("myaccount/loans")
                with self.assertRaises(sso.LoginChanged):
                    auth.authed_primo_call("myaccount/loans/renew", method="POST", body={})

    def test_etl_request_that_began_without_an_sso_login(self):
        # an older eTL session saved without SSO cookies: the empty login is a login too
        paths.write_private_json(paths.browser_state_file(), {"cookies": [
            {"name": "_normandy_session", "value": "old", "domain": "myetl.snu.ac.kr", "path": "/"}]})
        sent = []

        class Resp:
            headers = {"Content-Type": "text/html"}

            def geturl(self):
                return "https://myetl.snu.ac.kr/login/canvas"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(inner, req, timeout=None):
                sent.append(req.full_url)
                self._switch()
                return Resp()

        with mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch.object(auth, "build_cookie_opener_from_cookies", return_value=Opener()), \
                mock.patch.object(sso, "enter", side_effect=AssertionError("renewed for the new login")):
            with self.assertRaises(sso.LoginChanged):
                etl._myetl_request_raw("api/v1/courses")
        self.assertEqual(len(sent), 1)

    def test_library_reader_tab_of_another_login_is_not_read(self):
        from snu_core import library

        library._reader_record().parent.mkdir(parents=True, exist_ok=True)
        paths.write_private_json(library._reader_record(), {"login": sso.fingerprint()})
        self._switch()
        browser = mock.Mock()
        browser.get_url.return_value = "https://pub-example.libproxy.snu.ac.kr/a"
        with mock.patch.object(library, "get_browser_adapter", return_value=browser):
            with self.assertRaises(library.security.InputValidationError):
                library.library_web_view("current", action="text")
        browser.eval_js.assert_not_called()


class JudgementTest(_Data):
    def test_status_asks_again_when_the_library_sees_the_login_end(self):
        paths.write_private_json(paths.browser_state_file(), STATE_A)
        answers = [{"state": sso.ALIVE, "reason": "", "checked_at": 0}, {"state": sso.SIGNED_OUT, "reason": "", "checked_at": 0}]
        with mock.patch.object(sso, "check", side_effect=answers), \
                mock.patch.object(auth, "authed_primo_call", side_effect=sso.SignedOut("ended")), \
                mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch.object(auth, "verify_etl_cookie_opener", return_value=None):
            r = auth.auth_status()
        self.assertEqual(r["sso_state"], sso.SIGNED_OUT)
        self.assertFalse(r["authenticated"])

    def test_a_malformed_saved_login_is_unknown(self):
        for raw in ("{}", '{"cookies": [null]}', '{"cookies": [{"name": "a", "value": "b"}]}', '{"cookies": {}}'):
            paths.browser_state_file().parent.mkdir(parents=True, exist_ok=True)
            paths.browser_state_file().write_text(raw, encoding="utf-8")
            with self.subTest(raw=raw):
                with self.assertRaises(sso.CheckFailed):
                    sso.saved_cookies()
                self.assertEqual(sso.check()["state"], sso.UNKNOWN)

    def test_a_failed_name_lookup_is_unknown_not_a_security_refusal(self):
        from snu_core import security

        paths.write_private_json(paths.browser_state_file(), STATE_A)
        # the real check, with every name lookup failing (nothing can reach the network)
        with mock.patch.object(security.socket, "getaddrinfo", side_effect=security.socket.gaierror("no dns")), \
                mock.patch.object(sso, "probe", _REAL_PROBE):
            self.assertEqual(sso.check()["state"], sso.UNKNOWN)
            with self.assertRaises(RuntimeError) as ctx:
                sso.enter(sso.SHINE)
        self.assertNotIsInstance(ctx.exception, (security.SecurityPolicyError, auth.AuthRequiredError))

    def test_no_saved_login_opens_a_library_page_as_a_guest(self):
        import json as _json

        from snu_core import library

        loaded = []
        browser = mock.Mock()
        browser.load_state.side_effect = lambda fp: loaded.append(_json.loads(fp.read_text())) or True
        self.assertEqual(library._load_login_into(browser), "")
        # whatever an earlier login left in the browser is cleared: an empty cookie set
        self.assertEqual(loaded, [{"cookies": [], "origins": []}])

    def test_a_trickling_server_cannot_stretch_the_walk(self):
        import time as _t

        class Slow:
            fp = None

            def geturl(self):
                return "https://shine.snu.ac.kr/x"

            def read1(self, n):
                _t.sleep(0.02)
                return b"x"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        paths.write_private_json(paths.browser_state_file(), STATE_A)
        with mock.patch.object(sso.security, "build_safe_opener", return_value=mock.Mock(open=lambda req, timeout=None: Slow())):
            w = sso.Walk(sso.saved_cookies(), frozenset({"shine.snu.ac.kr"}), deadline=0.2)
            start = _t.monotonic()
            with self.assertRaises(TimeoutError):
                w.fetch("https://shine.snu.ac.kr/x")
        self.assertLess(_t.monotonic() - start, 1.0)

    def test_planner_page_with_a_malformed_item_means_read_everything(self):
        import datetime as dt

        now = dt.datetime(2026, 4, 1, tzinfo=dt.timezone.utc)
        with mock.patch.object(etl, "_myetl_request_raw", return_value=(["junk", {"course_id": 5}], None)):
            self.assertIsNone(etl._courses_due_between(now, now))


def _jwt(user):
    import base64
    import json as _json

    part = base64.urlsafe_b64encode(_json.dumps({"user": user, "exp": 4102444800}).encode()).decode().rstrip("=")
    return f"e30.{part}.sig"


class LocksTest(_Data):
    def test_holding_the_browser_never_holds_up_the_login_state(self):
        import threading
        import time as _t

        holding, release, took = threading.Event(), threading.Event(), []

        def browser_user():
            with paths.browser_operation_lock():
                holding.set()
                release.wait(5)

        t = threading.Thread(target=browser_user)
        t.start()
        holding.wait(5)
        start = _t.monotonic()
        with paths.login_state_lock():
            took.append(_t.monotonic() - start)
        release.set()
        t.join(5)
        self.assertLess(took[0], 1.0)

    def test_waiting_on_the_same_lock_ends_with_a_plain_message(self):
        import threading

        holding, release = threading.Event(), threading.Event()

        def holder():
            with paths.login_state_lock():
                holding.set()
                release.wait(5)

        t = threading.Thread(target=holder)
        t.start()
        holding.wait(5)
        try:
            with self.assertRaises(TimeoutError) as ctx:
                with paths.file_lock(paths.get_data_dir() / "login_state.lock", timeout_sec=1.0):
                    pass
            self.assertIn("잠시 뒤", str(ctx.exception))
        finally:
            release.set()
            t.join(5)


class MoreJudgementTest(_Data):
    def test_a_slow_proxy_is_not_taken_for_an_ended_homepage_login(self):
        from snu_core import library

        b = mock.Mock()
        b.get_url.return_value = "https://libproxy.snu.ac.kr/link.n2s"
        b.eval_js.return_value = False  # no "통합 로그인" link: just slow
        with mock.patch.object(library, "_library_home_session", side_effect=AssertionError("mended")), \
                _sso_fakes.alive(), self.assertRaises(sso.SiteRefused):
            library._open_library_page(b, "https://libproxy.snu.ac.kr/link.n2s?url=https://x.example/", "시험")

    def test_status_with_an_unusable_data_folder(self):
        notdir = Path(self._tmp.name) / "file"
        notdir.write_text("x", encoding="utf-8")
        with mock.patch.dict(os.environ, {"SNU_DATA_DIR": str(notdir)}):
            r = auth.auth_status()
        self.assertEqual(r["sso_state"], sso.UNKNOWN)
        self.assertFalse(r["authenticated"])

    def test_page_turns_need_the_open_tab(self):
        from snu_core import library

        with mock.patch.object(library, "get_browser_adapter", side_effect=AssertionError("opened")):
            for action in ("next", "prev"):
                with self.subTest(action=action), self.assertRaises(library.security.InputValidationError):
                    library.library_web_view("82SNU_X", action=action)

    def test_the_check_inside_an_action_is_about_its_own_login(self):
        paths.write_private_json(paths.browser_state_file(), STATE_A)
        asked = []
        with mock.patch.object(sso, "probe", side_effect=lambda cookies: asked.append([c["value"] for c in cookies]) or (sso.ALIVE, "")):
            with sso.action():
                sso.current().hold()
                paths.write_private_json(paths.browser_state_file(), STATE_B)
                sso.check()
        self.assertEqual(asked, [["A"]])


class ActionStartTest(_Data):
    """The login of an action is the one saved when it starts, not the one saved by the time it first
    needs it (a course drop searched the catalog first, and a login saved meanwhile became its own)."""

    def setUp(self):
        super().setUp()
        paths.write_private_json(paths.browser_state_file(), STATE_A)

    def _switch(self):
        paths.write_private_json(paths.browser_state_file(), STATE_B)

    def test_a_command_is_bound_when_it_starts(self):
        import argparse
        import contextlib
        import io

        from snu_core import cli

        seen = []

        def command(_args):
            self._switch()  # e.g. while the catalog search runs
            seen.append([c["value"] for c in sso.current().cookies])
            return 0

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli._run(argparse.Namespace(func=command, json=False, module="sugang")), 0)
        self.assertEqual(seen, [["A"]])

    def test_the_library_browser_step_refuses_a_login_saved_after_the_start(self):
        from snu_core import library

        with sso.action():
            self._switch()
            with self.assertRaises(sso.LoginChanged):
                library._load_login_into(mock.Mock())

    def test_the_library_name_is_the_students_whose_loans_were_read(self):
        from snu_core import library

        payload = iter([{"user": "B", "userName": "B 학생"}])
        with sso.action():
            sso.current()._values["library_user"] = "A"  # A's pass was saved when the command started
            with mock.patch.object(library, "fetch_loans", return_value=[]), \
                    mock.patch.object(library, "_assert_primo_account_ok", return_value={"data": {}}), \
                    mock.patch.object(auth, "authed_primo_call", return_value={}), \
                    mock.patch.object(auth, "decode_jwt_payload", side_effect=lambda _t: next(payload)):
                with self.assertRaises(sso.LoginChanged):
                    library.library_status()

    def test_an_etl_file_is_fetched_with_what_its_details_were_read_with(self):
        # the details are read with one token; the token is replaced before the file itself
        # the command starts and reads the details with token 1; the file would go with token 2
        tokens = iter([("token-1", "file"), ("token-1", "file"), ("token-2", "file")])
        sent = []

        class Resp:
            headers = {"Content-Type": "application/json", "Link": ""}

            def geturl(self):
                return "https://myetl.snu.ac.kr/api/v1/files/7"

            def read(self, n=-1):
                return b'{"id": 7, "display_name": "a.pdf", "url": "https://myetl.snu.ac.kr/files/7/download"}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(inner, req, timeout=None):
                sent.append(req.full_url)
                return Resp()

        with mock.patch.object(auth, "get_configured_etl_token", side_effect=lambda: next(tokens)), \
                mock.patch.object(etl, "_SAFE_OPENER", Opener()), sso.action():
            with self.assertRaises(sso.LoginChanged):
                etl.etl_download("7")
        self.assertEqual(sent, ["https://myetl.snu.ac.kr/api/v1/files/7"])  # the file itself was never asked for

    def test_parallel_seat_reads_keep_the_actions_login(self):
        from snu_core import library_seats

        with sso.action() as b:
            seen = library_seats._parallel(lambda _x: sso._ACTIVE.get() is b, [1, 2, 3, 4])
        self.assertEqual(seen, [True] * 4)

    def test_a_guest_tab_can_be_read_again_as_a_guest(self):
        from snu_core import library

        paths.browser_state_file().unlink()
        library._reader_record().parent.mkdir(parents=True, exist_ok=True)
        paths.write_private_json(library._reader_record(), {"login": ""})
        browser = mock.Mock()
        browser.get_url.return_value = "https://www.example.org/open-book"
        browser.load_state.return_value = True
        browser.eval_js.return_value = "본문"
        browser.page_cookies.return_value = []
        with mock.patch.object(library, "get_browser_adapter", return_value=browser), \
                mock.patch.object(library.sso, "settle_browser", return_value="https://www.example.org/open-book"):
            self.assertTrue(library.library_web_view("current", action="text")["ok"])

    def test_a_page_cut_short_is_not_read_as_a_page(self):
        import io as _io

        class Short(_io.BytesIO):
            length = 500
            fp = None

            def geturl(self):
                return "https://shine.snu.ac.kr/x"

            def read1(self, n):
                chunk = self.read(n)
                if not chunk:
                    return b""
                self.length -= len(chunk)
                return chunk

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.object(sso.security, "build_safe_opener", return_value=mock.Mock(open=lambda req, timeout=None: Short(b"<form"))):
            w = sso.Walk(sso.saved_cookies(), frozenset({"shine.snu.ac.kr"}))
            with self.assertRaises(OSError):
                w.fetch("https://shine.snu.ac.kr/x")


class CredentialsAtStartTest(_Data):
    """The library pass and the eTL token are the ones saved when the command started, like the SSO login."""

    def setUp(self):
        super().setUp()
        paths.write_private_json(paths.browser_state_file(), STATE_A)

    def _http_must_not_run(self):
        return mock.patch.object(auth, "http_json", side_effect=AssertionError("sent"))

    def test_a_library_pass_saved_after_the_start_is_not_used(self):
        paths.write_private_json(paths.auth_file(), {"jwt": _jwt("A")})
        with sso.action():
            # B signs in meanwhile: B's SSO login and B's pass are saved
            paths.write_private_json(paths.browser_state_file(), STATE_B)
            paths.write_private_json(paths.auth_file(), {"jwt": _jwt("B")})
            with mock.patch.object(auth, "is_jwt_valid", return_value=True), self._http_must_not_run():
                with self.assertRaises(sso.LoginChanged):
                    auth.authed_primo_call("myaccount/requests/cancel", method="POST", body={})

    def test_with_no_pass_at_the_start_a_pass_must_come_from_the_same_login(self):
        with sso.action():
            paths.write_private_json(paths.browser_state_file(), STATE_B)
            paths.write_private_json(paths.auth_file(), {"jwt": _jwt("B")})
            with mock.patch.object(auth, "is_jwt_valid", return_value=True), self._http_must_not_run():
                with self.assertRaises(sso.LoginChanged):
                    auth.authed_primo_call("myaccount/loans/renew", method="POST", body={})

    def test_an_etl_token_replaced_before_the_first_request(self):
        from snu_core import etl_acts

        tokens = iter([("token-1", "file"), ("token-2", "file")])
        with mock.patch.object(auth, "get_configured_etl_token", side_effect=lambda: next(tokens)), \
                mock.patch.object(etl, "_SAFE_OPENER", mock.Mock(open=mock.Mock(side_effect=AssertionError("sent")))), \
                sso.action():
            with self.assertRaises(sso.LoginChanged):
                etl_acts.CanvasClient().send("POST", "api/v1/conversations/1/add_message", fields=[("body", "x")])

    def test_the_library_http_opener_is_built_from_what_was_checked(self):
        from snu_core import library

        with sso.action():
            self._switch()
            with self.assertRaises(sso.LoginChanged):
                library._build_cookie_opener()

    def _switch(self):
        paths.write_private_json(paths.browser_state_file(), STATE_B)

    def test_snu_web_checks_the_login_before_the_browser_does_anything(self):
        from snu_core import web

        browser = mock.Mock()
        with sso.action():
            self._switch()
            with self.assertRaises(sso.LoginChanged):
                web.WebSession(browser_factory=lambda: browser, wait_fn=lambda _s: None).open("https://health4u.snu.ac.kr/")
        browser.load_state.assert_not_called()
        browser.open_url.assert_not_called()

    def test_status_names_only_what_was_verified(self):
        paths.write_private_json(paths.etl_auth_file(), {"token": "old-token", "user_name": "예전 학생"})
        with mock.patch.object(sso, "check", return_value={"state": sso.ALIVE, "reason": "", "checked_at": 0}), \
                mock.patch.object(auth, "authed_primo_call", side_effect=RuntimeError("library down")), \
                mock.patch.object(auth, "verify_etl_token", return_value=None):
            r = auth.auth_status()
        self.assertIsNone(r["user_name"])
        self.assertIsNone(r["etl_user_name"])

    def test_status_passes_a_changed_library_student_through(self):
        with mock.patch.object(sso, "check", return_value={"state": sso.ALIVE, "reason": "", "checked_at": 0}), \
                mock.patch.object(auth, "authed_primo_call", side_effect=sso.LoginChanged()), \
                mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")):
            with self.assertRaises(sso.LoginChanged):
                auth.auth_status()

    def test_a_token_check_without_dns_is_not_a_security_refusal(self):
        from snu_core import security

        with mock.patch.object(security.socket, "getaddrinfo", side_effect=security.socket.gaierror("no dns")):
            with self.assertRaises(RuntimeError) as ctx:
                auth.verify_etl_token("some-token")
        self.assertNotIsInstance(ctx.exception, security.SecurityPolicyError)


class UnreadAtStartTest(_Data):
    """A credential the command couldn't read when it started is never adopted later."""

    def setUp(self):
        super().setUp()
        paths.write_private_json(paths.browser_state_file(), STATE_A)

    def test_a_start_without_the_lock_vouches_for_nothing(self):
        with mock.patch.object(paths, "login_state_lock", side_effect=TimeoutError("busy")):
            b = sso.Binding.taken_now()
        for key in ("library_user", "etl_credential", "sports_session"):
            with self.subTest(key=key), self.assertRaises(sso.CheckFailed):
                b.hold_value(key, "B")
        with self.assertRaises(sso.CheckFailed):
            b.hold()

    def test_a_value_unreadable_at_the_start_is_unknown(self):
        with mock.patch.object(auth, "saved_library_user", side_effect=OSError("unreadable")):
            b = sso.Binding.taken_now()
        with self.assertRaises(sso.CheckFailed):
            b.hold_value("library_user", "B")
        b.hold_value("etl_credential", auth.etl_credential_id(None))  # read fine at the start: still checked

    def test_every_login_save_takes_the_pass_with_it(self):
        # why a pass found next to a login is that login's: saving any login removes the old pass
        # under the same lock the pass is read under
        paths.write_private_json(paths.auth_file(), {"jwt": _jwt("B")})
        paths.commit_login_state(STATE_A)
        self.assertIsNone(paths.read_private_json(paths.auth_file()))

    def test_a_pass_found_with_another_login_is_refused(self):
        with sso.action():
            paths.write_private_json(paths.browser_state_file(), STATE_B)
            paths.write_private_json(paths.auth_file(), {"jwt": _jwt("B")})
            with mock.patch.object(auth, "is_jwt_valid", return_value=True), \
                    mock.patch.object(auth, "http_json", side_effect=AssertionError("sent")):
                with self.assertRaises(sso.LoginChanged):
                    auth.authed_primo_call("myaccount/requests/cancel", method="POST", body={})

    def test_sports_booking_stays_with_the_sports_login_of_the_start(self):
        from snu_core import sports

        def state(value):
            return {"stage": "logged_in", "cookies": [{"name": "S", "value": value, "domain": "snuathletic.snu.ac.kr"}]}

        sports._write_state(state("A"))
        with sso.action():
            sports._write_state(state("B"))
            with self.assertRaises(sso.LoginChanged):
                sports._authed_client()

    def test_web_keeps_the_new_logins_tab_record_when_it_stops(self):
        from snu_core import web

        with sso.action():
            paths.write_private_json(paths.browser_state_file(), STATE_B)
            paths.write_private_json(web._session_file(), {"login": "B's tab"})
            with self.assertRaises(sso.LoginChanged):
                web.WebSession(browser_factory=lambda: mock.Mock(), wait_fn=lambda _s: None).open("https://health4u.snu.ac.kr/")
        self.assertEqual(paths.read_private_json(web._session_file()), {"login": "B's tab"})


class StatusSurfaceTest(_Data):
    def test_cli_status_with_an_unusable_data_folder(self):
        import contextlib
        import io
        import json as _json

        from snu_core import cli

        notdir = Path(self._tmp.name) / "file"
        notdir.write_text("x", encoding="utf-8")
        for argv in (["auth", "status"], ["auth", "status", "--json"]):
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(argv=argv), mock.patch.dict(os.environ, {"SNU_DATA_DIR": str(notdir)}), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(argv), 1)
            self.assertEqual(err.getvalue(), "")
            if "--json" in argv:
                self.assertEqual(_json.loads(out.getvalue())["sso_state"], "unknown")
            else:
                self.assertIn("확인 못 함", out.getvalue())

    def test_cli_status_shows_the_librarys_reason_and_etls_account(self):
        import contextlib
        import io

        from snu_core import cli

        res = {"sso_state": "signed_out", "primo_authenticated": False, "library_message": "도서관 서버에 연결하지 못했어",
               "etl_authenticated": True, "etl_token_source": "file", "etl_user_name": "토큰 학생", "message": "다시 로그인해 줘"}
        out = io.StringIO()
        with mock.patch.object(cli.auth, "auth_status", return_value=res), contextlib.redirect_stdout(out):
            cli.main(["auth", "status"])
        self.assertIn("도서관 서버에 연결하지 못했어", out.getvalue())
        self.assertNotIn("출입증이 끝났고", out.getvalue())
        self.assertIn("액세스 토큰, 토큰 학생", out.getvalue())

    def test_a_file_unreadable_by_the_end_of_the_status_is_unknown(self):
        paths.write_private_json(paths.browser_state_file(), STATE_A)

        def break_the_file(*a, **k):
            paths.browser_state_file().write_text("{broken", encoding="utf-8")
            raise RuntimeError("library down")

        with mock.patch.object(sso, "check", return_value={"state": sso.ALIVE, "reason": "", "checked_at": 0}), \
                mock.patch.object(auth, "authed_primo_call", side_effect=break_the_file), \
                mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch.object(auth, "verify_etl_cookie_opener", return_value=None):
            r = auth.auth_status()
        self.assertEqual(r["sso_state"], sso.UNKNOWN)
        self.assertFalse(r["authenticated"])


class SugangCacheTest(_Data):
    def test_cookies_swapped_during_a_cached_session_are_kept(self):
        paths.write_private_json(paths.browser_state_file(), STATE_A)
        fp = sso.fingerprint()
        paths.write_private_json(sugang_account.state_file(), {
            "sso_fingerprint": fp, "saved_at": 1,
            "cookies": [{"domain": "sugang.snu.ac.kr", "name": "JSESSIONID", "value": "old", "path": "/"}],
        })
        c = sugang_account.SugangClient(establish=lambda: (_ for _ in ()).throw(AssertionError("reopened")))
        c.ensure()
        for ck in list(c.jar):
            if ck.name == "JSESSIONID":
                ck.value = "swapped"
        c._save()
        saved = paths.read_private_json(sugang_account.state_file())
        self.assertIn("swapped", [x["value"] for x in saved["cookies"]])


class ClassifyTest(unittest.TestCase):
    def test_only_an_ended_sso_login_says_sign_in_again(self):
        self.assertEqual(sso.classify(sso.SignedOut("x")), ("[재로그인 필요]", "auth_required", 3))
        self.assertEqual(sso.classify(auth.AuthRequiredError("eTL 토큰"))[:2], ("[인증 문제]", "auth_problem"))
        self.assertEqual(sso.classify(auth.BrowserUnavailableError("x"))[0], "[브라우저 문제]")
        self.assertEqual(sso.classify(sso.SiteRefused("s", "d"))[0], "[사이트 문제]")
        self.assertEqual(sso.classify(sso.CheckFailed("x"))[0], "[확인 불가]")
        self.assertEqual(sso.classify(sso.LoginChanged())[0], "[로그인 바뀜]")
        self.assertIsNone(sso.classify(RuntimeError("x")))


class PlannerIndexEdgeTest(unittest.TestCase):
    def test_a_course_item_without_its_course_means_read_everything(self):
        import datetime as dt

        now = dt.datetime(2026, 4, 1, tzinfo=dt.timezone.utc)
        for items, want in (
            ([{"plannable_type": "assignment"}], None),
            ([{"plannable_type": "assignment", "course_id": "x"}], None),
            ([{"plannable_type": "planner_note"}, {"plannable_type": "quiz", "course_id": 5}], {"5"}),
            (["junk"], None),
        ):
            with self.subTest(items=items), \
                    mock.patch.object(etl, "_myetl_paginated_list_with_meta", return_value=(items, False)):
                self.assertEqual(etl._courses_due_between(now, now), want)


if __name__ == "__main__":
    unittest.main()
