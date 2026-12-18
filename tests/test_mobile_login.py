"""Mobile-approval SSO login: the tool asks for the push, the student approves on the phone, and
`auth_save` waits for that before saving (no network: the browser is a fake)."""

from __future__ import annotations

import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from snu_core import auth, paths, security, sso

LOGIN_PAGE = "https://nsso.snu.ac.kr/sso/usr/snu/mfa/login/view"


class FakeBrowser:
    def __init__(self, urls, eval_answers=()):
        self.urls = list(urls)
        self.eval_answers = list(eval_answers)
        self.scripts = []
        self.opened = []
        self.closed = False

    def stop_interactive_view(self):
        pass

    def open_url(self, url, wait_sec=0):
        self.opened.append(url)

    def get_url(self):
        return self.urls.pop(0) if len(self.urls) > 1 else self.urls[0]

    def eval_js(self, expr, await_promise=True, *, mutating=False):
        self.scripts.append(expr)
        return self.eval_answers.pop(0) if self.eval_answers else "[]"

    def wait(self, _s):
        pass

    def close(self):
        self.closed = True


class _Tmp(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)
        self.addCleanup(self._dir.cleanup)
        st = contextlib.ExitStack()
        st.enter_context(mock.patch.object(paths, "get_data_dir", return_value=self.dir))
        st.enter_context(mock.patch.object(paths, "browser_operation_lock", contextlib.nullcontext))
        st.enter_context(mock.patch.object(auth, "_primo_jwt_over_http", return_value=None))
        self.addCleanup(st.close)

    def _start(self, browser, login_id=""):
        with mock.patch.object(auth, "get_browser_adapter", return_value=browser):
            return auth.auth_mobile_login(login_id)


class StartTest(_Tmp):
    def test_sends_push_returns_number_and_remembers_id(self):
        b = FakeBrowser([LOGIN_PAGE], [json.dumps({"state": "sent", "number": "34", "alerts": []})])
        r = self._start(b, "student01")
        self.assertEqual((r["ok"], r["status"], r["number"]), (True, "waiting_for_phone", "34"))
        self.assertEqual(b.opened, [auth.MOBILE_LOGIN_ENTRY_URL])
        self.assertIn('"student01"', b.scripts[0])  # passed as a JSON string literal, not pasted in
        st = paths.read_private_json(self.dir / "mobile_login.json")
        self.assertEqual(st["login_id"], "student01")
        self.assertGreater(st["pending_until"], st["started_at"])
        # next time the id may be left out
        b2 = FakeBrowser([LOGIN_PAGE], [json.dumps({"state": "sent", "number": "12", "alerts": []})])
        self.assertEqual(self._start(b2)["number"], "12")
        self.assertIn('"student01"', b2.scripts[0])

    def test_unregistered_app_is_reported_with_help(self):
        b = FakeBrowser([LOGIN_PAGE], [json.dumps({"state": "sent", "number": "", "alerts": ["모바일 인증 미등록 사용자입니다."]})])
        r = self._start(b, "student01")
        self.assertEqual((r["ok"], r["status"]), (False, "rejected"))
        self.assertIn("미등록", r["message"])
        self.assertIn("신규 등록", r["help"])
        self.assertEqual(paths.read_private_json(self.dir / "mobile_login.json"), {"login_id": ""})

    def test_number_with_an_alert_or_odd_text_is_not_sent(self):
        for ans in ({"state": "sent", "number": "34", "alerts": ["시스템 오류"]},
                    {"state": "sent", "number": "번호", "alerts": []}):
            r = self._start(FakeBrowser([LOGIN_PAGE], [json.dumps(ans)]), "student01")
            self.assertEqual(r["status"], "rejected")
            self.assertNotIn("pending_until", paths.read_private_json(self.dir / "mobile_login.json"))

    def test_new_request_ends_the_old_pending_one(self):
        paths.write_private_json(self.dir / "mobile_login.json", {"login_id": "student01", "started_at": 1, "pending_until": 4_000_000_000})
        self._start(FakeBrowser([LOGIN_PAGE], [json.dumps({"state": "sent", "number": "", "alerts": ["거절"]})]))
        self.assertEqual(paths.read_private_json(self.dir / "mobile_login.json"), {"login_id": "student01"})

    def test_already_logged_in_only_for_the_remembered_id(self):
        logged_in = "https://my.snu.ac.kr/p/ST/"
        r = self._start(FakeBrowser([logged_in]), "student01")  # nothing remembered: account unknown
        self.assertEqual((r["ok"], r["status"]), (False, "logged_in_unknown_account"))
        paths.write_private_json(self.dir / "mobile_login.json", {"login_id": "student01"})
        self.assertEqual(self._start(FakeBrowser([logged_in]), "student01")["status"], "already_logged_in")
        self.assertEqual(self._start(FakeBrowser([logged_in]))["status"], "already_logged_in")
        r = self._start(FakeBrowser([logged_in]), "someone02")
        self.assertEqual(r["status"], "logged_in_unknown_account")
        self.assertIn("지난번", r["message"])

    def test_id_needed_and_checked(self):
        with self.assertRaises(security.InputValidationError):
            self._start(FakeBrowser([LOGIN_PAGE]))
        with self.assertRaises(security.InputValidationError):
            self._start(FakeBrowser([LOGIN_PAGE]), "x'); alert(1); ('")

    def test_page_without_the_form(self):
        with self.assertRaises(RuntimeError):
            self._start(FakeBrowser([LOGIN_PAGE], [json.dumps({"state": "no_form"})]), "student01")


class ApprovalWaitTest(unittest.TestCase):
    def test_waits_until_the_page_leaves_sso(self):
        b = FakeBrowser([LOGIN_PAGE, LOGIN_PAGE, "https://nsso.snu.ac.kr/sso/usr/login/link", "https://my.snu.ac.kr/p/ST/"])
        sleeps = []
        auth._wait_mobile_approval(b, until=float("inf"), sleep_fn=sleeps.append)
        self.assertEqual(b.urls, ["https://my.snu.ac.kr/p/ST/"])  # polled through every step
        self.assertEqual(len(sleeps), 4)  # 3 while waiting, 1 for the landing page

    def test_page_alert_means_expired_or_failed(self):
        b = FakeBrowser([LOGIN_PAGE], [json.dumps(["인증 시간이 만료되었습니다."])])
        with self.assertRaises(auth.AuthRequiredError) as ctx:
            auth._wait_mobile_approval(b, until=float("inf"), sleep_fn=lambda _s: None)
        self.assertIn("만료", str(ctx.exception))

    def test_gives_up_after_the_deadline(self):
        with self.assertRaises(auth.AuthRequiredError) as ctx:
            auth._wait_mobile_approval(FakeBrowser([LOGIN_PAGE]), until=0.0, sleep_fn=lambda _s: None)
        self.assertIn("3분", str(ctx.exception))


class SaveAfterMobileTest(_Tmp):
    def _save(self, wait_effect):
        b = FakeBrowser([LOGIN_PAGE])
        b.close_role_tab_and_maybe_browser = lambda: order.append("close tab")
        order = []

        def wait(*_a, **_k):
            order.append("wait")
            if wait_effect:
                raise wait_effect

        with mock.patch.object(auth, "get_browser_adapter", return_value=b), \
                mock.patch.object(auth, "_wait_mobile_approval", side_effect=wait), \
                mock.patch.object(auth, "_login_state_from_browser", side_effect=lambda _b: order.append("save") or {"cookies": [1]}), \
                mock.patch.object(auth, "commit_login", return_value={"ok": True}):
            return order, auth.auth_save()

    def _pending(self, until):
        paths.write_private_json(self.dir / "mobile_login.json", {"login_id": "student01", "started_at": 1, "pending_until": until})

    def _state(self):
        return paths.read_private_json(self.dir / "mobile_login.json")

    def test_save_waits_for_approval_then_clears_pending_keeps_id(self):
        self._pending(4_000_000_000)
        order, r = self._save(None)
        self.assertEqual(order, ["wait", "save", "close tab"])
        self.assertTrue(r["ok"])
        self.assertEqual(self._state(), {"login_id": "student01"})

    def test_expired_request_is_not_waited_for(self):
        self._pending(1)
        order, _r = self._save(None)
        self.assertEqual(order, ["save", "close tab"])
        self.assertEqual(self._state(), {"login_id": "student01"})

    def test_refused_request_clears_pending(self):
        self._pending(4_000_000_000)
        with self.assertRaises(auth.AuthRequiredError):
            self._save(auth.AuthRequiredError("만료"))
        self.assertEqual(self._state(), {"login_id": "student01"})

    def test_browser_hiccup_keeps_the_request_for_a_retry(self):
        self._pending(4_000_000_000)
        with self.assertRaises(RuntimeError):
            self._save(RuntimeError("browser busy"))
        self.assertEqual(self._state()["pending_until"], 4_000_000_000)

    def test_browser_that_hands_nothing_over_is_not_a_lost_login(self):
        b = FakeBrowser([LOGIN_PAGE])
        with mock.patch.object(auth, "get_browser_adapter", return_value=b), \
                mock.patch.object(auth, "_login_state_from_browser", return_value=None), \
                self.assertRaises(auth.BrowserUnavailableError):
            auth.auth_save()


NEW_LOGIN = {"cookies": [
    {"name": "JSESSIONID", "value": "new", "domain": "nsso.snu.ac.kr", "path": "/"},
    {"name": "pni_token", "value": "new", "domain": ".snu.ac.kr", "path": "/"},
]}
OLD_LOGIN = {"cookies": [{"name": "pni_token", "value": "old", "domain": ".snu.ac.kr", "path": "/"}]}


class CommitLoginTest(_Tmp):
    """A finished login is kept only when the SSO itself says it is alive (`references/login.md` §2)."""

    def setUp(self):
        super().setUp()
        paths.write_private_json(paths.browser_state_file(), OLD_LOGIN)
        paths.write_private_json(paths.auth_file(), {"jwt": "old student pass"})

    def _commit(self, said, library=RuntimeError("PDS busy"), etl=RuntimeError("eTL busy")):
        with mock.patch.object(sso, "probe", return_value=(said, "test")) as probe, \
                mock.patch.object(auth, "refresh_user_jwt", side_effect=library), \
                mock.patch.object(auth, "refresh_etl_session", side_effect=etl):
            try:
                return auth.commit_login(NEW_LOGIN)
            finally:
                # only the SSO cookies of the new login are shown to the SSO
                self.assertEqual({c["name"] for c in probe.call_args.args[0]}, {"JSESSIONID", "pni_token"})

    def test_alive_login_is_kept_even_when_library_and_etl_wait(self):
        r = self._commit(sso.ALIVE)
        self.assertTrue(r["ok"])
        self.assertEqual(paths.read_private_json(paths.browser_state_file())["cookies"], NEW_LOGIN["cookies"])
        self.assertIsNone(paths.read_private_json(paths.auth_file()))  # the old student's pass is gone
        self.assertIn("못 받았어", r["library"])
        self.assertIn("못 열었어", r["etl"])

    def test_library_and_etl_reported_when_they_open(self):
        with mock.patch.object(auth, "decode_jwt_payload", return_value={"userName": "학생"}):
            r = self._commit(sso.ALIVE, library=None, etl=None)
        self.assertEqual((r["library"], r["etl"]), ("ok", "ok"))

    def test_saving_under_the_browser_lock_does_not_wait_on_itself(self):
        # `auth save` holds the browser lock; the library renewal takes it again (on the same thread,
        # fine), eTL takes none: nothing may wait on the lock this save already holds
        import time as _t

        def real_browser_lock():
            return paths.file_lock(self.dir / "browser.lock", timeout_sec=3.0)

        def library():
            with real_browser_lock():
                return None

        start = _t.monotonic()
        with real_browser_lock():
            r = self._commit(sso.ALIVE, library=library, etl=None)
        self.assertLess(_t.monotonic() - start, 2.0)
        self.assertEqual((r["library"], r["etl"]), ("ok", "ok"))

    def test_unfinished_login_is_not_saved(self):
        with self.assertRaises(sso.SignedOut) as ctx:
            self._commit(sso.SIGNED_OUT)
        self.assertIn("snu auth save", str(ctx.exception))
        self.assertEqual(paths.read_private_json(paths.browser_state_file()), OLD_LOGIN)

    def test_unknown_answer_keeps_everything_for_a_retry(self):
        with self.assertRaises(sso.CheckFailed):
            self._commit(sso.UNKNOWN)
        self.assertEqual(paths.read_private_json(paths.browser_state_file()), OLD_LOGIN)
        self.assertNotIsInstance(sso.CheckFailed("x"), auth.AuthRequiredError)


class ExpiredLoginHintTest(_Tmp):
    """A lost SSO login must point at the phone-approval login, not the old browser login."""

    def test_library_refresh_points_to_mobile_login(self):
        paths.write_private_json(paths.browser_state_file(), {"cookies": []})
        with mock.patch.object(auth, "get_browser_adapter", side_effect=AssertionError("no browser")):
            with self.assertRaises(auth.AuthRequiredError) as ctx:
                auth.refresh_user_jwt()
        msg = str(ctx.exception)
        self.assertIn("snu auth login --mobile", msg)
        self.assertIn("snu auth save", msg)
        self.assertIn("auth_mobile_login", msg)

    def test_etl_refresh_points_to_mobile_login(self):
        with self.assertRaises(auth.AuthRequiredError) as ctx:
            auth.refresh_etl_session()
        msg = str(ctx.exception)
        self.assertIn("snu auth login --mobile", msg)
        self.assertIn("auth_mobile_login", msg)
        self.assertNotIn("--url", msg)

    def test_no_saved_login_points_to_mobile_login(self):
        with self.assertRaises(auth.AuthRequiredError) as ctx:
            auth.refresh_user_jwt()
        self.assertIn("snu auth login --mobile", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
