"""A browser that does not answer is not a lost login.

When the login browser is busy, stuck or missing, the saved SNU login is still fine. Telling the
student to approve a new phone login then only costs them time, so these failures must surface as
"try again shortly", never as "[재로그인 필요]" (exit code 3).
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from snu_core import auth, cli, doctor, mcp_server, paths
from snu_core.adapters import browser as browser_mod

STATE = {
    "cookies": [
        {"name": "PHPSESSID", "value": "v1", "domain": "lib.snu.ac.kr", "path": "/", "secure": True},
        {"name": "SSO_ID", "value": "v2", "domain": ".snu.ac.kr", "path": "/", "secure": True},
    ],
    "origins": [],
}
DAEMON_STUCK = (
    "✗ Failed to read: Resource temporarily unavailable (os error 11) (the command reached the daemon "
    "but no response came back; it may or may not have run, so it was not retried)\n"
)
COOKIE_REJECTED = "✓ Cookies cleared\n\n✗ CDP error (Network.setCookies): Invalid cookie fields\n"


class _StateDir(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        # these tests drive the browser path; the browserless library renewal has its own tests
        no_http_renewal = mock.patch.object(auth, "_primo_jwt_over_http", return_value=None)
        no_http_renewal.start()
        self.addCleanup(no_http_renewal.stop)
        self.state_fp = Path(self._tmp.name) / "browser_state.json"
        self.state_fp.write_text(json.dumps(STATE), encoding="utf-8")


class ServerBrowserLoadStateTest(_StateDir):
    def _load(self, run_side_effect):
        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        calls: list[list[str]] = []

        def fake_run(args, timeout=45, stdin_text=None):
            calls.append(args)
            return run_side_effect(args)

        with mock.patch.object(sb, "_run", side_effect=fake_run):
            try:
                return sb.load_state(self.state_fp), calls
            except auth.BrowserUnavailableError as e:
                return e, calls

    def test_stuck_daemon_is_browser_unavailable_and_not_retried(self):
        got, calls = self._load(lambda a: subprocess.CompletedProcess(a, 1, stdout="", stderr=DAEMON_STUCK))
        self.assertIsInstance(got, auth.BrowserUnavailableError)
        self.assertEqual(len(calls), 1)  # a second 25 s try on the same stuck daemon only doubles the wait

    def test_timeout_is_browser_unavailable(self):
        def timeout(a):
            raise subprocess.TimeoutExpired(["server-browser", *a], 25)

        got, calls = self._load(timeout)
        self.assertIsInstance(got, auth.BrowserUnavailableError)
        self.assertEqual(len(calls), 1)

    def test_missing_server_browser_is_browser_unavailable(self):
        def missing(a):
            raise FileNotFoundError("server-browser")

        got, _ = self._load(missing)
        self.assertIsInstance(got, auth.BrowserUnavailableError)

    def test_rejected_cookies_still_mean_unusable_state(self):
        got, calls = self._load(lambda a: subprocess.CompletedProcess(a, 1, stdout=COOKIE_REJECTED, stderr=""))
        self.assertIs(got, False)
        self.assertEqual(len(calls), 2)  # all cookies, then only the core SNU ones

    def test_success_unchanged(self):
        got, calls = self._load(lambda a: subprocess.CompletedProcess(a, 0, stdout="✓ Done\n", stderr=""))
        self.assertIs(got, True)
        self.assertEqual(len(calls), 1)


class ServerMarkerTest(_StateDir):
    def test_refused_cookie_with_timeout_words_is_still_a_refused_cookie(self):
        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        out = COOKIE_REJECTED + "(navigation timed out earlier)\n"
        calls = []

        def fake_run(args, timeout=45, stdin_text=None):
            calls.append(args)
            return subprocess.CompletedProcess(args, 1, stdout=out, stderr="")

        with mock.patch.object(sb, "_run", side_effect=fake_run):
            self.assertIs(sb.load_state(self.state_fp), False)
        self.assertEqual(len(calls), 2)


class ServerTargetClosedTest(_StateDir):
    def test_target_closed_during_set_cookies_is_browser_unavailable(self):
        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        out = "✓ Cookies cleared\n\n✗ CDP error (Network.setCookies): Target closed\n"
        with mock.patch.object(sb, "_run", return_value=subprocess.CompletedProcess(["x"], 1, stdout=out, stderr="")):
            with self.assertRaises(auth.BrowserUnavailableError):
                sb.load_state(self.state_fp)


class LocalBrowserLoadStateTest(_StateDir):
    def test_dead_browser_is_browser_unavailable(self):
        lb = browser_mod.LocalCDPBrowserAdapter()

        def dead(method, params=None, **kw):
            raise ConnectionResetError("browser closed the debugging connection")

        with mock.patch.object(lb, "_cdp_call", side_effect=dead):
            with self.assertRaises(auth.BrowserUnavailableError):
                lb.load_state(self.state_fp)

    def test_connection_lost_while_setting_cookies_is_browser_unavailable(self):
        lb = browser_mod.LocalCDPBrowserAdapter()

        def drop_on_set(method, params=None, **kw):
            if method == "Network.setCookies":
                raise BrokenPipeError("debugging connection closed")
            return {}

        with mock.patch.object(lb, "_cdp_call", side_effect=drop_on_set):
            with self.assertRaises(auth.BrowserUnavailableError):
                lb.load_state(self.state_fp)

    def test_tab_gone_while_setting_cookies_is_browser_unavailable(self):
        lb = browser_mod.LocalCDPBrowserAdapter()

        def gone(method, params=None, **kw):
            if method == "Network.setCookies":
                raise RuntimeError("CDP Network.setCookies error: {'code': -32000, 'message': 'Target closed'}")
            return {}

        with mock.patch.object(lb, "_cdp_call", side_effect=gone):
            with self.assertRaises(auth.BrowserUnavailableError):
                lb.load_state(self.state_fp)

    def test_missing_chrome_keeps_its_message_as_a_browser_problem(self):
        lb = browser_mod.LocalCDPBrowserAdapter()
        msg = "로컬 컴퓨터에서 Chrome / Edge / Chromium 브라우저를 찾지 못했어. Chrome을 설치해 줘."

        with mock.patch.object(lb, "_cdp_call", side_effect=RuntimeError(msg)):
            with self.assertRaises(auth.BrowserUnavailableError) as ctx:
                lb.load_state(self.state_fp)
        self.assertIn("Chrome을 설치", str(ctx.exception))

    def test_rejected_cookies_still_mean_unusable_state(self):
        lb = browser_mod.LocalCDPBrowserAdapter()

        def reject(method, params=None, **kw):
            if method == "Network.setCookies":
                raise RuntimeError("Invalid cookie fields")
            return {}

        with mock.patch.object(lb, "_cdp_call", side_effect=reject):
            self.assertIs(lb.load_state(self.state_fp), False)


class _Stuck:
    name = "server-browser"

    def load_state(self, fp):
        raise auth.BrowserUnavailableError(auth.browser_unavailable_message())

    def close(self):
        pass


class LibraryRefreshTest(_StateDir):
    def test_library_refresh_does_not_ask_for_a_new_login(self):
        with mock.patch.object(auth, "get_browser_adapter", return_value=_Stuck()), \
                mock.patch.object(auth.paths, "browser_operation_lock", contextlib.nullcontext):
            with self.assertRaises(auth.BrowserUnavailableError) as ctx:
                auth.refresh_user_jwt(state_file=self.state_fp)
        self.assertNotIn("snu auth login", str(ctx.exception))
        self.assertIn("잠시 뒤", str(ctx.exception))


class _FreshTokenButSaveFails:
    name = "server-browser"

    def load_state(self, fp):
        return True

    def open_url(self, url, wait_sec=0):
        pass

    def get_url(self):
        return "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/account?vid=82SNU"

    def wait(self, sec):
        pass

    def close(self):
        pass


class LibrarySaveFailureTest(_StateDir):
    def test_fresh_token_with_failed_save_is_not_a_lost_login(self):
        with mock.patch.object(auth, "get_browser_adapter", return_value=_FreshTokenButSaveFails()), \
                mock.patch.object(auth.paths, "browser_operation_lock", contextlib.nullcontext), \
                mock.patch.object(auth, "_extract_jwt_from_adapter", return_value="a.b.c"), \
                mock.patch.object(auth, "verify_candidate_user_jwt", return_value={"user": "u"}), \
                mock.patch.object(auth.paths, "commit_primo_session_pair", return_value=False):
            with self.assertRaises(auth.BrowserUnavailableError):
                auth.refresh_user_jwt(state_file=self.state_fp)


class _EtlBrowser:
    name = "server-browser"

    def __init__(self, urls):
        self.urls = list(urls)

    def load_state(self, fp):
        return True

    def open_url(self, url, wait_sec=0):
        pass

    def get_url(self):
        return self.urls.pop(0) if len(self.urls) > 1 else self.urls[0]

    def eval_js(self, *a, **kw):
        return False

    def wait(self, sec):
        pass

    def close(self):
        pass


class EtlRefreshTest(_StateDir):
    def _refresh(self, urls, why):
        def verify(browser, *, why=None, **kw):
            if why is not None:
                why.append(why_reason)
            return None

        why_reason = why
        with mock.patch.object(auth, "get_browser_adapter", return_value=_EtlBrowser(urls)), \
                mock.patch.object(auth.paths, "browser_operation_lock", contextlib.nullcontext), \
                mock.patch.object(auth.paths, "browser_state_file", return_value=self.state_fp), \
                mock.patch.object(auth, "_verify_and_persist_browser_etl_session", side_effect=verify):
            auth.refresh_etl_session()

    def test_save_failure_on_logged_in_etl_is_browser_unavailable(self):
        with self.assertRaises(auth.BrowserUnavailableError):
            self._refresh(["https://myetl.snu.ac.kr/"], "browser")

    def test_refused_cookies_are_a_lost_login(self):
        with self.assertRaises(auth.AuthRequiredError) as ctx:
            self._refresh(["https://myetl.snu.ac.kr/"], "rejected")
        self.assertNotIsInstance(ctx.exception, auth.BrowserUnavailableError)

    def test_landing_on_login_after_reaching_etl_is_a_lost_login(self):
        with self.assertRaises(auth.AuthRequiredError) as ctx:
            self._refresh(["https://myetl.snu.ac.kr/", "https://myetl.snu.ac.kr/login/canvas"], "browser")
        self.assertNotIsInstance(ctx.exception, auth.BrowserUnavailableError)


class SecurityStaysFailClosedTest(unittest.TestCase):
    def test_policy_error_during_cookie_dump_is_not_turned_into_a_browser_problem(self):
        from snu_core import security

        class Refuses:
            def save_state(self, fp):
                raise security.SecurityPolicyError("blocked")

        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(security.SecurityPolicyError):
                paths.save_browser_state(Refuses(), Path(d) / ".etl_state.x.json")


class SurfaceTest(unittest.TestCase):
    """Every place that turns a login error into "[재로그인 필요]" tells this one apart."""

    def _err(self):
        return auth.BrowserUnavailableError(auth.browser_unavailable_message())

    def test_cli_text_and_exit_code(self):
        err = io.StringIO()
        with mock.patch.object(cli.library, "library_loans", side_effect=self._err()), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["library", "loans"])
        self.assertEqual(code, 1)
        self.assertNotIn("재로그인 필요", err.getvalue())
        self.assertIn("잠시 뒤", err.getvalue())

    def test_cli_json(self):
        out = io.StringIO()
        with mock.patch.object(cli.library, "library_loans", side_effect=self._err()), contextlib.redirect_stdout(out):
            code = cli.main(["library", "loans", "--json"])
        self.assertEqual(code, 1)
        d = json.loads(out.getvalue())
        self.assertFalse(d.get("auth_required"))
        self.assertTrue(d.get("browser_unavailable"))

    def test_auth_status(self):
        with mock.patch.object(auth, "authed_primo_call", side_effect=self._err()), \
                mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch.object(auth.paths, "browser_state_file", return_value=Path("/nonexistent/snu/browser_state.json")):
            res = auth.auth_status()
        self.assertFalse(res["authenticated"])
        self.assertTrue(res.get("browser_unavailable"))
        out = io.StringIO()
        with mock.patch.object(cli.auth, "auth_status", return_value=res), contextlib.redirect_stdout(out):
            code = cli.main(["auth", "status"])
        self.assertEqual(code, 1)
        self.assertNotIn("재로그인 필요", out.getvalue())

    def test_auth_status_with_missing_chrome(self):
        err = auth.BrowserUnavailableError("Chrome을 찾지 못했어. Chrome을 설치해 줘.")
        with mock.patch.object(auth, "authed_primo_call", side_effect=err), \
                mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch.object(auth.paths, "browser_state_file", return_value=Path("/nonexistent/snu/browser_state.json")):
            res = auth.auth_status()
        out = io.StringIO()
        with mock.patch.object(cli.auth, "auth_status", return_value=res), contextlib.redirect_stdout(out):
            code = cli.main(["auth", "status"])
        self.assertEqual(code, 1)
        self.assertIn("Chrome을 설치", out.getvalue())

    def test_mcp_tool_call(self):
        with mock.patch.object(cli.library, "library_loans", side_effect=self._err()):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "library_loans", "arguments": {}}},
                access_mode="full",
            )
        text = resp["result"]["content"][0]["text"]
        self.assertTrue(resp["result"]["isError"])
        self.assertNotIn("재로그인 필요", text)
        self.assertIn("잠시 뒤", text)

    def test_doctor(self):
        handlers = {c[0]: (lambda _a: {"ok": True}) for c in doctor.CHECKS}
        stuck_tool = next(c[0] for c in doctor.CHECKS if c[4])

        def stuck(_a):
            raise self._err()

        handlers[stuck_tool] = stuck
        r = doctor.run(handlers=handlers)
        row = next(c for c in r["checks"] if c["tool"] == stuck_tool)
        self.assertEqual(row["status"], "retry")
        self.assertNotIn("use_instead", row)
        self.assertEqual(r["counts"]["login_needed"], 0)


class CaptureTest(unittest.TestCase):
    def test_late_cookie_dump_is_browser_unavailable(self):
        class NeverWrites:
            def save_state(self, fp):
                return False

        with tempfile.TemporaryDirectory() as d, mock.patch.object(paths, "get_data_dir", return_value=Path(d)):
            with self.assertRaises(auth.BrowserUnavailableError):
                auth.capture_browser_cookies(NeverWrites(), label=paths.CAPTURE_LABELS[0], site_name="좌석 예약 사이트")


if __name__ == "__main__":
    unittest.main()
