"""A browser that does not answer is not a lost login.

The browser is used only where the student is (signing in) and for the certificate printer. When it
is busy, stuck or missing, the saved SNU login is still fine. Telling the student to approve a new
phone login then only costs them time, so these failures must surface as "try again shortly", never
as "[재로그인 필요]" (exit code 3).
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import os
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


class ServerStateSaveTest(unittest.TestCase):
    """The server browser writes its dump at once but its command hangs ~30 s for a reply: the dump is
    taken as soon as it is complete, and the hanging command is stopped."""

    def setUp(self):
        self._data = tempfile.TemporaryDirectory()
        self.addCleanup(self._data.cleanup)
        env = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._data.name})
        env.start()
        self.addCleanup(env.stop)

    def test_commands_after_a_stopped_dump_wait_out_the_stall(self):
        import subprocess as sp

        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        slept = []
        paths.write_private_json(sb._busy_file(), {"until": __import__("time").time() + 10})
        with mock.patch.object(browser_mod.time, "sleep", side_effect=slept.append), \
                mock.patch.object(browser_mod.subprocess, "run", return_value=sp.CompletedProcess([], 0, "", "")):
            sb._run(["get", "url"])
        self.assertEqual(len(slept), 1)
        self.assertGreater(slept[0], 5)

    def _save(self, write_after, ends_on_its_own=False):
        import time as _t

        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / ".cand_state.x.json"
            out.write_text("", encoding="utf-8")
            start = _t.monotonic()

            class Proc:
                terminated = False

                def poll(self):
                    if _t.monotonic() - start > write_after and not out.read_text():
                        out.write_text(json.dumps(STATE), encoding="utf-8")
                    return 1 if ends_on_its_own and _t.monotonic() - start > write_after + 0.1 else None

                def terminate(self):
                    Proc.terminated = True

                def wait(self, timeout=None):
                    return 0

            with mock.patch.object(browser_mod.subprocess, "Popen", return_value=Proc()):
                ok = sb.save_state(out, limit_sec=1.0 if write_after > 10 else 5.0)
            return ok, _t.monotonic() - start, Proc.terminated

    def test_dump_taken_without_waiting_for_the_reply(self):
        ok, took, terminated = self._save(write_after=0.3)
        self.assertTrue(ok)
        self.assertLess(took, 2.0)
        self.assertTrue(terminated)

    def test_a_target_file_that_already_holds_a_state_is_not_taken_for_the_dump(self):
        # callers may hand over a temp file pre-filled with an empty state (the library viewer does)
        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / ".tmp_state.x.json"
            out.write_text(json.dumps({"cookies": [], "origins": []}), encoding="utf-8")

            class Proc:
                def poll(self):
                    return 1  # the command ends without writing anything

                def terminate(self):
                    pass

                def wait(self, timeout=None):
                    return 0

            with mock.patch.object(browser_mod.subprocess, "Popen", return_value=Proc()):
                self.assertFalse(sb.save_state(out, limit_sec=2.0))

    def test_no_dump_within_the_limit_is_no_state(self):
        ok, took, _ = self._save(write_after=99)
        self.assertFalse(ok)


class PageThatDidNotLoadTest(unittest.TestCase):
    """The browser's own error page after a navigation is a page that did not load, not a blocked
    address; a real off-policy address is still refused as a security matter."""

    def _open(self, landed):
        import subprocess as sp

        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        runs = []

        def run(args, timeout=45, stdin_text=None):
            runs.append(args)
            out = landed if args[:2] == ["get", "url"] else "✓ Done"
            return sp.CompletedProcess(["server-browser", *args], 0, stdout=out, stderr="")

        with mock.patch.object(sb, "_run", side_effect=run), \
                mock.patch.object(browser_mod, "_preflight_validate_redirect_chain"), \
                mock.patch.object(browser_mod.security, "validate_external_url", side_effect=lambda u: u if u.startswith("https://") else (_ for _ in ()).throw(browser_mod.security.SecurityPolicyError("blocked"))):
            try:
                sb.open_url("https://www.sciencedirect.com/", wait_sec=0)
            finally:
                self.assertIn(["open", "--", "about:blank"], runs)

    def test_error_page_is_a_load_failure(self):
        from snu_core import security

        with self.assertRaises(RuntimeError) as ctx:
            self._open("chrome-error://chromewebdata/")
        self.assertNotIsInstance(ctx.exception, security.SecurityPolicyError)
        self.assertIn("불러오지 못했어", str(ctx.exception))

    def test_other_schemes_stay_refused(self):
        from snu_core import security

        with self.assertRaises(security.SecurityPolicyError):
            self._open("file:///etc/passwd")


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

    def setUp(self):
        # a data folder of its own: nothing here reads or writes the student's real one
        self._data = tempfile.TemporaryDirectory()
        self.addCleanup(self._data.cleanup)
        env = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._data.name})
        env.start()
        self.addCleanup(env.stop)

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

    ALIVE = {"state": "alive", "reason": "", "checked_at": 0}

    def _status(self, library_error):
        with mock.patch.object(auth, "authed_primo_call", side_effect=library_error), \
                mock.patch.object(auth, "get_configured_etl_token", return_value=(None, "none")), \
                mock.patch("snu_core.sso.check", return_value=self.ALIVE), \
                mock.patch.object(auth.paths, "browser_state_file", return_value=Path("/nonexistent/snu/browser_state.json")):
            res = auth.auth_status()
        out = io.StringIO()
        with mock.patch.object(cli.auth, "auth_status", return_value=res), contextlib.redirect_stdout(out):
            code = cli.main(["auth", "status"])
        return res, code, out.getvalue()

    def test_auth_status_library_refused_while_signed_in(self):
        from snu_core import sso

        res, code, out = self._status(sso.SiteRefused("도서관", "출입증을 받지 못했어"))
        self.assertTrue(res["authenticated"])
        self.assertFalse(res["primo_authenticated"])
        self.assertEqual(code, 0)
        self.assertIn("통합 로그인: 연결됨", out)
        self.assertIn("출입증을 받지 못했어", out)
        self.assertNotIn("끊김", out)

    def test_auth_status_library_network_trouble(self):
        res, code, out = self._status(RuntimeError("도서관에 연결하지 못했어"))
        self.assertTrue(res["authenticated"])
        self.assertIn("연결하지 못했어", out)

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


if __name__ == "__main__":
    unittest.main()
