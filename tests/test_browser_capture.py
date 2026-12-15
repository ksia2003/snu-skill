"""Cookie capture after SSO: a browser state dump that lands late must neither look like a lost
login nor be left on disk, in every module that opens a site session from the saved SSO login."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from snu_core import auth, career, extracurricular, facility, library_seats, mysnu, paths, sugang_account

# (module, patches that skip the real page waits, cookie the module keeps, how to call establish)
MODULES = [
    ("mysnu", mysnu, {"_wait_until": "https://shine.snu.ac.kr/x"},
     {"name": "JSESSIONID", "value": "x", "domain": "shine.snu.ac.kr"}, lambda m: m._establish_cookies()),
    ("career", career, {"_wait_for_site": "https://career.snu.ac.kr/x"},
     {"name": "user_data", "value": "x", "domain": "career.snu.ac.kr"}, lambda m: m._establish_cookies()),
    ("sugang", sugang_account, {"_wait_for_sugang": "https://sugang.snu.ac.kr/x"},
     {"name": "JSESSIONID", "value": "x", "domain": "sugang.snu.ac.kr"}, lambda m: m._establish_cookies()),
    ("library_seats", library_seats, {"_wait_for_site": "https://k-rsv.snu.ac.kr/x"},
     {"name": "JSESSIONID", "value": "x", "domain": "k-rsv.snu.ac.kr"}, lambda m: m._establish_cookies()),
    ("extra", extracurricular, {"_wait_for_site": "https://extra.snu.ac.kr/x"},
     {"name": "JSESSIONID", "value": "x", "domain": "extra.snu.ac.kr"}, lambda m: m._establish_cookies()),
    ("facility", facility, {"_wait_for_site": "https://ssims.snu.ac.kr/x"},
     {"name": "JSESSIONID", "value": "x", "domain": "ssims.snu.ac.kr"}, lambda m: m._establish_cookies(m.SSIMS)),
]


class _TmpDir(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)
        self.addCleanup(self._dir.cleanup)


class HelperTest(_TmpDir):
    STATE = {"cookies": [{"name": "JSESSIONID", "value": "x", "domain": "k-rsv.snu.ac.kr"}]}

    def test_wait_for_late_write(self):
        fp = self.dir / ".krsv_capture.a.tmp"
        fp.write_text("", encoding="utf-8")
        self.assertFalse(paths.wait_for_browser_state(fp, wait_sec=0.0))
        state = self.STATE

        def late_write(_sec):
            fp.write_text(json.dumps(state), encoding="utf-8")

        self.assertTrue(paths.wait_for_browser_state(fp, wait_sec=30.0, sleep_fn=late_write))

    def test_stale_leftovers_removed_fresh_and_other_files_kept(self):
        old = [self.dir / f".{label}_capture.old.tmp" for label in paths.CAPTURE_LABELS] + [
            self.dir / ".etl_state.old.json",
            self.dir / ".cand_state.old.json",
            self.dir / ".primo_pair.old.json",
        ]
        fresh = self.dir / ".career_capture.new.tmp"
        others = [
            self.dir / "browser_state.json",
            self.dir / "mysnu_state.json",
            self.dir / "auth.json",
            self.dir / ".other_capture.backup.tmp",  # not a name this tool writes
        ]
        past = time.time() - 3600
        for fp in [*old, fresh, *others]:
            fp.write_text("{}", encoding="utf-8")
        for fp in [*old, *others]:
            os.utime(fp, (past, past))
        paths.remove_stale_state_temps(self.dir)
        for fp in old:
            self.assertFalse(fp.exists(), fp.name)
        self.assertTrue(fresh.exists())
        for fp in others:
            self.assertTrue(fp.exists(), fp.name)

    def test_unregistered_label_refused(self):
        with self.assertRaises(ValueError):
            auth.capture_browser_cookies(object(), label="unknown", site_name="x")


class _LateBrowser:
    """A server browser whose `state save` call times out and whose dump lands a moment later."""

    name = "server-browser"
    state_may_land_late = True

    def __init__(self, state, *, arrives: bool):
        self.state = state
        self.arrives = arrives
        self.pending: Path | None = None

    def load_state(self, fp):
        return True

    def open_url(self, url, wait_sec=0):
        pass

    def save_state(self, fp):
        self.pending = fp
        return False

    def land(self, _sec):
        if self.arrives and self.pending is not None:
            self.pending.write_text(json.dumps(self.state), encoding="utf-8")

    def close(self):
        pass


class EstablishTest(_TmpDir):
    def _establish(self, mod, waits, cookie, call, *, arrives):
        state_fp = self.dir / "browser_state.json"
        state_fp.write_text(json.dumps({"cookies": [cookie]}), encoding="utf-8")
        browser = _LateBrowser({"cookies": [cookie]}, arrives=arrives)
        with contextlib.ExitStack() as st:
            st.enter_context(mock.patch("snu_core.adapters.browser.get_browser_adapter", return_value=browser))
            st.enter_context(mock.patch.object(mod.paths, "browser_state_file", return_value=state_fp))
            st.enter_context(mock.patch.object(mod.paths, "get_data_dir", return_value=self.dir))
            st.enter_context(mock.patch.object(mod.paths, "browser_operation_lock", contextlib.nullcontext))
            st.enter_context(mock.patch.object(paths, "LATE_STATE_WAIT_SEC", 0.5))
            st.enter_context(mock.patch.object(paths.time, "sleep", browser.land))
            for name, ret in waits.items():
                st.enter_context(mock.patch.object(mod, name, return_value=ret))
            return call(mod)

    def test_dump_that_lands_after_save_gave_up_is_used(self):
        for label, mod, waits, cookie, call in MODULES:
            with self.subTest(label):
                cookies = self._establish(mod, waits, cookie, call, arrives=True)
                self.assertEqual([c["name"] for c in cookies], [cookie["name"]])
                self.assertEqual(list(self.dir.glob(".*_capture.*")), [])

    def test_slow_browser_is_not_reported_as_lost_login(self):
        for label, mod, waits, cookie, call in MODULES:
            with self.subTest(label):
                with self.assertRaises(auth.AuthRequiredError) as ctx:
                    self._establish(mod, waits, cookie, call, arrives=False)
                self.assertIn("잠시 뒤", str(ctx.exception))
                self.assertNotIn("snu auth login", str(ctx.exception))
                self.assertEqual(list(self.dir.glob(".*_capture.*")), [])


class LoginSaveTest(_TmpDir):
    """The login's own saves (auth save, eTL refresh, library login pair) wait for a late dump too."""

    COOKIE = {"name": "JSESSIONID", "value": "x", "domain": "myetl.snu.ac.kr"}

    def _browser(self, arrives=True):
        return _LateBrowser({"cookies": [self.COOKIE]}, arrives=arrives)

    def _patches(self, browser):
        st = contextlib.ExitStack()
        st.enter_context(mock.patch.object(paths, "get_data_dir", return_value=self.dir))
        st.enter_context(mock.patch.object(paths, "LATE_STATE_WAIT_SEC", 0.5))
        st.enter_context(mock.patch.object(paths.time, "sleep", browser.land))
        return st

    def test_etl_session_verified_from_late_dump(self):
        b = self._browser()
        with self._patches(b), \
                mock.patch.object(auth, "verify_etl_cookie_opener", return_value={"id": 1, "name": "n"}) as verify, \
                mock.patch.object(auth.paths, "commit_etl_browser_state", return_value=True):
            got = auth._verify_and_persist_browser_etl_session(b)
        self.assertIsNotNone(got)
        verify.assert_called_once()
        self.assertEqual(list(self.dir.glob(".etl_state.*")), [])

    def test_library_login_pair_saved_from_late_dump(self):
        b = self._browser()
        with self._patches(b), mock.patch.object(paths, "browser_state_file", return_value=self.dir / "browser_state.json"), \
                mock.patch.object(paths, "auth_file", return_value=self.dir / "auth.json"):
            self.assertTrue(paths.commit_primo_session_pair(b, "jwt-token"))
        self.assertEqual(json.loads((self.dir / "browser_state.json").read_text())["cookies"][0]["name"], "JSESSIONID")
        self.assertEqual(list(self.dir.glob(".primo_pair.*")), [])

    def test_no_wait_for_a_browser_that_never_writes_late(self):
        class Plain:
            def save_state(self, fp):
                return False

        def no_sleep(_sec):
            raise AssertionError("waited for a browser that writes synchronously")

        with mock.patch.object(paths.time, "sleep", no_sleep):
            self.assertFalse(paths.save_browser_state(Plain(), self.dir / ".etl_state.x.json"))


if __name__ == "__main__":
    unittest.main()
