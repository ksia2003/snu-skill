"""A browser state dump that lands late (the server browser answers after its save call gave up)
must neither look like a lost login nor be left on disk: it holds session cookies.

Sites no longer open in a browser (`snu_core.sso`); the dump is taken only when a login is saved."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from snu_core import auth, paths


class _TmpDir(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)
        self.addCleanup(self._dir.cleanup)


class HelperTest(_TmpDir):
    STATE = {"cookies": [{"name": "JSESSIONID", "value": "x", "domain": "k-rsv.snu.ac.kr"}]}

    def test_wait_for_late_write(self):
        fp = self.dir / ".cand_state.a.json"
        fp.write_text("", encoding="utf-8")
        self.assertFalse(paths.wait_for_browser_state(fp, wait_sec=0.0))
        state = self.STATE

        def late_write(_sec):
            fp.write_text(json.dumps(state), encoding="utf-8")

        self.assertTrue(paths.wait_for_browser_state(fp, wait_sec=30.0, sleep_fn=late_write))

    def test_stale_leftovers_removed_fresh_and_other_files_kept(self):
        # including the per-site dumps versions before 1.4.0 wrote, so an upgrade leaves no cookies
        old = [self.dir / f".{label}_capture.old.tmp" for label in paths._OLD_CAPTURE_LABELS] + [
            self.dir / ".etl_state.old.json",
            self.dir / ".cand_state.old.json",
            self.dir / ".primo_pair.old.json",
        ]
        fresh = self.dir / ".cand_state.new.json"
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


class LoginSaveTest(_TmpDir):
    """`auth save` takes the finished login from the browser and waits for a late dump."""

    COOKIE = {"name": "JSESSIONID", "value": "x", "domain": "nsso.snu.ac.kr"}

    def _take(self, browser):
        with mock.patch.object(paths, "get_data_dir", return_value=self.dir), \
                mock.patch.object(paths, "LATE_STATE_WAIT_SEC", 0.5), \
                mock.patch.object(paths.time, "sleep", browser.land):
            return auth._login_state_from_browser(browser)

    def test_late_dump_is_used_and_removed(self):
        got = self._take(_LateBrowser({"cookies": [self.COOKIE]}, arrives=True))
        self.assertEqual(got["cookies"], [self.COOKIE])
        self.assertEqual(list(self.dir.glob(".cand_state.*")), [])

    def test_dump_that_never_lands_is_nothing_not_a_lost_login(self):
        self.assertIsNone(self._take(_LateBrowser({"cookies": [self.COOKIE]}, arrives=False)))
        self.assertEqual(list(self.dir.glob(".cand_state.*")), [])

    def test_no_wait_for_a_browser_that_never_writes_late(self):
        class Plain:
            def save_state(self, fp):
                return False

        def no_sleep(_sec):
            raise AssertionError("waited for a browser that writes synchronously")

        with mock.patch.object(paths.time, "sleep", no_sleep):
            self.assertFalse(paths.save_browser_state(Plain(), self.dir / ".cand_state.x.json"))


if __name__ == "__main__":
    unittest.main()
