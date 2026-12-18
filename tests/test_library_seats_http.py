"""Library seat site session without a browser.

With the saved SSO cookies the booking site's entry page already says the student is signed in, so
`./pc/login/loginSSO` opens the site session over plain HTTP in about two seconds. The headless
browser took 45 s and, on a signed-out entry, hits the page's plain-http:// form that Chrome refuses.
"""

from __future__ import annotations

import contextlib
import http.cookiejar
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402
from snu_core import auth, library_seats as ls, paths, security

B = "https://k-rsv.snu.ac.kr/NEW_SNU_BOOKING"
SSO_STATE = {
    "cookies": [
        {"name": "pni_token", "value": "t", "domain": ".snu.ac.kr", "path": "/", "secure": True},
        {"name": "JSESSIONID", "value": "s", "domain": "nsso.snu.ac.kr", "path": "/", "secure": True},
        {"name": "PHPSESSID", "value": "x", "domain": "lib.snu.ac.kr", "path": "/", "secure": True},
    ],
    "origins": [],
}


def entry(is_login: str) -> str:
    return f'<script>var user_data = \'{{"a":1}}\'; let isLogin = "{is_login}";</script>'


class _Resp(io.BytesIO):
    def __init__(self, url, body):
        super().__init__(body.encode())
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _Site:
    def __init__(self, is_login="true", floor_url=f"{B}/pc/booking/floorList", entry_body=None):
        self.is_login = is_login
        self.floor_url = floor_url
        self.entry_body = entry_body
        self.urls: list[str] = []
        self.sent_cookies: list[str] = []

    def build(self, *handlers, **kw):
        jar = next(h.cookiejar for h in handlers if isinstance(h, urllib.request.HTTPCookieProcessor))
        self.allowed = kw.get("allowed_hosts")
        site = self

        class Opener:
            def open(self, req, timeout=None):
                site.urls.append(req.full_url)
                site.sent_cookies = sorted(c.name for c in jar)
                if "/SSOweb.jsp" in req.full_url:
                    return _Resp(req.full_url, site.entry_body if site.entry_body is not None else entry(site.is_login))
                if "/pc/login/loginSSO" in req.full_url:
                    jar.set_cookie(http.cookiejar.Cookie(0, "JSESSIONID", "seat", None, False, "k-rsv.snu.ac.kr", False, False,
                                                         "/NEW_SNU_BOOKING", True, True, None, False, None, None, {}))
                    return _Resp(f"{B}/SSOweb.jsp?login=Y", "<html></html>")
                if "/pc/booking/floorList" in req.full_url:
                    return _Resp(site.floor_url, "<html>floors</html>")
                raise AssertionError(req.full_url)

        return Opener()


class SeatHttpTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_fp = Path(self._tmp.name) / "browser_state.json"
        self.state_fp.write_text(json.dumps(SSO_STATE), encoding="utf-8")
        for p in (
            mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._tmp.name}),
            mock.patch.object(paths, "browser_state_file", return_value=self.state_fp),
            mock.patch("snu_core.adapters.browser.get_browser_adapter", side_effect=AssertionError("a browser was opened")),
            _sso_fakes.no_network_probe(),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _run(self, site):
        with mock.patch.object(security, "build_safe_opener", side_effect=site.build):
            return ls._establish_cookies()

    def test_signed_in_entry_opens_the_site(self):
        site = _Site()
        cookies = self._run(site)
        self.assertEqual([(c["name"], c["value"]) for c in cookies], [("JSESSIONID", "seat")])
        self.assertTrue(all(c["domain"] == "k-rsv.snu.ac.kr" for c in cookies))
        self.assertEqual(site.allowed, {"k-rsv.snu.ac.kr", "nsso.snu.ac.kr"})
        self.assertNotIn("PHPSESSID", site.sent_cookies)  # only the SSO cookies go out
        self.assertFalse(any("SSOService.do" in u for u in site.urls))  # never the plain-http relay form

    def test_entry_saying_signed_out_is_decided_by_the_sso(self):
        with _sso_fakes.signed_out(), self.assertRaises(auth.AuthRequiredError):
            self._run(_Site(is_login="false"))
        with _sso_fakes.alive(), self.assertRaises(ls.sso.SiteRefused):
            self._run(_Site(is_login="false"))

    def test_changed_entry_page_is_a_site_problem_when_the_login_is_alive(self):
        with _sso_fakes.alive(), self.assertRaises(ls.sso.SiteRefused):
            self._run(_Site(entry_body="<html>점검 중</html>"))

    def test_bounced_to_a_login_page_is_decided_by_the_sso(self):
        with _sso_fakes.alive(), self.assertRaises(ls.sso.SiteRefused):
            self._run(_Site(floor_url=f"{B}/pc/login/loginForm"))
        with _sso_fakes.signed_out(), self.assertRaises(auth.AuthRequiredError):
            self._run(_Site(floor_url=f"{B}/pc/login/loginForm"))

    def test_network_error_is_not_a_login_problem(self):
        def down(*a, **k):
            raise urllib.error.URLError("down")

        with mock.patch.object(security, "build_safe_opener", return_value=mock.Mock(open=down)):
            with self.assertRaises(RuntimeError) as ctx:
                ls._establish_cookies()
        self.assertNotIsInstance(ctx.exception, auth.AuthRequiredError)
        self.assertIn("연결하지 못해서", str(ctx.exception))

    def test_no_saved_sso_cookies_is_a_new_login_without_a_request(self):
        self.state_fp.write_text(json.dumps({"cookies": [], "origins": []}), encoding="utf-8")
        site = _Site()
        with self.assertRaises(auth.AuthRequiredError):
            self._run(site)
        self.assertEqual(site.urls, [])


class _SlowClient:
    """Answers getSectorList / getRoomList / getSeatInfoFromList after a delay, recording call order."""

    def __init__(self, delay=0.2):
        import threading
        self.delay = delay
        self.calls: list[tuple] = []
        self.lock = threading.Lock()

    def json(self, endpoint, data=None, **kw):
        import time as _t
        with self.lock:
            self.calls.append((endpoint, tuple(sorted((data or {}).items()))))
        _t.sleep(self.delay)
        if endpoint == "getSectorList":
            lib, floor = data["libno"], data["floorno"]
            return {"successYN": "Y", "SectorList": [{"SECTORNO": lib * 1000 + floor, "NAME": f"{lib}-{floor}", "ROOMNO": 1,
                                                      "DAY_FROM": 0, "DAY_TO": 3}]}
        if endpoint == "getSeatInfoFromList":
            return {"successYN": "Y", "seatInfo": {"GR_MIN": 2, "GR_MAX": 6}}
        if endpoint == "getRoomList":
            return {"successYN": "Y", "BookingTimeList": [{"NAME": "R", "SEATNO": 1, "ABLETIME": "", "OPENTIME": "0900", "CLOSETIME": "2200"}]}
        raise AssertionError(endpoint)


class ParallelReadsTest(unittest.TestCase):
    def test_rooms_left_out_by_group_size_are_not_read(self):
        c = _SlowClient(delay=0)
        sizes = {1: (2, 4), 2: (6, 10)}

        def group_size(client, sec):
            return sizes[sec["SECTORNO"]]

        def room_rows(client, sec, day):
            if sec["SECTORNO"] == 2:
                raise RuntimeError("this room's read fails")
            return []

        with mock.patch.object(ls, "_sectors", return_value=[
            {"SECTORNO": n, "NAME": f"s{n}", "ROOMNO": 1, "DAY_FROM": 0, "DAY_TO": 3, "_libno": 1} for n in (1, 2)
        ]), mock.patch.object(ls, "_sector_kind", return_value=("room", "")), \
                mock.patch.object(ls, "_sector_public", side_effect=lambda s: {"sector": s["SECTORNO"]}), \
                mock.patch.object(ls, "_group_size", side_effect=group_size), \
                mock.patch.object(ls, "_room_rows", side_effect=room_rows):
            r = ls.library_rooms_free(client=c, people=3)
        self.assertEqual([g["sector"] for g in r["sectors"]], [1])

    def test_sector_lists_come_in_floor_order_and_fast(self):
        import time as _t
        serial = _SlowClient(delay=0)
        expected = ls._sectors(serial)
        c = _SlowClient(delay=0.2)
        t = _t.monotonic()
        got = ls._sectors(c)
        took = _t.monotonic() - t
        self.assertEqual([s["SECTORNO"] for s in got], [s["SECTORNO"] for s in expected])
        floors = sum(len(v["floors"]) for k, v in ls.LIBRARIES.items() if k in (1, 2))
        self.assertLess(took, 0.2 * floors / 2)  # one after another would take 0.2 s per floor

    def test_rooms_read_in_parallel_in_sector_order(self):
        import time as _t
        c = _SlowClient(delay=0.2)
        with mock.patch.object(ls, "_sectors", return_value=[
            {"SECTORNO": n, "NAME": f"s{n}", "ROOMNO": 1, "DAY_FROM": 0, "DAY_TO": 3, "_libno": 1} for n in range(1, 9)
        ]), mock.patch.object(ls, "_sector_kind", return_value=("room", "")), \
                mock.patch.object(ls, "_sector_public", side_effect=lambda s: {"sector": s["SECTORNO"]}):
            t = _t.monotonic()
            r = ls.library_rooms_free(client=c)
            took = _t.monotonic() - t
        self.assertEqual([g["sector"] for g in r["sectors"]], list(range(1, 9)))
        self.assertLess(took, 8 * 2 * 0.2 / 2)


class _IsolatedData(unittest.TestCase):
    """Never touch the real data folder (the seat cache lives there)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        st.enter_context(mock.patch.object(paths, "get_data_dir", return_value=self.dir))
        st.enter_context(mock.patch.object(paths, "browser_state_file", return_value=self.dir / "browser_state.json"))
        st.enter_context(mock.patch.object(paths, "library_seat_state_file", return_value=self.dir / "library_seat_state.json"))


class ReopenOnceTest(_IsolatedData):
    def _client(self, establish, send):
        c = ls.KrsvClient(establish=establish, opener_factory=lambda cookies: cookies[0]["value"])
        c._load_cached = lambda *_a: None
        c._send = send
        return c

    def test_parallel_reads_reopen_an_ended_session_once(self):
        import threading
        opened = []
        barrier = threading.Barrier(8)

        def establish():
            opened.append(1)
            return [{"name": "JSESSIONID", "value": str(len(opened)), "domain": "k-rsv.snu.ac.kr", "path": "/"}]

        def send(opener, path, data, os_kind, want):
            if opener == "1":
                try:
                    barrier.wait(timeout=2)  # all eight see the first session end at the same time
                except threading.BrokenBarrierError:
                    pass
                raise ls.SessionExpired()
            return {"successYN": "Y", "SectorList": []}

        c = self._client(establish, send)
        c._get_opener(fresh=False)
        self.assertEqual(ls._parallel(lambda i: c.json("getSectorList", {"i": i}), list(range(8))), [{"successYN": "Y", "SectorList": []}] * 8)
        self.assertEqual(len(opened), 2)  # the first session, then one reopen for all eight

    def test_a_failed_reopen_is_shared_not_repeated(self):
        import threading
        opened = []
        barrier = threading.Barrier(8)

        def establish():
            opened.append(1)
            if len(opened) > 1:
                raise auth.AuthRequiredError("SSO 끝남")
            return [{"name": "JSESSIONID", "value": "1", "domain": "k-rsv.snu.ac.kr", "path": "/"}]

        def send(opener, path, data, os_kind, want):
            try:
                barrier.wait(timeout=2)
            except threading.BrokenBarrierError:
                pass
            raise ls.SessionExpired()

        c = self._client(establish, send)
        c._get_opener(fresh=False)
        errors = []

        def read(i):
            try:
                c.json("getSectorList", {"i": i})
            except auth.AuthRequiredError as e:
                errors.append(e)

        ls._parallel(read, list(range(8)))
        self.assertEqual(len(errors), 8)
        self.assertEqual(len(opened), 2)  # the first session, then one failed reopen for all eight

    def test_after_a_shared_reopen_failure_the_next_read_reopens_again_with_a_coarse_clock(self):
        import threading
        opened = []
        barrier = threading.Barrier(4)

        def establish():
            opened.append(1)
            if len(opened) == 2:
                raise RuntimeError("잠깐 연결 안 됨")
            return [{"name": "JSESSIONID", "value": str(len(opened)), "domain": "k-rsv.snu.ac.kr", "path": "/"}]

        def send(opener, path, data, os_kind, want):
            if opener == "1":
                if "i" in data:  # only the four parallel reads meet here
                    barrier.wait(timeout=2)
                raise ls.SessionExpired()
            return {"successYN": "Y"}

        # Windows' clock moves in ~15 ms steps: every read below sees the same time.
        with mock.patch.object(ls.time, "monotonic", return_value=1000.0):
            c = self._client(establish, send)
            c._get_opener(fresh=False)
            errors = []

            def read(i):
                try:
                    c.json("x", {"i": i})
                except RuntimeError as e:
                    errors.append(e)

            ls._parallel(read, list(range(4)))
            self.assertEqual((len(errors), len(opened)), (4, 2))  # one failed reopen, shared by all four
            self.assertEqual(c.json("x"), {"successYN": "Y"})  # a later read tries again
            self.assertEqual(len(opened), 3)


class LaterReadTriesAgainTest(_IsolatedData):
    def test_a_failed_open_does_not_block_later_reads(self):
        attempts = []

        def establish():
            attempts.append(1)
            if len(attempts) == 1:
                raise RuntimeError("잠깐 연결 안 됨")
            return [{"name": "JSESSIONID", "value": "ok", "domain": "k-rsv.snu.ac.kr", "path": "/"}]

        c = ls.KrsvClient(establish=establish, opener_factory=lambda cookies: cookies[0]["value"])
        c._load_cached = lambda *_a: None
        with self.assertRaises(RuntimeError):
            c._get_opener(fresh=False)
        self.assertEqual(c._get_opener(fresh=False), "ok")
        self.assertEqual(len(attempts), 2)


    def test_a_coarse_clock_does_not_share_an_old_failure(self):
        # Windows' clock moves in ~15 ms steps: a read right after a failure can see the same time.
        with mock.patch.object(ls.time, "monotonic", return_value=1000.0):
            self.test_a_failed_open_does_not_block_later_reads()

class CacheIdentityTest(_IsolatedData):
    def test_session_opened_under_one_login_is_not_saved_under_another(self):
        (self.dir / "browser_state.json").write_text(json.dumps(SSO_STATE), encoding="utf-8")

        def establish():
            # another program signs a different student in while the site opens
            other = {"cookies": [{"name": "pni_token", "value": "OTHER", "domain": ".snu.ac.kr", "path": "/"}], "origins": []}
            (self.dir / "browser_state.json").write_text(json.dumps(other), encoding="utf-8")
            return [{"name": "JSESSIONID", "value": "seat", "domain": "k-rsv.snu.ac.kr", "path": "/"}]

        c = ls.KrsvClient(establish=establish, opener_factory=lambda cookies: object())
        # the session belongs to the login it was opened from: not saved under the new one
        c._get_opener(fresh=True)
        self.assertFalse((self.dir / "library_seat_state.json").exists())

    def test_same_login_is_saved(self):
        (self.dir / "browser_state.json").write_text(json.dumps(SSO_STATE), encoding="utf-8")
        c = ls.KrsvClient(establish=lambda: [{"name": "JSESSIONID", "value": "seat", "domain": "k-rsv.snu.ac.kr", "path": "/"}],
                          opener_factory=lambda cookies: object())
        c._get_opener(fresh=True)
        self.assertTrue((self.dir / "library_seat_state.json").exists())
