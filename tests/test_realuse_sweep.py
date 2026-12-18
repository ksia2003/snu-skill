"""Regressions found by using the CLI like a student on leave would (no network: every fetch is mocked)."""

import contextlib
import io
import json
import unittest
from unittest import mock

from snu_core import cli, library, portal, security, sugang

_ITEM_HTML = """
<div class="search-result-con"><small><em class="fc-orange">1</em>건</small></div>
<div class="course-info-list"><div class="course-info-item">
  <div class="left">
    <input type="hidden" name="openSchyy" value="{year}" />
    <input type="hidden" name="openShtmFg" value="{shtm}" />
    <input type="hidden" name="openDetaShtmFg" value="U000300001" />
    <input type="hidden" name="sbjtNm" value="반응공학 1" />
    <input type="hidden" name="sbjtCd" value="458.303" />
    <input type="hidden" name="ltNo" value="001" />
    <input type="hidden" name="sbjtSubhCd" value="000" />
  </div>
  <div>
    <div class="course-name">[학사] [전필] <strong>반응공학 1</strong></div>
    <ul class="course-info">
      <li class="txt"><span>교수A</span><span>화학생물공학부</span><span>458.303(001)</span></li>
      <li class="txt"><span>수강신청인원/정원(재학생) <em>0/70 (70)</em></span><span>학점 <em>3</em></span>
        <span><span></span></span></li>
    </ul>
  </div>
</div></div>
"""
_EMPTY_HTML = '<div class="search-result-con"><small><em class="fc-orange">0</em>건</small></div>'


def _winter_site(next_year_has_course: bool):
    def fake(path, *, form=None, is_ajax=False, timeout=15.0):
        if "cc100ajax.action" in path:
            return json.dumps(
                {"currSchyy": "2026", "currShtmFg": "U000200002", "currDetaShtmFg": "U000300002"}
            ).encode("utf-8")
        f = form or {}
        term = (f.get("srchOpenSchyy"), f.get("srchOpenShtm"))
        if term == ("2027", "U000200001U000300001") and next_year_has_course:
            return _ITEM_HTML.format(year="2027", shtm="U000200001").encode("utf-8")
        if term == ("2026", "U000200002U000300001"):
            return _ITEM_HTML.format(year="2026", shtm="U000200002").encode("utf-8")
        return _EMPTY_HTML.encode("utf-8")

    return fake


class SugangWinterDefaultTermTests(unittest.TestCase):
    def test_winter_search_prefers_next_years_first_semester(self):
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=_winter_site(True)):
            res = sugang.sugang_search("반응공학")
        self.assertEqual((res["year"], res["semester_label"]), (2027, "1학기"))
        self.assertEqual(res["auto_fallback_from_seasonal"], "겨울학기")
        self.assertEqual(res["count"], 1)

    def test_winter_search_falls_back_to_second_semester_when_next_catalog_empty(self):
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=_winter_site(False)):
            res = sugang.sugang_search("반응공학")
        self.assertEqual((res["year"], res["semester_label"]), (2026, "2학기"))
        self.assertEqual(res["count"], 1)

    def test_winter_and_next_semester_are_searched_at_the_same_time(self):
        # each search can take 15-25 s on the school's side; two in a row doubled the wait
        import threading

        site = _winter_site(True)
        both_in = threading.Barrier(2, timeout=2)

        def fetch(path, *a, **k):
            if "cc100InterfaceSrch" in path:
                both_in.wait()  # raises if the second search only starts after the first ends
            return site(path, *a, **k)

        with mock.patch.object(sugang, "_sugang_fetch", side_effect=fetch):
            res = sugang.sugang_search("반응공학")
        self.assertEqual((res["year"], res["semester_label"]), (2027, "1학기"))

    def _site(self, *, winter_has_course, next_fails=False, hold=None, log=None):
        """`_winter_site`, but the winter term can hold the course, the next 1학기 can be slow or fail,
        and every search request is logged as (year, term, page)."""
        base = _winter_site(True)

        def fake(path, *, form=None, is_ajax=False, timeout=15.0):
            f = form or {}
            if "cc100InterfaceSrch" in path:
                term = (f.get("srchOpenSchyy"), f.get("srchOpenShtm"), f.get("pageNo"))
                if log is not None:
                    log.append(term)
                if term[:2] == ("2026", "U000200002U000300002") and winter_has_course:
                    return _ITEM_HTML.format(year="2026", shtm="U000200002").encode("utf-8")
                if term[:2] == ("2027", "U000200001U000300001"):
                    if hold is not None:
                        hold.wait(5)
                    if next_fails:
                        raise RuntimeError("다음 학기 실패")
            return base(path, form=form, is_ajax=is_ajax, timeout=timeout)

        return fake

    def test_found_in_winter_does_not_wait_for_or_fail_on_the_next_semester(self):
        import threading
        import time as real_time

        hold = threading.Event()
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=self._site(winter_has_course=True, next_fails=True, hold=hold)):
            start = real_time.monotonic()
            res = sugang.sugang_search("반응공학")
            took = real_time.monotonic() - start
            hold.set()
            for _ in range(100):  # let the look-ahead finish before the patch is undone
                if sugang._LOOK_AHEAD.acquire(blocking=False):
                    sugang._LOOK_AHEAD.release()
                    break
                real_time.sleep(0.01)
        self.assertEqual(res["count"], 1)
        self.assertNotIn("auto_fallback_from_seasonal", res)
        self.assertLess(took, 1.0)

    def test_empty_winter_passes_on_the_next_semesters_error(self):
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=self._site(winter_has_course=False, next_fails=True)):
            with self.assertRaises(RuntimeError):
                sugang.sugang_search("반응공학")

    def test_the_looked_ahead_page_is_reused_not_fetched_again(self):
        log = []
        base = self._site(winter_has_course=False, log=log)
        one = _ITEM_HTML.format(year="2027", shtm="U000200001")
        head, item = one.split('<div class="course-info-list">', 1)

        def fake(path, *, form=None, **kw):
            f = form or {}
            got = base(path, form=form, **kw)
            if "cc100InterfaceSrch" in path and f.get("srchOpenSchyy") == "2027":
                n = 10 if f.get("pageNo") == "1" else 1  # 11 courses: a full first page and one more
                body = head.replace(">1</em>", ">11</em>") + ('<div class="course-info-list">' + item) * n
                return body.encode("utf-8")
            return got

        with mock.patch.object(sugang, "_sugang_fetch", side_effect=fake):
            res = sugang.sugang_search("반응공학", limit=20)
        self.assertEqual(res["year"], 2027)
        self.assertEqual(log.count(("2027", "U000200001U000300001", "1")), 1)
        self.assertEqual(log.count(("2027", "U000200001U000300001", "2")), 1)

    def test_no_thread_for_the_look_ahead_falls_back_to_one_after_the_other(self):
        with mock.patch.object(sugang, "_in_background", side_effect=RuntimeError("can't start new thread")), \
                mock.patch.object(sugang, "_sugang_fetch", side_effect=self._site(winter_has_course=False)):
            res = sugang.sugang_search("반응공학")
        self.assertEqual(res["year"], 2027)
        self.assertTrue(sugang._LOOK_AHEAD.acquire(blocking=False))  # the slot was given back
        sugang._LOOK_AHEAD.release()

    def test_only_one_look_ahead_at_a_time(self):
        self.assertTrue(sugang._LOOK_AHEAD.acquire(blocking=False))  # another search is already looking ahead
        try:
            log = []
            with mock.patch.object(sugang, "_sugang_fetch", side_effect=self._site(winter_has_course=True, log=log)):
                sugang.sugang_search("반응공학")
            self.assertEqual([x[:2] for x in log], [("2026", "U000200002U000300002")])
        finally:
            sugang._LOOK_AHEAD.release()

    def test_at_most_two_requests_reach_the_course_server_at_once(self):
        import io
        import threading
        import time as real_time

        now = {"n": 0, "peak": 0}
        lock = threading.Lock()

        class Resp(io.BytesIO):
            def geturl(self):
                return "https://sugang.snu.ac.kr/sugang/cc/cc100InterfaceSrch.action"

            def __exit__(self, *a):
                with lock:
                    now["n"] -= 1
                return False

        class Opener:
            def open(self, req, timeout=None):
                with lock:
                    now["n"] += 1
                    now["peak"] = max(now["peak"], now["n"])
                real_time.sleep(0.05)
                return Resp(b"{}")

        with mock.patch.object(sugang.security, "build_safe_opener", return_value=Opener()):
            threads = [threading.Thread(target=sugang._sugang_fetch, args=("/sugang/cc/cc100ajax.action",)) for _ in range(6)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(5)
        self.assertEqual(now["peak"], 2)

    def test_explicit_winter_still_has_no_fallback(self):
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=_winter_site(True)):
            res = sugang.sugang_search("반응공학", semester="winter")
        self.assertEqual(res["count"], 0)
        self.assertNotIn("auto_fallback_from_seasonal", res)

    def test_listing_shows_missing_teacher_and_time_plainly(self):
        d = {
            "ok": True, "year": 2027, "semester_label": "1학기", "total": 1, "count": 1, "page": 1,
            "auto_fallback_from_seasonal": "겨울학기",
            "courses": [{
                "degree": "학사", "classification": "전선", "title": "반응공학 1",
                "course_code": "M3636.000400", "section": "001", "professor": "", "department": "",
                "credits": 3, "schedule": "", "remaining_seats": 5, "is_full": False,
                "enrolled": 0, "quota": 5, "cart_count": 0, "competition_ratio": 0.0,
            }],
        }
        buf = io.StringIO()
        with mock.patch.object(sugang, "sugang_search", return_value=d), contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["sugang", "search", "반응공학"]), 0)
        out = buf.getvalue()
        self.assertIn("겨울학기에는 없어서 정규학기로 바꿔 찾음", out)
        self.assertIn("담당/소속: 담당 미정 | 3학점", out)
        self.assertIn("수업시간: 미정", out)


class PortalNoticeOrderTests(unittest.TestCase):
    def test_dates_normalized(self):
        for raw in ("2026.12.14", "2026. 12. 14", "2026-12-14", " 2026.12.14. "):
            self.assertEqual(portal._normalize_notice_date(raw), "2026-12-14")
        self.assertEqual(portal._normalize_notice_date("어제"), "어제")

    def test_all_boards_listed_newest_first(self):
        def row(cat, nid, date):
            return {"notice_id": f"{cat}:{nid}", "category": cat, "category_label": cat,
                    "title": nid, "created_at": date}

        with mock.patch.object(portal, "_fetch_mysnu_notices", return_value=[row("mysnu", "a", "2026-12-14")]), \
             mock.patch.object(portal, "_fetch_snunow_board_notices",
                               return_value=[row("general", "b", "2026-12-10")]), \
             mock.patch.object(portal, "_fetch_sugang_notices",
                               return_value=[row("sugang", "old", "2026-07-03"), row("sugang", "c", "2026-12-12")]):
            res = portal.portal_notices()
        self.assertEqual([n["title"] for n in res["notices"]], ["a", "c", "b", "old"])


class PortalCalendarUnpublishedYearTests(unittest.TestCase):
    def test_unpublished_year_gets_plain_message(self):
        with mock.patch.object(
            portal, "_http_fetch", side_effect=security.SecurityPolicyError("blocked redirect")
        ):
            with self.assertRaises(RuntimeError) as ctx:
                portal.portal_calendar(year=2099)
        self.assertIn("2099학년도 학사일정은 학교 사이트에 아직 없어", str(ctx.exception))

    def test_default_year_keeps_security_error(self):
        with mock.patch.object(
            portal, "_http_fetch", side_effect=security.SecurityPolicyError("blocked redirect")
        ):
            with self.assertRaises(security.SecurityPolicyError):
                portal.portal_calendar()


class LibraryDisplayTests(unittest.TestCase):
    def test_facility_links_are_entity_decoded(self):
        page = '<a href="https://example.snu/account?vid=82SNU&#038;section=overview">도서 예약 조회</a>'
        with mock.patch.object(library, "_safe_http_get_text", return_value=("", page)):
            res = library.library_facilities()
        self.assertEqual(res["facilities"][0]["url"], "https://example.snu/account?vid=82SNU&section=overview")

    def test_hours_date_is_iso(self):
        def fake(url, timeout=12):
            if "getdaytype" in url:
                return "", '{"daytype":"0","dayname":"평일","today":"20261214"}'
            return "", "<html></html>"

        with mock.patch.object(library, "_safe_http_get_text", side_effect=fake):
            res = library.library_hours()
        self.assertEqual(res["today"], "2026-12-14")


if __name__ == "__main__":
    unittest.main()
