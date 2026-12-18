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
