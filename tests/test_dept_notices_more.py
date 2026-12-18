"""More department / college boards: JSON list APIs, medical CMS, path paging, proxies, pacing.

All fetches are mocked; no network.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import unittest
from unittest import mock

from snu_core import cli, dept_boards, dept_notices as dn

FIXED_TODAY = dt.date(2026, 12, 14)

NAC_PAGE = """<ul class="list">
<li><a href="#" onclick="goToDetail('1201'); return false;"><span class="cate">[학사]</span>
<span class="subject">2027학년도 1학기 S-CARD 발급 안내</span>
<span class="date">2026-12-14</span><span class="hit">조회 31</span></a></li>
<li><a href="#" onclick="goToDetail('1190'); return false;">
<span class="subject ellipsis">겨울방학 도서관 운영 안내</span>
<span class="date">2026.12.03</span><span class="hit">조회 77</span></a></li>
</ul>"""

PSIR_JSON = json.dumps({
    "headerlist": [{"pid": "A100", "title": "[공지] 전공 진입 안내", "regDate": "2026-12-01 10:00:00", "regName": "Staff Person"}],
    "list": [{"pid": "B200", "title": "2027학년도 1학기 등록, 복학 일정 안내", "regDate": "2026-12-08 09:00:00", "regName": "Staff Person"}],
}, ensure_ascii=False)

DAAE_JSON = json.dumps({"list": [
    {"idx": 55, "category": "notice", "title": "[학사] 강의평가 안내", "post_date": "2026-12-08", "username": "Staff Person"},
    {"idx": 56, "category": "news", "title": "수상 소식", "post_date": "2026-12-09", "username": "Staff Person"},
]}, ensure_ascii=False)

GSPA_JSON = json.dumps({"ListBoardInfo": [
    {"Idx": 9001, "Title": "학위논문 심사 일정 안내", "RegDate": "2026-12-10T09:00:00", "Writer": "Staff Person", "Name": "Staff Person"},
]}, ensure_ascii=False)

ART_PAGE = """<ul>
<li><a href="https://art.snu.ac.kr/notice/2027-entrance/?catemenu=Notice&amp;type=Events">[학사/입시] 2027학년도 신입학생 정시모집 안내</a><span>2026.11.27</span></li>
<li><a href="https://art.snu.ac.kr/notice/page/2/?catemenu=Notice">2</a></li>
</ul>"""

WP_HTML_PAGE = """<article><h2><a href="https://aerd.snu.ac.kr/2027-spring-schedule/">[학사] 2027학년도 1학기 학사 일정</a></h2><time>2026-12-11</time></article>
<a href="https://aerd.snu.ac.kr/category/notice/">공지</a> <span>2026-12-12</span>
<a href="https://aerd.snu.ac.kr/wp-login.php/">로그인</a> <span>2026-12-12</span>"""

GNU_WITH_FILE = """<table>
<tr><td><a href="https://law.snu.ac.kr/bbs/board.php?bo_table=normal_board&amp;wr_id=77">조교 공개채용 공고</a></td><td>2026-12-14</td></tr>
<tr><td><a href="https://law.snu.ac.kr/bbs/download.php?bo_table=normal_board&amp;wr_id=77&amp;no=0">첨부.hwp</a></td><td>2027-03-01</td></tr>
</table>"""


def _board(bid: str) -> dict:
    return next(b for b in dn.BOARD_LIST if b["board_id"] == bid)


@contextlib.contextmanager
def _today():
    with mock.patch.object(dn, "_today", return_value=FIXED_TODAY):
        yield


class NewParserTests(unittest.TestCase):
    def test_medical_cms_rows(self):
        with _today():
            rows = dn.parse_nac(NAC_PAGE, "https://medicine.snu.ac.kr/fnt/nac/selectNoticeList.do?bbsId=BBSMSTR_000000000001")
        self.assertEqual([r["date"] for r in rows], ["2026-12-14", "2026-12-03"])
        self.assertEqual(rows[0]["title"], "2027학년도 1학기 S-CARD 발급 안내")
        self.assertEqual(rows[0]["url"], "https://medicine.snu.ac.kr/fnt/nac/selectNoticeDetail.do?bbsId=BBSMSTR_000000000001&nttId=1201")
        self.assertNotIn("조회", repr(rows))

    def test_medical_cms_rows_with_the_link_inside_the_subject(self):
        # dentistry: the id sits inside the subject, then the poster's name, then the date
        page = """<div class="board_list"><ul>
        <li class="cont"><span class="subject ellipsis"><a href="#" onclick="goToDetail('14817') ; return false;">특별수강생 선발계획 알림</a></span>
        <span class="name">가나다</span><span class="date">2026.12.17</span><span class="hit">조회 31</span></li>
        </ul><ul>
        <li class="cont"><span class="subject ellipsis"><a href="#" onclick="goToDetail('14814') ; return false;">장학생 선발 안내</a></span>
        <span class="name">라마바</span><span class="date">2026.12.16</span></li></ul></div>"""
        with _today():
            rows = dn.parse_nac(page, "https://dentistry.snu.ac.kr/fnt/nac/selectNoticeList.do?bbsId=BBS_0000000000001")
        self.assertEqual([(r["url"][-5:], r["title"], r["date"]) for r in rows],
                         [("14817", "특별수강생 선발계획 알림", "2026-12-17"), ("14814", "장학생 선발 안내", "2026-12-16")])
        self.assertNotIn("가나다", repr(rows))

    def test_medical_cms_subject_with_a_highlight_inside(self):
        page = """<ul><li class="cont"><span class="subject"><a onclick="goToDetail('123')">
        <span class="keyword">장학</span> 신청 안내</a></span><span class="date">2026.12.16</span></li></ul>"""
        with _today():
            rows = dn.parse_nac(page, "https://dentistry.snu.ac.kr/fnt/nac/selectNoticeList.do?bbsId=BBS_0000000000001")
        self.assertEqual([(r["url"][-3:], r["title"]) for r in rows], [("123", "장학 신청 안내")])

    def test_medical_cms_needs_board_id(self):
        self.assertEqual(dn.parse_nac(NAC_PAGE, "https://medicine.snu.ac.kr/fnt/nac/selectNoticeList.do"), [])

    def test_json_lists_never_carry_poster_names(self):
        with _today():
            psir = dn._json_rows("psir", PSIR_JSON, "https://psir.snu.ac.kr/event/listProc")
            daae = dn._json_rows("daae", DAAE_JSON, "https://architecture.snu.ac.kr/rest/activities/getPosts")
            gspa = dn._json_rows("gspa", GSPA_JSON, "https://gspa.snu.ac.kr/kr/Rest/Board/List/Notice")
        self.assertEqual([r["url"] for r in psir], ["https://psir.snu.ac.kr/event/A100", "https://psir.snu.ac.kr/event/B200"])
        self.assertEqual(psir[1]["date"], "2026-12-08")
        self.assertEqual(len(daae), 1)  # news item skipped
        self.assertEqual(daae[0]["url"], "https://architecture.snu.ac.kr/post/55")
        self.assertEqual(gspa[0]["url"], "https://gspa.snu.ac.kr/kr/Board/Detail/Notice/9001")
        self.assertEqual(gspa[0]["date"], "2026-12-10")
        self.assertNotIn("Staff Person", repr(psir + daae + gspa))

    def test_json_list_rejects_html(self):
        with self.assertRaises(RuntimeError):
            dn._json_rows("psir", "<html>로그인</html>", "https://psir.snu.ac.kr/")

    def test_art_drops_list_params_and_page_links(self):
        rows = dn.parse_link_rows(ART_PAGE, _board("art")["url"], dn.ENGINES["artwp"]["link"], dn.ENGINES["artwp"].get("drop", ()))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://art.snu.ac.kr/notice/2027-entrance/")

    def test_wordpress_html_list_skips_category_and_admin_links(self):
        rows = dn.parse_link_rows(WP_HTML_PAGE, _board("aerd")["url"], dn.ENGINES["wp_html"]["link"])
        self.assertEqual([r["url"] for r in rows], ["https://aerd.snu.ac.kr/2027-spring-schedule/"])

    def test_host_placeholder_does_not_match_other_hosts(self):
        page = '<a href="https://evil.example/notice/x/">가짜 공지</a> 2026-12-01'
        self.assertEqual(dn.parse_link_rows(page, _board("art")["url"], dn.ENGINES["artwp"]["link"]), [])

    def test_gnuboard_ignores_attachment_downloads(self):
        rows = dn.parse_link_rows(GNU_WITH_FILE, _board("law")["url"], dn.ENGINES["gnuboard"]["link"])
        self.assertEqual([r["title"] for r in rows], ["조교 공개채용 공고"])


class RequestTests(unittest.TestCase):
    def test_json_boards_post_their_list_call(self):
        calls: list[tuple[str, bytes | None]] = []

        def fetch(url, body=None):
            calls.append((url, body))
            if "architecture" in url:
                return DAAE_JSON, url
            return GSPA_JSON, url

        with _today():
            rows = dn.read_board(_board("architecture"), "강의평가", fetch=fetch)
            dn.read_board(_board("gspa"), "", pages=3, fetch=fetch)
        self.assertEqual(calls[0][0], "https://architecture.snu.ac.kr/rest/activities/getPosts")
        self.assertEqual(json.loads(calls[0][1])["search"], "강의평가")
        self.assertEqual([r["title"] for r in rows], ["[학사] 강의평가 안내"])
        gspa_calls = [c for c in calls if "gspa" in c[0]]
        self.assertEqual(len(gspa_calls), 1)  # one list call; the site ignores page numbers
        self.assertIsNotNone(gspa_calls[0][1])

    def test_psir_uses_get_with_board_type(self):
        seen: list[str] = []

        def fetch(url, body=None):
            self.assertIsNone(body)
            seen.append(url)
            return PSIR_JSON, url

        with _today():
            dn.read_board(_board("psir"), fetch=fetch)
            dn.read_board(_board("psir-grad"), fetch=fetch)
        self.assertIn("type=01", seen[0])
        self.assertIn("type=04", seen[1])

    def test_path_paging(self):
        seen: list[str] = []

        def fetch(url, body=None):
            seen.append(url)
            return ART_PAGE, url

        with _today():
            dn.read_board(_board("art"), pages=2, fetch=fetch)
        self.assertNotIn("/page/", seen[0])
        self.assertTrue(seen[1].startswith("https://art.snu.ac.kr/notice/page/2/?"))

    def test_paced_host_waits_between_calls(self):
        clock = [100.0]
        waits: list[float] = []
        with mock.patch.object(dn.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(dn.time, "sleep", side_effect=lambda s: (waits.append(s), clock.__setitem__(0, clock[0] + s))), \
                mock.patch.dict(dn._HOST_GATES, {}, clear=True):
            dn._paced("snudorm.snu.ac.kr", lambda: ("a", "u"))
            dn._paced("snudorm.snu.ac.kr", lambda: ("b", "u"))
            dn._paced("physics.snu.ac.kr", lambda: ("c", "u"))
        self.assertEqual(len(waits), 1)
        self.assertAlmostEqual(waits[0], dn.PACED_HOSTS["snudorm.snu.ac.kr"])


class MatchAndProxyTests(unittest.TestCase):
    def test_every_proxy_unit_points_at_a_board(self):
        aliases = {a for b in dept_boards.BOARDS for a in b[6]}
        for unit in dept_boards.PROXY_REASONS:
            self.assertIn(unit, aliases, unit)

    def test_exact_unit_name_wins_over_substring(self):
        self.assertEqual({b["board_id"] for b in dn.match_boards("의예과")}, {"medicine"})
        self.assertNotIn("chem", {b["board_id"] for b in dn.match_boards("응용생물화학부")})
        self.assertIn("chem", {b["board_id"] for b in dn.match_boards("화학부")})

    def test_new_short_names(self):
        self.assertEqual({b["board_id"] for b in dn.match_boards("정외")}, {"psir", "psir-grad"})
        self.assertEqual(len(dn.match_boards("기숙사")), 11)
        self.assertEqual({b["board_id"] for b in dn.match_boards("로스쿨")}, {"law", "law-scholar"})

    def test_proxied_unit_is_named_in_result_and_cli(self):
        page = '<a href="/community/notice?md=v&amp;bbsidx=1">인문대 공지</a> 2026-12-14'

        def fetch(url, body=None):
            return page, url

        with _today():
            res = dn.dept_notices(dept="철학과", fetch=fetch)
        self.assertEqual(res["proxied_for"][0]["unit"], "철학과")
        self.assertIn("인문대학", res["note"])
        buf = io.StringIO()
        with _today(), mock.patch.object(dn, "_http_get", side_effect=fetch), contextlib.redirect_stdout(buf):
            cli.main(["portal", "dept-notices", "--dept", "철학과"])
        self.assertIn("철학과:", buf.getvalue())

    def test_unit_with_own_board_is_not_proxied(self):
        def fetch(url, body=None):
            return PSIR_JSON, url

        with _today():
            res = dn.dept_notices(dept="정치외교학부", fetch=fetch)
        self.assertEqual(res["proxied_for"], [])


if __name__ == "__main__":
    unittest.main()
