"""Department / college notice boards: parsers, registry, search and failure handling.

All fetches are mocked; no network.
"""

from __future__ import annotations

import datetime as dt
import unittest
from unittest import mock

from snu_core import cli, dept_boards, dept_notices as dn, registry

FIXED_TODAY = dt.date(2026, 12, 14)

WP_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>
<title>Example</title>
<item><title><![CDATA[[학적] 2027학년도 1학기 등록, 복학, 재입학 및 휴학 일정 안내]]></title>
<link>https://stat.snu.ac.kr/2027-1-schedule/</link>
<dc:creator><![CDATA[Staff Person]]></dc:creator>
<pubDate>Tue, 08 Dec 2026 23:30:00 +0000</pubDate></item>
<item><title>[장학] 교내장학금 신청 안내 &amp; 서류</title>
<link>https://stat.snu.ac.kr/scholarship/</link>
<dc:creator>Staff Person</dc:creator>
<pubDate>Wed, 25 Nov 2026 09:00:00 +0000</pubDate></item>
</channel></rss>"""

BBSIDX_PAGE = """<table><tbody>
<tr><td>공지</td><td class="title"><a href="/boards/notice?md=v&amp;bbsidx=900"><span class="cate">[학적]</span> 2027학년도 1학기 복적·재입학 안내</a></td>
<td>홍길동</td><td>2026-12-08</td><td>120</td></tr>
<tr><td>12</td><td class="title"><a href="/boards/notice?md=v&amp;bbsidx=880">강의평가 실시 안내 <img alt="new"></a></td>
<td>관리자</td><td>2026.12.01.</td></tr>
<tr><td>11</td><td class="title"><a href="/boards/notice?md=v&amp;bbsidx=870">수강신청 일정 안내</a></td>
<td>관리자</td><td>2026. 11. 3.</td></tr>
</tbody></table>
<nav><a href="/about">학부 소개 페이지로 가기</a></nav>"""

KBOARD_PAGE = """<ul>
<li class="notice kboard-list-notice"><div class="subject"><a href="/notice/?mod=document&#038;uid=228"><div class="cut-strings">전공배정 절차 안내 (수정)</div></a></div>
<span class="user">학과사무실</span><span class="date">2026-09-23</span></li>
<li><div class="subject"><a href="/notice/?mod=document&#038;uid=271"><div class="cut-strings">2027학년도 1학기 등록, 복학, 재입학 및 휴학 일정 안내</div></a></div>
<span class="user">학과사무실</span><span class="date">2026-12-08</span></li>
</ul>"""

GNUBOARD_MONTH_DAY = """<table>
<tr class="bo_notice"><td><strong class="notice_icon">공지</strong></td><td><a href="https://ere.snu.ac.kr/bbs/board.php?bo_table=sub5_1&amp;wr_id=5">학과 사무실 위치 안내</a></td><td class="td_name">김조교</td><td class="td_datetime">03-02</td></tr>
<tr><td>9</td><td><a href="https://ere.snu.ac.kr/bbs/board.php?bo_table=sub5_1&amp;wr_id=2103">S-CARD 발급 안내</a></td><td class="td_name">김조교</td><td class="td_datetime">11:13</td></tr>
<tr><td>8</td><td><a href="https://ere.snu.ac.kr/bbs/board.php?bo_table=sub5_1&amp;wr_id=2095">2027학년도 1학기 등록, 복학 일정 안내</a></td><td class="td_name">김조교</td><td class="td_datetime">12-08</td></tr>
<tr><td>7</td><td><a href="https://ere.snu.ac.kr/bbs/board.php?bo_table=sub5_1&amp;wr_id=1951">2026학년도 2학기 등록, 복학 일정 안내</a></td><td class="td_name">김조교</td><td class="td_datetime">06-05</td></tr>
<tr><td>6</td><td><a href="https://ere.snu.ac.kr/bbs/board.php?bo_table=sub5_1&amp;wr_id=1760">2026학년도 1학기 등록, 복학 일정 안내</a></td><td class="td_name">김조교</td><td class="td_datetime">12-03</td></tr>
</table>"""

EGOV_PAGE = """<table><tr><td class="subject"><a href="view.do?boardId=26132&amp;menuNo=300052">2027학년도 1학기 등록, 복학, 재입학 및 휴학 일정 안내</a></td><td>학과사무실</td><td>2026.12.08</td></tr>
<tr><td class="subject"><a href="view.do?boardId=26146&amp;menuNo=300052">S-CARD 발급 안내</a></td><td>학과사무실</td><td>2026.12.14</td></tr></table>"""


def _board(bid: str) -> dict:
    return next(b for b in dn.BOARD_LIST if b["board_id"] == bid)


class _Today:
    def __enter__(self):
        self._p = mock.patch.object(dn, "_today", return_value=FIXED_TODAY)
        self._p.start()
        return self

    def __exit__(self, *exc):
        self._p.stop()


class DateTests(unittest.TestCase):
    def test_formats(self):
        with _Today():
            self.assertEqual(dn.find_date("관리자 2026-12-08 120"), "2026-12-08")
            self.assertEqual(dn.find_date("2026.12.01."), "2026-12-01")
            self.assertEqual(dn.find_date("2026. 11. 3."), "2026-11-03")
            self.assertEqual(dn.find_date("2026/12/14"), "2026-12-14")
            self.assertEqual(dn.find_date("26.12.11"), "2026-12-11")
            self.assertEqual(dn.find_date("11:13"), "2026-12-14")
            self.assertEqual(dn.find_date("12-08"), "2026-12-08")
            self.assertEqual(dn.find_date("12-20"), "2025-12-20")  # still ahead this year → last year
            self.assertEqual(dn.find_date("02-882-1234 문의"), "")
            self.assertEqual(dn.find_date("no date"), "")


class ParserTests(unittest.TestCase):
    def test_wp_rss_drops_creator_and_keeps_written_date(self):
        rows = dn.parse_rss(WP_FEED)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["date"], "2026-12-08")  # written as local time, not shifted
        self.assertEqual(rows[1]["title"], "[장학] 교내장학금 신청 안내 & 서류")
        self.assertNotIn("Staff Person", repr(rows))

    @staticmethod
    def _feed(body_chars: int, *, empty_first: bool = False, tail: str = "</channel></rss>") -> bytes:
        items = []
        for i in range(3):
            body = "<p>" + "사진" * body_chars + "</p>"  # a post body with an inlined photo
            content = "<content:encoded/>" if (empty_first and i == 0) else f"<content:encoded><![CDATA[{body}]]></content:encoded>"
            items.append(
                f"<item><title>글 {i}</title><link>https://snudorm.snu.ac.kr/{i}/</link>"
                f"<pubDate>Tue, 08 Dec 2026 10:00:00 +0000</pubDate>"
                f"<description><![CDATA[요약 {i}]]></description>{content}</item>"
            )
        return f"<rss><channel><title>t</title>{''.join(items)}{tail}".encode("utf-8")

    def _get_feed(self, raw: bytes, chunk_size: int = 65536):
        """The board fetch path end to end, with the network answer replaced by `raw`."""
        import io

        class Resp(io.BytesIO):
            headers = {"Content-Type": "application/rss+xml; charset=UTF-8"}

            def geturl(self):
                return "https://snudorm.snu.ac.kr/category/x/feed/"

            def read(self, n=-1):
                return super().read(min(n, chunk_size) if n and n > 0 else chunk_size)

        class Opener:
            def open(self, req, timeout=None):
                return Resp(raw)

        board = {"board_id": "dorm-now", "org": "관악학생생활관", "label": "생활관 NOW", "engine": "wp",
                 "url": "https://snudorm.snu.ac.kr/category/x/"}
        with mock.patch.object(dn.security, "build_safe_opener", return_value=Opener()), \
                mock.patch.dict(dn.PACED_HOSTS, clear=True):
            return dn.read_board(board)

    def test_big_feed_read_without_post_bodies(self):
        big = self._feed(400_000)  # ~7 MB on the wire, like the 생활관 NOW feed
        self.assertGreater(len(big), dn.MAX_BYTES)
        rows = self._get_feed(big)
        self.assertEqual([r["title"] for r in rows], ["글 0", "글 1", "글 2"])
        self.assertEqual(rows[0]["date"], "2026-12-08")

    def test_feed_split_at_every_offset_and_empty_body(self):
        raw = self._feed(5, empty_first=True)
        for chunk_size in range(1, 30):
            rows = self._get_feed(raw, chunk_size)
            self.assertEqual([r["title"] for r in rows], ["글 0", "글 1", "글 2"], chunk_size)

    def test_cut_off_feed_is_an_error_not_a_shorter_list(self):
        with self.assertRaises(RuntimeError):
            self._get_feed(self._feed(5, tail="<item><title>끊긴 글</title>"))

    def test_feed_download_cap(self):
        with mock.patch.object(dn, "FEED_MAX_BYTES", 1000):
            with self.assertRaises(RuntimeError):
                self._get_feed(self._feed(1000))

    def test_bbsidx_rows_without_names(self):
        with _Today():
            rows = dn.parse_link_rows(BBSIDX_PAGE, "https://physics.snu.ac.kr/boards/notice", dn.ENGINES["bbsidx"]["link"])
        self.assertEqual([r["date"] for r in rows], ["2026-12-08", "2026-12-01", "2026-11-03"])
        self.assertEqual(rows[0]["title"], "[학적] 2027학년도 1학기 복적·재입학 안내")
        self.assertEqual(rows[1]["title"], "강의평가 실시 안내")
        self.assertEqual(rows[0]["url"], "https://physics.snu.ac.kr/boards/notice?md=v&bbsidx=900")
        self.assertNotIn("홍길동", repr(rows))
        self.assertNotIn("관리자", repr(rows))

    def test_kboard(self):
        rows = dn.parse_link_rows(KBOARD_PAGE, "https://history.snu.ac.kr/notice/", dn.ENGINES["kboard"]["link"])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["date"], "2026-12-08")
        self.assertEqual(rows[1]["url"], "https://history.snu.ac.kr/notice/?mod=document&uid=271")
        self.assertNotIn("학과사무실", repr(rows))

    def test_gnuboard_month_day_years_follow_list_order(self):
        with _Today():
            rows = dn.parse_link_rows(GNUBOARD_MONTH_DAY, "https://ere.snu.ac.kr/bbs/board.php?bo_table=sub5_1", dn.ENGINES["gnuboard"]["link"])
        got = {r["title"]: r["date"] for r in rows}
        self.assertEqual(got["학과 사무실 위치 안내"], "2026-03-02")  # pinned row: this year
        self.assertEqual(got["S-CARD 발급 안내"], "2026-12-14")  # time only → today
        self.assertEqual(got["2027학년도 1학기 등록, 복학 일정 안내"], "2026-12-08")
        self.assertEqual(got["2026학년도 2학기 등록, 복학 일정 안내"], "2026-06-05")
        self.assertEqual(got["2026학년도 1학기 등록, 복학 일정 안내"], "2025-12-03")
        self.assertNotIn("김조교", repr(rows))

    def test_egov_relative_links(self):
        rows = dn.parse_link_rows(EGOV_PAGE, "https://cbe.snu.ac.kr/cbe/bbs/BMSR00058/list.do?menuNo=300052", dn.ENGINES["egov"]["link"])
        self.assertEqual(rows[0]["url"], "https://cbe.snu.ac.kr/cbe/bbs/BMSR00058/view.do?boardId=26132&menuNo=300052")
        self.assertEqual(rows[1]["date"], "2026-12-14")


class RegistryTests(unittest.TestCase):
    def test_every_board_is_https_snu_or_listed_and_engine_known(self):
        ids = [b[0] for b in dept_boards.BOARDS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 90)
        for bid, org, college, label, url, engine, aliases in dept_boards.BOARDS:
            self.assertTrue(url.startswith("https://"), bid)
            self.assertIn(engine, dn.ENGINES, bid)
            self.assertTrue(org and college and label, bid)

    def test_match_by_name_alias_and_short_name(self):
        self.assertEqual({b["board_id"] for b in dn.match_boards("화학생물공학부")}, {"cbe", "cbe-ug", "cbe-grad"})
        self.assertEqual({b["board_id"] for b in dn.match_boards("화생공")}, {"cbe", "cbe-ug", "cbe-grad"})
        self.assertIn("cals", {b["board_id"] for b in dn.match_boards("식물생산과학부")})
        self.assertIn("music", {b["board_id"] for b in dn.match_boards("피아노과")})
        self.assertEqual(dn.match_boards("없는학과이름"), [])
        dorm = {b["board_id"] for b in dn.match_boards("관악학생생활관")}
        self.assertTrue({"dorm", "dorm-now", "dorm-lnl", "dorm-safety", "dorm-files"} <= dorm)
        self.assertEqual(dorm, {b["board_id"] for b in dn.match_boards("기숙사")})

    def test_mcp_tools_are_public_read_only(self):
        for name in ("portal_dept_notices", "portal_dept_boards"):
            spec = next(t for t in registry.TOOLS if t.name == name)
            self.assertEqual(spec.access_tier, "public")
            self.assertTrue(spec.read_only)


class FetchGuardTests(unittest.TestCase):
    def test_rejects_other_hosts_and_plain_http(self):
        with self.assertRaises(RuntimeError):
            dn._http_get("https://example.com/notice")
        with self.assertRaises(RuntimeError):
            dn._http_get("http://physics.snu.ac.kr/boards/notice")


class SearchTests(unittest.TestCase):
    def _fake_fetch(self, url: str):
        if "stat.snu.ac.kr" in url:
            self.assertIn("/feed/", url)
            return WP_FEED, url
        if "physics.snu.ac.kr" in url:
            return BBSIDX_PAGE, url
        if "cbe.snu.ac.kr" in url:
            return EGOV_PAGE, url
        raise RuntimeError("게시판 서버가 HTTP 503 응답을 줬어.")

    def test_query_across_boards_with_partial_failure(self):
        boards = [_board("stat"), _board("physics"), _board("cbe"), _board("history")]
        with _Today(), mock.patch.object(dn, "BOARD_LIST", boards):
            res = dn.dept_notices(query="복학", fetch=self._fake_fetch)
        self.assertTrue(res["ok"])
        self.assertEqual(res["boards_searched"], 4)
        self.assertEqual([f["board_id"] for f in res["failed_boards"]], ["history"])
        titles = [n["title"] for n in res["notices"]]
        self.assertTrue(all("복학" in t for t in titles))
        self.assertEqual(len(titles), 2)  # stat RSS + cbe; physics rows have no 복학 in title
        self.assertEqual(res["notices"][0]["date"], "2026-12-08")

    def test_search_params_per_engine(self):
        seen: list[str] = []

        def fetch(url):
            seen.append(url)
            return self._fake_fetch(url)

        with _Today():
            dn.read_board(_board("physics"), "복학", fetch=fetch)
            dn.read_board(_board("cbe"), "복학", fetch=fetch)
            dn.read_board(_board("stat"), "복학", fetch=fetch)
        self.assertIn("qt=t", seen[0])
        self.assertIn("searchCondition=1", seen[1])
        self.assertIn("s=%EB%B3%B5%ED%95%99", seen[2])

    def test_board_without_server_search_reads_two_pages(self):
        seen: list[str] = []

        def fetch(url):
            seen.append(url)
            return BBSIDX_PAGE, url

        with _Today():
            dn.read_board(_board("eng"), "복적", fetch=fetch)
        self.assertEqual(len(seen), 2)
        self.assertIn("page=2", seen[1])

    def test_dept_newest_first_and_limit(self):
        with _Today():
            res = dn.dept_notices(dept="화학생물공학부", limit=2, fetch=self._fake_fetch)
        self.assertEqual(res["boards_searched"], 3)
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["notices"][0]["date"], "2026-12-14")

    def test_needs_dept_query_or_all(self):
        self.assertFalse(dn.dept_notices()["ok"])
        res = dn.dept_notices(dept="화생곡학부")
        self.assertFalse(res["ok"])
        self.assertIn("화학생물공학부", res["suggestions"])

    def test_cli_prints_without_names(self):
        import contextlib
        import io

        buf = io.StringIO()
        with _Today(), mock.patch.object(dn, "_http_get", side_effect=self._fake_fetch), contextlib.redirect_stdout(buf):
            rc = cli.main(["portal", "dept-notices", "--dept", "물리학", "--limit", "5"])
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("2027학년도 1학기 복적·재입학 안내", out)
        self.assertNotIn("홍길동", out)


if __name__ == "__main__":
    unittest.main()
