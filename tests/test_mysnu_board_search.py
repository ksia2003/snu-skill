"""mySNU 전체공지 board title search (`snu portal notices <keyword> --category mysnu`), no network."""

from __future__ import annotations

import contextlib
import io
import unittest
import urllib.parse
from unittest import mock

from snu_core import cli, portal, registry


def _row(seq: int, prefix: str, title: str, date: str, *, pinned: bool = False, title_attr: bool = True) -> str:
    cls = "&#x20;bc-s-post-notice" if pinned else ""
    span = f'<span style="" title="{title}">{title}</span>' if title_attr else f"<span>{title} </span>"
    return f"""
      <ul data-name="post_list" class="{cls}" data-url="&#x2f;ctt&#x2f;bb&#x2f;bulletin&#x3f;b&#x3d;1&amp;ls&#x3d;20&amp;ln&#x3d;1&amp;dm&#x3d;r&amp;p&#x3d;{seq}">
        <li class="bc-s-chk"><input type="checkbox"></li>
        <li class="bc-s-post_seq" >{seq}</li>
        <li class="bc-s-prefix" ><span title="{prefix}">{prefix}</span></li>
        <li class="bc-s-txtval bc-s-title  " ><div class="postT">{span}</div></li>
        <li class="bc-s-file_cnt" ></li>
        <li class="bc-s-cre_user_name" ><span title="작성자갑">작성자갑</span></li>
        <li class="bc-s-cre_dt" >{date}</li>
        <li class="bc-s-visit_cnt" >12</li>
        <li class="bc-s-good_cnt" >0</li>
      </ul>"""


def _page(*rows: str, total: str = "3") -> bytes:
    header = """
      <ul class="bc-s-head">
        <li class="bc-s-post_seq">No.</li><li class="bc-s-prefix">Prefix</li>
        <li class="bc-s-title">Title</li><li class="bc-s-cre_dt">Create Date</li>
      </ul>"""
    body = f"""<html><body><div class="snuBoard">
      posts &#x2f; page <span class="bc-s-sum">{total}cases</span>
      {header}{''.join(rows)}
    </div></body></html>"""
    return body.encode("utf-8")


_PAGE = _page(
    _row(101, "예비군", "가상 복학생 예비군 안내", "2026.08.24"),
    _row(205, "긴급/작업공지", "가상 복학 신청 시스템 점검", "2026.12.01", pinned=True),
    _row(150, "교내 채용/공모", "가상 복학 &amp; 휴학 도우미 모집", "2026.10.05", title_attr=False),
    total="1,203",
)


class MysnuBoardSearchTests(unittest.TestCase):
    def _fetch(self, calls: list[str]):
        def fake(url, **kw):
            calls.append(url)
            return _PAGE, {}, url
        return fake

    def test_search_parses_rows_newest_first_without_writer_names(self):
        calls: list[str] = []
        with mock.patch.object(portal, "_http_fetch", side_effect=self._fetch(calls)):
            res = portal.portal_notices(category="mysnu", query="복학")
        self.assertEqual(res["mysnu_board_total"], 1203)
        self.assertEqual([n["raw_id"] for n in res["notices"]], ["205", "150", "101"])
        first = res["notices"][0]
        self.assertEqual(first["notice_id"], "mysnu:205")
        self.assertEqual(first["created_at"], "2026-12-01")
        self.assertEqual(first["board_prefix"], "긴급/작업공지")
        self.assertTrue(first["is_pinned"])
        self.assertEqual(first["url"], "https://my.snu.ac.kr/ctt/bb/bulletin?b=1&p=205&dm=pr")
        self.assertEqual(res["notices"][1]["title"], "가상 복학 & 휴학 도우미 모집")
        self.assertFalse(res["notices"][1]["is_pinned"])
        self.assertNotIn("작성자갑", repr(res))

        q = urllib.parse.parse_qs(urllib.parse.urlparse(calls[0]).query)
        self.assertEqual(calls[0].split("?")[0], "https://my.snu.ac.kr/ctt/bb/bulletin")
        self.assertEqual((q["b"], q["dm"], q["sc"], q["sw"], q["ln"], q["ls"]),
                         (["1"], ["l"], ["title"], ["복학"], ["1"], ["20"]))

    def test_page_and_big_limit_change_board_paging(self):
        calls: list[str] = []
        with mock.patch.object(portal, "_http_fetch", side_effect=self._fetch(calls)):
            portal.portal_notices(category="mysnu", query="수강신청", page=2, limit=30)
        q = urllib.parse.parse_qs(urllib.parse.urlparse(calls[0]).query)
        self.assertEqual((q["ln"], q["ls"]), (["2"], ["50"]))

    def test_no_keyword_keeps_urgent_list(self):
        with mock.patch.object(portal, "_fetch_mysnu_notices", return_value=[]) as urgent, \
             mock.patch.object(portal, "_fetch_mysnu_board_notices") as board:
            res = portal.portal_notices(category="mysnu")
        urgent.assert_called_once()
        board.assert_not_called()
        self.assertNotIn("mysnu_board_total", res)

    def test_all_category_uses_board_search_for_keyword(self):
        rows = [{"notice_id": "mysnu:7", "category": "mysnu", "category_label": "마이스누공지",
                 "title": "가상 복학 안내", "created_at": "2026-11-02"}]
        with mock.patch.object(portal, "_fetch_mysnu_board_notices", return_value=(rows, 1)) as board, \
             mock.patch.object(portal, "_fetch_snunow_board_notices", return_value=[]), \
             mock.patch.object(portal, "_fetch_sugang_notices", return_value=[]):
            res = portal.portal_notices(query="복학")
        board.assert_called_once_with(query="복학", page=1, page_size=20)
        self.assertEqual([n["notice_id"] for n in res["notices"]], ["mysnu:7"])
        self.assertEqual(res["mysnu_board_total"], 1)

    def test_cli_shows_board_category_and_total(self):
        buf = io.StringIO()
        with mock.patch.object(portal, "_http_fetch", side_effect=self._fetch([])), \
             contextlib.redirect_stdout(buf):
            cli.main(["portal", "notices", "복학", "--category", "mysnu", "--limit", "2"])
        out = buf.getvalue()
        self.assertIn("[마이스누공지·긴급/작업공지] [공지] 가상 복학 신청 시스템 점검 (2026-12-01) — ID: mysnu:205", out)
        self.assertIn("모두 1203건", out)
        self.assertNotIn("작성자갑", out)

    def test_mcp_tool_description_mentions_board_search(self):
        spec = next(t for t in registry.TOOLS if t.name == "portal_notices")
        self.assertIn("전체공지", spec.description)


if __name__ == "__main__":
    unittest.main()
