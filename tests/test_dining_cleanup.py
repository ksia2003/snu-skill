import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from snu_core import portal  # noqa: E402

PAGE = """
<table class="menu-table"><tbody>
  <tr><td class="title">학생회관식당 (880-5543)</td>
      <td class="breakfast">성탕절 휴무</td><td class="lunch">성탄절 휴무</td><td class="dinner"></td></tr>
  <tr><td class="title">두레미담 (880-9358)</td>
      <td class="breakfast"></td><td class="lunch">&lt;크리스마스 미운영&gt;</td><td class="dinner"></td></tr>
  <tr><td class="title">자하연식당 3층 (880-7889)</td>
      <td class="breakfast"></td>
      <td class="lunch">뚝배기만두김치전골 : 13,000원<br/>&lt;+세미뷔페&gt;<br/>계란말이<br/>&lt;뷔페 특성상 메뉴의 조기품절<br/>가능성이 있으니 양해 부탁드립니다&gt;<br/>※ 운영시간 : 11:30~14:00</td>
      <td class="dinner"></td></tr>
  <tr><td class="title">* 버거운버거 (878-9288)</td>
      <td class="breakfast">&lt;BURGER&gt;<br/>치즈버거 : 5,500원<br/>불고기버거 : 5,800원<br/>※ 운영시간 : 09~20시</td>
      <td class="lunch">&lt;BURGER&gt;<br/>치즈버거 : 5,500원<br/>불고기버거 : 5,800원<br/>※ 운영시간 : 09~20시</td>
      <td class="dinner">&lt;BURGER&gt;<br/>치즈버거 : 5,500원<br/>불고기버거 : 5,800원<br/>※ 운영시간 : 09~20시</td></tr>
</tbody></table>
"""


def _dining(**kw):
    with mock.patch.object(portal, "_http_fetch", return_value=(PAGE.encode("utf-8"), {}, "https://snuco.snu.ac.kr/foodmenu/?date=2026-12-25")):
        return portal.portal_dining(date="2026-12-25", **kw)


def _cafe(res, name):
    return next(c for c in res["cafeterias"] if c["name"] == name)


class DiningCleanupTest(unittest.TestCase):
    def test_closures_are_not_menus(self) -> None:
        res = _dining()
        hall = _cafe(res, "학생회관식당")
        for mk in ("breakfast", "lunch"):
            self.assertEqual(hall[mk]["menus"], [])
            self.assertTrue(hall[mk]["closed"])
        self.assertEqual(hall["lunch"]["closed_reason"], "성탄절 휴무")
        self.assertFalse(hall["has_any_menu"])
        self.assertTrue(_cafe(res, "두레미담")["lunch"]["closed"])
        self.assertEqual(res["open_count"], 2)

    def test_closures_written_as_notices(self) -> None:
        for cell in ("※ 성탄절 휴무", "&lt;성탄절 휴무 안내드립니다. 양해 부탁드립니다&gt;", "※ 성탄절 휴무<br/>※ 문의 880-5543"):
            m = portal._parse_meal_cell(portal.html.unescape(cell.replace("<br/>", "\n")))
            self.assertTrue(m["closed"], cell)
            self.assertNotIn("휴무", " ".join(m["notes"]))
        m = portal._parse_meal_cell("※ 성탄절 휴무\n※ 문의 880-5543")
        self.assertEqual(m["notes"], ["문의 880-5543"])

    def test_open_notices_are_not_closures(self) -> None:
        self.assertTrue(portal._parse_meal_cell("※ 성탄절 휴무")["closed"])
        for cell in ("※ 휴무 없이 정상 운영합니다", "※ 단축 운영하지만 식사는 가능합니다", "※ 휴무 없음",
                     "※ 휴무가 아닙니다", "※ 휴무일 없이 정상 운영합니다"):
            self.assertFalse(portal._parse_meal_cell(cell)["closed"], cell)
        self.assertTrue(portal._parse_meal_cell("※ 오늘은 운영하지 않습니다")["closed"])

    def test_split_notice_is_a_note_and_headers_stay(self) -> None:
        lunch = _cafe(_dining(), "자하연식당 3층")["lunch"]
        self.assertEqual(lunch["menus"], ["뚝배기만두김치전골 : 13,000원", "<+세미뷔페>", "계란말이"])
        self.assertIn("뷔페 특성상 메뉴의 조기품절 가능성이 있으니 양해 부탁드립니다", lunch["notes"])
        self.assertFalse(lunch["closed"])

    def test_same_menu_all_day_is_listed_once(self) -> None:
        burger = _cafe(_dining(), "버거운버거")
        self.assertEqual(len(burger["breakfast"]["menus"]), 3)
        for mk in ("lunch", "dinner"):
            self.assertEqual(burger[mk]["same_as"], "breakfast")
            self.assertEqual(burger[mk]["menus"], [])
            self.assertTrue(burger[mk]["available"])

    def test_no_duplicate_raw_text_in_the_result(self) -> None:
        res = _dining()
        self.assertNotIn('"text"', json.dumps(res, ensure_ascii=False))

    def test_query_still_matches_menu_words(self) -> None:
        self.assertEqual([c["name"] for c in _dining(query="불고기버거")["cafeterias"]], ["버거운버거"])

    def test_several_days_at_once(self) -> None:
        with mock.patch.object(portal, "_http_fetch", return_value=(PAGE.encode("utf-8"), {}, "https://snuco.snu.ac.kr/foodmenu/")) as f:
            res = portal.portal_dining(date="2026-12-21", days=3, query="학생회관")
        self.assertEqual(f.call_count, 3)
        self.assertEqual([d["date"] for d in res["days"]], ["2026-12-21", "2026-12-22", "2026-12-23"])
        self.assertEqual([d["day_name"] for d in res["days"]], ["월요일", "화요일", "수요일"])
        self.assertTrue(all(d["count"] == 1 for d in res["days"]))

    def test_days_is_bounded(self) -> None:
        from snu_core import security

        for bad in (0, 8, -1):
            with self.assertRaises(security.InputValidationError):
                portal.portal_dining(days=bad)


if __name__ == "__main__":
    unittest.main()

