"""Campus shuttle timetable and building lookup (offline, with small copies of the school's page markup)."""

from __future__ import annotations

import datetime as dt
import io
import json
import unittest
from contextlib import redirect_stdout

from snu_core import campus, cli, registry, security

STOPS_PAGE = """<html><body><table>
<caption><strong>학내외 버스 정류장 시간 게시물</strong></caption>
<thead><tr><th colspan="2">구분</th><th>운행구간</th><th>배차간격</th></tr></thead>
<tbody>
<tr><td rowspan="3">통학셔틀</td><td>행정관 ↔ 서울대입구역<br>[non-stop]</td>
<td class="tl">행정관 잔디광장 앞 ↔ 서울대입구역</td>
<td>학기, 계절학기중<br>07:00~08:00(15분 간격)<br>08:00~11:00(3~5분/계절학기 4~6분)<br>11:00~15:00(10분 간격)<br>15:00~19:00(3~5분/계절학기 4~6분)<br><br>방학중<br>08:00~11:00(5~8분 간격)<br>11:00~15:00(10분 간격)<br>15:00~19:00(5~8분 간격)</td></tr>
<tr><td>서울대입구역 → 제2공학관<br>※ 농생대, 공대 경유</td><td class="tl">서울대입구역 → 제2공학관</td><td>학기중<br>08:00~11:00(6~8분 간격)</td></tr>
<tr><td>낙성대 → 제1공학관<br>(25인승)</td><td class="tl">낙성대 앞 → 기숙사삼거리 → 교수회관<br> → 302동 → 301동</td><td>학기중<br>08:30~11:00(5분 간격)</td></tr>
<tr><td rowspan="2">교내셔틀</td><td>순환도로</td><td class="tl">정문 → 법과대 → 자연대<br> → 302동 → 301동 → 정문</td>
<td>학기중<br>08:00~19:00(5분 간격),<br>19:00~21:00(20분 간격)<br><br>계절학기중<br>08:00~18:00(6분 간격)<br><br>방학중<br>08:00~18:00(10분 간격)</td></tr>
<tr><td>호암경유 역방향 셔틀</td><td class="tl">302동 → 301동 → 호암교수회관 → 302동</td>
<td>연중<br>(302동 출발시간 기준)<br>09:50~12:50(20분 간격)<br>13:30, 14:30, 15:10<br>(40~60분 간격)<br>15:30~17:10(20분 간격)</td></tr>
<tr><td rowspan="2">야간<br>도서관셔틀</td><td>행정관 → 서울대입구역<br>[non-stop]</td><td class="tl">행정관 앞 → 서울대입구역</td>
<td rowspan="2">연중<br>21:10, 21:40,<br>22:10, 22:40, 23:10</td></tr>
<tr><td>행정관 → 대학동<br>[non-stop]</td><td class="tl">행정관 앞 → 대학동</td></tr>
<tr><td>심야셔틀</td><td>에너지자원신기술연구소 → BK국제관,서울대입구역<br>(25인승)</td>
<td class="tl">에너지자원신기술연구소 → 301동 → BK국제관 → 서울대입구역(3번출구)</td><td>학기중<br>24:00 ~ 02:00<br>(30분 간격)</td></tr>
<tr><td rowspan="2">교직원</td><td>교직원 출근</td><td class="tl">낙성대역 → 행정관</td><td>연중<br>08:00, 08:30</td></tr>
<tr><td>교직원 퇴근</td><td class="tl">문화관 앞 → 서울대입구역 1대<br>문화관 앞 → 사당역 1대</td><td>연중<br>18:20</td></tr>
</tbody></table></body></html>"""

ARROW = '<img src="/x.png" alt="→" class="triangle">'
LOOPS_PAGE = f"""<html><body>
<div class="linemap-wrap"><div class="linemap only-mobile"><div class="">
<p class="title icon-bus redline"><span class="txt">교내순환1<span class="slim">(반시계방향)</span></span></p>
<p class="list"><span class="strong after-bar">배차안내</span> <span class="bold">학기중 –</span> 08:00~19:00(5분 간격)<br><span class="time-indent">19:00~21:00(20분 간격)</span><br>
<span class="bold">계절학기중 –</span> 08:00~09:30(7분 간격)<br> <span class="bold">방학중 –</span> 08:00~18:00(10분 간격) </p>
<p class="desc">정문{ARROW}농생대{ARROW}제1공학관{ARROW}정문</p>
</div></div></div>
</body></html>"""

SIHEUNG_PAGE = """<html><body>
<img src="/s.jpg" alt="셔틀버스 운행 구간: 관악캠퍼스(공대 302동 앞)/시흥캠퍼스(교육협력동)">
<table><caption>운행 시간표</caption><thead><tr><th rowspan="2">구분</th><th colspan="3">출발 시간 (월요일 – 금요일)</th></tr>
<tr><th>1</th><th>2</th><th>3</th></tr></thead>
<tbody><tr><td>시흥 → 관악</td><td>07:20<br>07:30</td><td>9:00</td><td> </td></tr>
<tr><td>관악 → 시흥</td><td>07:40</td><td>18:20(본부)<br>18:25(공대)</td><td>22:30</td></tr></tbody></table>
</body></html>"""

DISABLED_PAGE = """<html><body><main><p>장애학생 전용 지원 차량</p>
<div class="common-contact"><p class="person"><span class="strong">담당부서</span><span>장학복지과(장애학생지원센터) (02) 880-8787</span></p></div>
</main></body></html>"""

PUBLIC_PAGE = """<html><body>
<h2 class="common-contitle">서울대입구역</h2>
<div class="linemap only-mobile"><div class=""><p class="title icon-bus shuttle">행정관행</p>
<p class="desc"><span class="strong">출발지:</span> 서울대입구역 ▶ <span class="strong">도착지:</span> 행정관</p></div></div>
<div class="linemap only-mobile"><div class=""><p class="title icon-bus greenline">지선버스 5511</p>
<p class="desc">서울대입구역 ▶ 정문(1) ▶ 제2공학관(9) ▶ 제1공학관(10) ▶ 정문(1)</p></div></div>
<h2 class="common-contitle">본교 경유 버스노선 안내</h2>
<table><thead><tr><th>버스번호</th><th>종점</th><th>경유지</th></tr></thead>
<tbody><tr><td><span>지선버스5515</span></td><td><span>서울대-고시촌</span></td><td><span>대학동,서울대입구역</span></td></tr></tbody></table>
</body></html>"""

AMENITIES_PAGE = """<html><body>
<section><p class="common-contitle">식당 및 카페</p>
<div class="ameneties-group"> <p class="common-smalltitle">학생회관식당</p> <div class="texts"> <p class="icon map">학생회관(63동) 1층</p> <a href="tel:02-880-5543" class="icon tel">(02) 880-5543</a> </div> </div> <!-- 식당 그룹 -->
<div class="ameneties-group"> <p class="common-smalltitle">카페 투썸플레이스</p> <div class="texts"> <p class="icon map">자연과학관(501동) 1층</p> </div> </div> <!-- 그룹 -->
<div class="ameneties-group"> <p class="common-smalltitle">공대 카페</p> <div class="texts"> <p class="icon map">30-2동 1층</p> </div> </div> <!-- 그룹 -->
</section>
<section><p class="common-contitle">약국 및 기타매장 <a href="http://example.invalid/" class="link">example.invalid</a></p>
<div class="ameneties-group"> <p class="common-smalltitle">약국</p> <div class="texts"> <p class="icon map">학생회관(63동) 1층</p> <a href="tel:02-880-0000" class="icon tel">(02) 880-0000</a> </div> </div> <!-- 그룹 -->
<div class="ameneties-group"> <p class="common-smalltitle">안경점</p> <div class="texts"> <p class="icon map">학생회관(63동) 1층</p> </div> </div> <!-- 그룹 -->
</section></body></html>"""

PAGES = {
    campus.PAGES["stops"]: STOPS_PAGE,
    campus.PAGES["loops"]: LOOPS_PAGE,
    campus.PAGES["siheung"]: SIHEUNG_PAGE,
    campus.PAGES["disabled"]: DISABLED_PAGE,
    campus.PAGES["public"]: PUBLIC_PAGE,
    campus.PAGES["amenities"]: AMENITIES_PAGE,
}


def fake_fetch(url: str) -> str:
    return PAGES[url]


CALENDAR_2026 = [
    {"start_date": "2026-03-03", "title": "제1학기 개강"},
    {"start_date": "2026-06-15", "title": "제1학기 종강"},
    {"start_date": "2026-06-23", "title": "하계휴가 시작, 하계 계절수업 개강"},
    {"start_date": "2026-08-03", "title": "하계 계절수업 종강"},
    {"start_date": "2026-09-01", "title": "제2학기 개강"},
    {"start_date": "2026-12-14", "title": "제2학기 종강"},
    {"start_date": "2026-12-22", "title": "동계휴가 시작, 동계 계절수업 개강"},
    {"start_date": "2027-01-25", "title": "동계 계절수업 종강"},
]


def fake_calendar(day: dt.date) -> list[dict[str, str]]:
    return CALENDAR_2026


def shuttle(query: str = "", at: str = "", **kw):
    return campus.campus_shuttle(query, at=at, fetch=fake_fetch, calendar=fake_calendar, **kw)


def route(result, rid):
    return next(r for r in result["routes"] if r["id"] == rid)


class ScheduleParsingTests(unittest.TestCase):
    def test_periods_windows_and_seasonal_override(self):
        s = campus.parse_schedule(
            "학기, 계절학기중\n08:00~11:00(3~5분/계절학기 4~6분)\n\n방학중\n08:00~11:00(5~8분 간격)"
        )
        self.assertEqual(s["학기"]["windows"], [{"start": "08:00", "end": "11:00", "every_min": [3, 5]}])
        self.assertEqual(s["계절학기"]["windows"][0]["every_min"], [4, 6])
        self.assertEqual(s["방학"]["windows"][0]["every_min"], [5, 8])

    def test_all_year_fixed_times_and_notes(self):
        s = campus.parse_schedule("연중\n(302동 출발시간 기준)\n09:50~12:50(20분 간격)\n13:30, 14:30, 15:10\n(40~60분 간격)")
        for p in campus.PERIODS:
            self.assertEqual(s[p]["times"], ["13:30", "14:30", "15:10"])
            self.assertIn("302동 출발시간 기준", s[p]["notes"])

    def test_after_midnight_window(self):
        slot = campus.parse_schedule("학기중\n24:00 ~ 02:00\n(30분 간격)")["학기"]
        self.assertEqual(campus.next_departure(slot, 0 * 60 + 40 + 1440)["status"], "running")
        self.assertEqual(campus.next_departure(slot, 23 * 60)["status"], "later")
        self.assertNotIn("방학", campus.parse_schedule("학기중\n24:00 ~ 02:00(30분 간격)"))

    def test_next_departure_texts(self):
        slot = {"windows": [], "times": ["21:10", "21:40"], "notes": []}
        self.assertIn("6시간 8분 뒤", campus.next_departure(slot, 15 * 60 + 2)["text"])
        self.assertIn("지금 출발", campus.next_departure(slot, 21 * 60 + 10)["text"])
        self.assertEqual(campus.next_departure(slot, 22 * 60)["status"], "done")
        self.assertEqual(campus.next_departure(None, 600)["status"], "not_running")

    def test_rowspan_table_expansion(self):
        routes = campus.parse_shuttle_table(STOPS_PAGE)
        night = [r for r in routes if r["group"] == "야간 도서관셔틀"]
        self.assertEqual(len(night), 2)
        self.assertEqual(night[1]["schedule"]["학기"]["times"], ["21:10", "21:40", "22:10", "22:40", "23:10"])
        first = routes[0]
        self.assertTrue(first["nonstop"])
        self.assertTrue(first["bidirectional"])
        self.assertEqual(first["stops"], ["행정관 잔디광장 앞", "서울대입구역"])
        nak = next(r for r in routes if r["id"] == "nakseongdae-eng1")
        self.assertEqual(nak["seats"], 25)
        self.assertEqual(nak["stops"][-1], "301동")
        self.assertEqual(next(r for r in routes if r["id"] == "snu-station-eng2")["via_note"], "농생대, 공대 경유")
        staff_out = next(r for r in routes if r["id"] == "staff-out")
        self.assertEqual(len(staff_out["variants"]), 2)


class PeriodTests(unittest.TestCase):
    def test_calendar_periods(self):
        self.assertEqual(campus.detect_period(dt.date(2026, 12, 14), fake_calendar)["period"], "학기")
        self.assertEqual(campus.detect_period(dt.date(2026, 12, 18), fake_calendar)["period"], "방학")
        self.assertEqual(campus.detect_period(dt.date(2027, 1, 5), fake_calendar)["period"], "계절학기")
        self.assertEqual(campus.detect_period(dt.date(2026, 7, 1), fake_calendar)["period"], "계절학기")

    def test_calendar_failure_falls_back_with_flag(self):
        def broken(_day):
            raise RuntimeError("down")

        p = campus.detect_period(dt.date(2026, 10, 1), broken)
        self.assertEqual(p["period"], "학기")
        self.assertTrue(p["estimated"])


class ShuttleLookupTests(unittest.TestCase):
    def test_running_now_in_semester(self):
        r = shuttle(at="2026-12-14 09:30")
        self.assertTrue(r["ok"])
        self.assertEqual(r["period"], "학기")
        self.assertEqual(route(r, "admin-snu-station")["next"]["every"], "3~5분")
        self.assertNotIn("staff-in", [x["id"] for x in r["routes"]])
        self.assertEqual(route(r, "campus-loop")["also_called"], "교내순환1(반시계방향)")
        self.assertIn("계절학기", route(r, "campus-loop")["page_conflict"])

    def test_query_with_nickname_and_buses(self):
        r = shuttle("2공", at="2026-12-14 08:40")
        ids = [x["id"] for x in r["routes"]]
        self.assertIn("snu-station-eng2", ids)
        self.assertIn("nakseongdae-eng1", ids)
        self.assertEqual([b["name"] for b in r["city_buses"]], ["지선버스 5511"])

    def test_night_and_late_night(self):
        r = shuttle("대학동", at="2026-12-14 21:20")
        nxt = route(r, "night-admin-daehak-dong")["next"]
        self.assertEqual(nxt["next"], "21:40")
        self.assertIn("지선버스5515", [b["name"] for b in r["city_buses"]])
        late = shuttle("심야", at="2026-12-15 00:40")
        self.assertEqual(late["service_day"], "2026-12-14")
        self.assertEqual(route(late, "late-night")["next"]["status"], "running")

    def test_dawn_shows_the_real_weekday_and_the_morning_first_bus(self):
        r = shuttle("", at="2026-12-18 01:30")  # Friday 01:30: still Thursday night's service
        self.assertEqual((r["weekday"], r["service_weekday"]), ("금", "목"))
        nxt = route(r, "admin-snu-station")["next"]
        self.assertEqual(nxt["status"], "done")
        self.assertEqual(nxt["first_next"]["date"], "2026-12-18")
        self.assertIn("오늘 첫차는 " + nxt["first_next"]["time"], nxt["text"])
        self.assertTrue(nxt["text"].startswith("목요일 운행은 끝났어."))

    def test_evening_after_the_last_bus_names_tomorrow(self):
        r = shuttle("", at="2026-12-14 23:30")  # Monday night
        nxt = route(r, "campus-loop")["next"]
        self.assertEqual(nxt["status"], "done")
        self.assertEqual(nxt["first_next"]["date"], "2026-12-15")
        self.assertIn("내일(화) 첫차는", nxt["text"])

    def test_weekday_only_route_skips_the_weekend(self):
        r = shuttle("시흥", at="2026-12-18 23:30")  # Friday night
        firsts = {x["next"].get("first_next", {}).get("date") for x in r["routes"] if x["next"]["status"] == "done"}
        self.assertEqual(firsts, {"2026-12-21"})
        self.assertTrue(any("12월 21일(월) 첫차는" in x["next"]["text"] for x in r["routes"]))

    def test_night_routes_name_the_real_day_and_time(self):
        r = shuttle("", at="2026-12-11 02:30")  # Friday 02:30, Thursday night's service
        texts = {x["id"]: x["next"]["text"] for x in r["routes"]}
        self.assertNotIn("아침", " ".join(texts.values()))
        self.assertNotIn("24:", " ".join(texts.values()))
        late = route(r, "late-night")["next"]
        if late.get("first_next"):
            self.assertEqual(late["first_next"]["time"][:2] != "24", True)

    def test_calendar_is_read_once_per_academic_year(self):
        calls = []

        def counting(day):
            calls.append(day)
            return fake_calendar(day)

        campus.campus_shuttle("", at="2026-08-18 02:30", fetch=fake_fetch, calendar=counting)
        self.assertEqual(len({(d.year if d.month >= 3 else d.year - 1) for d in calls}), len(calls))

    def test_vacation_and_season(self):
        r = shuttle("", at="2026-12-18 09:00")
        self.assertEqual(r["period"], "방학")
        self.assertEqual(route(r, "snu-station-eng2")["next"]["status"], "not_running")
        self.assertEqual(route(r, "admin-snu-station")["next"]["every"], "5~8분")
        s = shuttle("", at="2026-12-14 09:00", period="계절학기")
        self.assertEqual(route(s, "admin-snu-station")["next"]["every"], "4~6분")

    def test_siheung_weekday_only(self):
        r = shuttle("시흥", at="2026-12-19 10:00")
        self.assertTrue(all(x["next"]["status"] == "not_running" for x in r["routes"]))
        w = shuttle("시흥", at="2026-12-14 18:10")
        g2s = route(w, "gwanak-to-siheung")
        self.assertEqual(g2s["next"]["next"], "18:20")
        self.assertIn("18:25 공대 출발", g2s["today"]["notes"])

    def test_staff_and_disabled(self):
        self.assertIn("staff-out", [x["id"] for x in shuttle("교직원", at="2026-12-14 17:00")["routes"]])
        self.assertIn("staff-in", [x["id"] for x in shuttle("", include_staff=True, at="2026-12-14 07:00")["routes"]])
        d = shuttle("장애")["disabled_support"]
        self.assertIn("880-8787", d["contact"])

    def test_page_failure_is_reported(self):
        def partial(url):
            if url == campus.PAGES["stops"]:
                raise RuntimeError("down")
            return PAGES[url]

        r = campus.campus_shuttle("", at="2026-12-14 09:00", fetch=partial, calendar=fake_calendar)
        self.assertTrue(r["ok"])
        self.assertEqual(r["failed_sources"][0]["page"], campus.PAGE_LABELS["stops"])
        self.assertIn("교내순환1", r["routes"][0]["id"])

    def test_bad_input(self):
        with self.assertRaises(security.InputValidationError):
            shuttle(at="어제")
        with self.assertRaises(security.InputValidationError):
            shuttle(period="여름")

    def test_unknown_query_suggests(self):
        r = shuttle("없는정류장", at="2026-12-14 09:00")
        self.assertEqual(r["count"], 0)
        self.assertTrue(r["suggestions"])

    def test_only_school_host_is_fetched(self):
        with self.assertRaises(RuntimeError):
            campus._http_get("https://example.invalid/x")
        with self.assertRaises(RuntimeError):
            campus._http_get("http://www.snu.ac.kr/x")


class BuildingTests(unittest.TestCase):
    def find(self, q):
        return campus.campus_building(q, fetch=fake_fetch)

    def test_number_room_codes(self):
        cases = {
            "301": ("301", None),
            "301-118": ("301", "118"),
            "301동 118호": ("301", "118"),
            "26-B101": ("26", "B101"),
            "43-1-101": ("43-1", "101"),
            "83동": ("83", None),
            "75-1": ("75-1", None),
        }
        for q, (num, room) in cases.items():
            b = self.find(q)["buildings"][0]
            self.assertEqual((b["number"], b.get("room")), (num, room), q)
        self.assertEqual(self.find("26-B101")["buildings"][0]["floor_guess"].split(" ")[:2], ["지하", "1층"])

    def test_names_and_aliases(self):
        self.assertEqual(self.find("학관")["buildings"][0]["number"], "63")
        self.assertEqual([b["number"] for b in self.find("중도")["buildings"]], ["62", "62-1"])
        self.assertEqual(self.find("신공")["buildings"][0]["number"], "301")
        self.assertEqual(self.find("MoA")["buildings"][0]["number"], "151")
        r = self.find("학관")
        self.assertEqual(r["facilities"], [])  # "학관" must not pull in "...공학관식당" shops

    def test_facilities_inside_and_facility_search(self):
        b = self.find("63")["buildings"][0]
        self.assertEqual({f["name"] for f in b["facilities"]}, {"학생회관식당", "약국", "안경점"})
        r = self.find("약국")
        self.assertEqual(r["match"], "facility")
        self.assertEqual([f["name"] for f in r["facilities"]], ["약국"])
        self.assertEqual(r["buildings"][0]["number"], "63")
        self.assertEqual(self.find("투썸")["buildings"][0]["number"], "501")
        self.assertEqual(campus.parse_amenities(AMENITIES_PAGE)[-1]["category"], "약국 및 기타매장")

    def test_unknown_numbers_still_answer(self):
        b = self.find("30-2")["buildings"][0]
        self.assertEqual(b["number"], "30-2")
        self.assertIn("30동", b["note"])
        self.assertEqual(b["facilities"][0]["name"], "공대 카페")
        self.assertIn("%EC%84%9C%EC%9A%B8%EB%8C%80%ED%95%99%EA%B5%90%20999%EB%8F%99", self.find("999")["buildings"][0]["map_links"]["kakao"])

    def test_not_found_and_validation(self):
        r = self.find("존재하지않는건물")
        self.assertFalse(r["ok"])
        self.assertIn("naver", r["map_links"])
        with self.assertRaises(security.InputValidationError):
            self.find("")

    def test_directory_is_well_formed(self):
        nums = [b[0] for b in campus.BUILDINGS]
        self.assertEqual(len(nums), len(set(nums)))
        for num, zone, ko, _en, src, aliases in campus.BUILDINGS:
            self.assertRegex(num, r"^\d{1,3}(-\d{1,2})?$")
            self.assertIn(zone, ("", *"ABCDEFGHIJKO"))
            self.assertTrue(ko)
            self.assertIn(src, ("site", "map", "translated"))
            self.assertIsInstance(aliases, tuple)

    def test_amenities_failure_still_answers(self):
        def down(_url):
            raise RuntimeError("down")

        r = campus.campus_building("301", fetch=down)
        self.assertTrue(r["ok"])
        self.assertEqual(r["failed_sources"][0]["page"], campus.PAGE_LABELS["amenities"])


class WiringTests(unittest.TestCase):
    def test_tools_are_public_read_only(self):
        for name in ("campus_shuttle", "campus_building"):
            spec = next(t for t in registry.TOOLS if t.name == name)
            self.assertEqual(spec.access_tier, "public")
            self.assertTrue(spec.read_only)
            self.assertTrue(registry.is_tool_allowed_in_mode(spec, "public"))

    def test_cli_formatters(self):
        orig_s, orig_b = campus.campus_shuttle, campus.campus_building
        try:
            campus.campus_shuttle = lambda **kw: orig_s(fetch=fake_fetch, calendar=fake_calendar, **kw)
            campus.campus_building = lambda q: orig_b(q, fetch=fake_fetch)
            parser = cli.build_parser()
            buf = io.StringIO()
            with redirect_stdout(buf):
                a = parser.parse_args(["campus", "shuttle", "대학동", "--at", "2026-12-14 21:20"])
                self.assertEqual(a.func(a), 0)
                a = parser.parse_args(["campus", "building", "26-B101"])
                self.assertEqual(a.func(a), 0)
                a = parser.parse_args(["campus", "building", "학관", "--json"])
                a.func(a)
            out = buf.getvalue()
            self.assertIn("다음 차 21:40", out)
            self.assertIn("26동 자연과학대학", out)
            self.assertIn("강의실 B101호", out)
            data = json.loads(out[out.index("{") :])
            self.assertEqual(data["buildings"][0]["number"], "63")
        finally:
            campus.campus_shuttle, campus.campus_building = orig_s, orig_b


if __name__ == "__main__":
    unittest.main()
