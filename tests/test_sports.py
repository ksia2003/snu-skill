"""SNU sports facilities (offline: fake athletics / spolex answers with made-up values)."""

from __future__ import annotations

import datetime as dt
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from snu_core import auth, security, sports

NOW = dt.datetime(2099, 3, 2, 10, 0, tzinfo=sports.KST)  # a Monday
OTHER_NAME = "가짜이용자"
OTHER_DEPT = "가짜학과"
FAKE_UID = "testuser01"

CATEGORY_HTML = """
<a href="/facility/list?sc=y&facility_category_idx" class="current">전체분류</a>
<a href="/facility/list?sc=y&facility_category_idx=6" class="">71-1동 체육시설</a>
<a href="/facility/list?sc=y&facility_category_idx=8" class="">기숙사 삼거리</a>
"""


def _fac(idx, name, cat_idx, cat_name, **kw):
    d = {
        "c_facility_idx": idx, "c_facility_category_idx": cat_idx, "c_name": name, "c_start_time": "09:00", "c_end_time": "22:00",
        "c_unit_time": 60, "c_unit_price": 0, "c_member_count": 4, "c_reservation_period": "h", "c_limit_period": "w",
        "c_limit_count": 1, "c_max_count": 2, "c_useyn": "y", "c_weekend": "y", "c_lottery": "n", "c_information": "",
        "c_category_name": cat_name, "reservation_period": "2주마다 예약", "limit_period": "매주",
        "reservation_start": "화요일 09:30", "reservation_end": "일요일 24:00",
    }
    d.update(kw)
    return d


FACILITIES = {
    6: [_fac(901, "가상 체육관(301호)", 6, "71-1동 체육시설"), _fac(902, "가상 GX룸", 6, "71-1동 체육시설", c_member_count=2)],
    8: [
        _fac(903, "가상 풋살장", 8, "기숙사 삼거리", c_information="<div>노쇼 2회면 1년 이용 제한</div>"),
        _fac(904, "[관리자] 가상 관리 항목", 8, "기숙사 삼거리", c_member_count=50),
    ],
}


def _day(date, dow, can, bookings, cur="y"):
    return {"date": date, "dayofweek": dow, "can_reservation": can, "reservation_count": len(bookings), "datalist": bookings, "curmonth": cur, "day": date[-2:]}


def _bk(kind, start, end):
    return {"c_reservation_type": kind, "c_reservation_idx": 1, "c_facility_idx": 901, "c_date": "2099-03-03", "c_start_time": start, "c_end_time": end,
            "c_unit_count": 2, "c_name": OTHER_NAME, "c_department": OTHER_DEPT, "c_facility_name": "가상 체육관(301호)"}


CALENDAR = {
    "errcode": 0,
    "calendar": {
        "cur_month": "2099-03-01", "year": "2099", "month": "03",
        "weeklist": [{"week": [
            _day("2099-02-28", 1, "n", [], cur="n"),
            _day("2099-03-02", 2, "n", [_bk("r", "09:00", "17:00")]),
            _day("2099-03-03", 3, "y", [_bk("n", "19:00", "21:00"), _bk("r", "09:00", "12:00")]),
            _day("2099-03-04", 4, "y", []),
        ]}],
    },
}


def _slot(v, s, e, used):
    return {"value": v, "stime": f"{s}시 00분", "etime": f"{e}시 00분", "used": used}


TIMELIST = {
    "errcode": 0,
    "message": "",
    "datalist": [_slot("11,12", "18", "19", "n"), _slot("13,14", "19", "20", "n"), _slot("15,16", "20", "21", "y"), _slot("17,18", "21", "22", "n")],
    "facility": {k: v for k, v in _fac(901, "가상 체육관(301호)", 6, "71-1동 체육시설", c_reservation_start_date=3, c_reservation_start_time="09:30",
                                       c_reservation_end_date=1, c_reservation_end_time="24:00").items() if k not in ("reservation_period", "limit_period", "reservation_start", "reservation_end")},
}

LOGIN_HTML = '<script>var isLogin = false;</script><form name="idauthform"><input type="hidden" name="csrftoken" id="csrftoken" value="' + "ab" * 32 + '"></form>'

FORM_HTML = """
<script>var isLogin = true;</script>
<form name="searchform" action="/search"><input name="q"></form>
<form name="ajaxform" action="/facility/reservation" method="post">
  <input type="hidden" name="mode" value="save">
  <input type="hidden" name="facility_idx" value="901">
  <input type="hidden" name="date" value="2099-03-04">
  <input type="checkbox" name="time_value[]" value="11,12"> 18:00
  <input type="checkbox" name="time_value[]" value="13,14"> 19:00
  <input type="checkbox" name="time_value[]" value="17,18"> 21:00
  <input type="text" name="member_name[]" value=""><input type="text" name="member_hakbun[]" value="">
  <input type="text" name="member_name[]" value=""><input type="text" name="member_hakbun[]" value="">
  <input type="text" name="member_name[]" value=""><input type="text" name="member_hakbun[]" value="">
  <div>체육시설 사용수칙 준수 서약서: 시설을 깨끗이 쓰고 노쇼하지 않는다.</div>
  <input type="checkbox" name="agree" id="agree" value="y" required><label for="agree">서약서에 동의합니다</label>
  <button type="submit">예약</button>
</form>
"""

MYPAGE_HTML = """
<script>var isLogin = true;</script>
<table><tr><th>번호</th><th>시설</th><th>이용일</th><th>시간</th><th>예약자</th><th>연락처</th><th>상태</th><th>관리</th></tr>
<tr><td>1</td><td>가상 체육관(301호)</td><td>2099-03-04</td><td>19:00~21:00</td><td>본인테스트</td><td>010-0000-0000</td><td>예약완료</td>
<td><a href="/facility/reservation?mode=cancel&reservation_idx=5551">취소</a></td></tr></table>
"""


class FakeAthletics:
    def __init__(self, *, logged_in=False, login_results=None, form_html=FORM_HTML, post_result=None, home_logged_in=True):
        self.calls = []
        self.home_logged_in = home_logged_in
        self.logged_in = logged_in
        self.login_results = list(login_results or [])
        self.form_html = form_html
        self.post_result = post_result if post_result is not None else {"errcode": 0, "message": "예약되었습니다."}

    def cookies(self):
        return [{"domain": "athletics.snu.ac.kr", "name": "THESESSID", "value": "fake-session", "path": "/", "secure": False, "expires": None}]

    def get_json(self, path, params=None):
        self.calls.append(("get_json", path, dict(params or {})))
        mode = (params or {}).get("mode")
        if mode == "facilitylist":
            return {"datalist": FACILITIES.get(int(params["category_idx"]), [])}
        if mode == "calendar":
            return CALENDAR
        if mode == "timelist":
            if int(params["facility_idx"]) == 999:
                return {"errcode": 0, "datalist": None, "facility": []}
            return TIMELIST
        raise AssertionError(params)

    def get_html(self, path, params=None):
        self.calls.append(("get_html", path, dict(params or {})))
        if path == "/facility/list":
            return CATEGORY_HTML
        if path == "/":
            return f"<script>var isLogin = {'true' if self.home_logged_in else 'false'};</script>"
        if path == sports.LOGIN_PATH:
            return LOGIN_HTML
        if path == sports.RESERVATION_PATH and (params or {}).get("mode") == "form":
            if not self.logged_in:
                return '<script>alert("로그인 하신 후 이용가능 합니다."); self.location="/member/login?returnto=x";</script>'
            return self.form_html
        if path == "/mypage":
            return MYPAGE_HTML if self.logged_in else '<script>alert("회원전용 페이지입니다. 먼저 로그인하십시오.");</script>'
        if "mode=cancel" in path:
            return '<script>alert("취소되었습니다.");</script>'
        raise AssertionError(path)

    def post(self, path, data, *, want="json", referer=""):
        self.calls.append(("post", path, data if isinstance(data, list) else dict(data)))
        if isinstance(data, list):
            return self.post_result
        if data.get("md") == "reqmobileauthtoken":
            return self.login_results.pop(0) if self.login_results else {"result": True, "crtfc_no": "42"}
        if data.get("md") == "loginmobilauth":
            return self.login_results.pop(0)
        return self.post_result


class _DataDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        p = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self.tmp.name})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        n = mock.patch.object(sports, "_now", return_value=NOW)
        n.start()
        self.addCleanup(n.stop)


class PublicReads(_DataDir):
    def test_facilities_lists_rules_and_skips_admin_items(self):
        out = sports.sports_facilities(client=FakeAthletics())
        names = [f["name"] for f in out["facilities"]]
        self.assertEqual(names, ["가상 체육관(301호)", "가상 GX룸", "가상 풋살장"])
        f = out["facilities"][0]
        self.assertEqual((f["open"], f["close"], f["min_people"], f["max_minutes_per_booking"]), ("09:00", "22:00", 4, 120))
        self.assertEqual(f["booking_window"], "화요일 09:30 ~ 일요일 24:00")
        self.assertEqual(f["limit"], "매주 1회")
        self.assertEqual(f["fee"], "무료")
        self.assertIn("노쇼", out["facilities"][2]["notice"])
        self.assertEqual([c["id"] for c in out["categories"]], [6, 8])

    def test_facilities_filters_by_category_name_and_query(self):
        out = sports.sports_facilities(category="기숙사", client=FakeAthletics())
        self.assertEqual([f["facility"] for f in out["facilities"]], [903])
        out = sports.sports_facilities(query="GX", client=FakeAthletics())
        self.assertEqual([f["facility"] for f in out["facilities"]], [902])
        with self.assertRaises(security.InputValidationError):
            sports.sports_facilities(category="없는분류", client=FakeAthletics())

    def test_calendar_keeps_counts_and_times_but_never_other_peoples_names(self):
        out = sports.sports_calendar("가상 체육관", client=FakeAthletics())
        text = json.dumps(out, ensure_ascii=False)
        self.assertNotIn(OTHER_NAME, text)
        self.assertNotIn(OTHER_DEPT, text)
        self.assertEqual(out["bookable_dates"], ["2099-03-03", "2099-03-04"])
        self.assertEqual(out["month"], "2099-03")
        d = [x for x in out["days"] if x["date"] == "2099-03-03"][0]
        self.assertEqual(d["booked_count"], 2)
        self.assertEqual([b["start"] for b in d["booked"]], ["09:00", "19:00"])
        self.assertEqual(d["weekday"], "화")
        self.assertNotIn("2099-02-28", text)  # days of other months dropped

    def test_slots_marks_free_hours_and_bookable_day(self):
        out = sports.sports_slots(901, date="2099-03-04", client=FakeAthletics())
        self.assertTrue(out["bookable_date"])
        self.assertEqual(out["free_count"], 3)
        self.assertEqual(out["slots"][0], {"start": "18:00", "end": "19:00", "free": True})
        self.assertNotIn("value", json.dumps(out))
        free = sports.sports_slots(901, date="2099-03-04", free_only=True, client=FakeAthletics())
        self.assertEqual([s["start"] for s in free["slots"]], ["18:00", "19:00", "21:00"])
        self.assertEqual(out["rules"]["booking_window"], "화요일 09:30 ~ 일요일 24:00")
        closed = sports.sports_slots(901, date="2099-03-02", client=FakeAthletics())
        self.assertFalse(closed["bookable_date"])
        self.assertIn("예약할 수 없는 날", closed["notes"][0])

    def test_slots_unknown_facility_and_bad_input(self):
        with self.assertRaises(security.InputValidationError):
            sports.sports_slots(999, date="2099-03-04", client=FakeAthletics())
        with self.assertRaises(security.InputValidationError):
            sports.sports_slots("가상", date="2099-03-04", client=FakeAthletics())  # several hits
        with self.assertRaises(security.InputValidationError):
            sports.sports_slots(901, date="03/04", client=FakeAthletics())


class PhoneLogin(_DataDir):
    def test_login_starts_phone_approval_and_saves_private_state(self):
        fake = FakeAthletics()
        out = sports.sports_login(FAKE_UID, client=fake)
        self.assertEqual((out["status"], out["number"]), ("waiting_for_phone", "42"))
        post = [c for c in fake.calls if c[0] == "post"][0]
        self.assertEqual(post[2], {"md": "reqmobileauthtoken", "user_id": FAKE_UID, "csrftoken": "ab" * 32})
        fp = sports._session_file()
        st = json.loads(fp.read_text())
        self.assertEqual(st["stage"], "pending")
        self.assertNotIn(FAKE_UID, fp.read_text())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600)

    def test_check_waits_then_logs_in(self):
        sports.sports_login(FAKE_UID, client=FakeAthletics())
        fake = FakeAthletics(login_results=[{"result": False, "error_code": "EAU025"}])
        out = sports.sports_login_check(client=fake)
        self.assertEqual(out["status"], "waiting_for_phone")
        fake = FakeAthletics(login_results=[{"result": False, "error_code": "EAU025"}, {"result": True}])
        out = sports.sports_login_check(wait_sec=10, client=fake, sleep=lambda s: None)
        self.assertEqual(out["status"], "logged_in")
        self.assertTrue(out["logged_in_confirmed"])
        self.assertEqual(json.loads(sports._session_file().read_text())["stage"], "logged_in")
        self.assertEqual(sports.sports_login_check()["status"], "logged_in")

    def test_approval_without_a_logged_in_home_page_is_not_trusted(self):
        sports.sports_login(FAKE_UID, client=FakeAthletics())
        out = sports.sports_login_check(client=FakeAthletics(login_results=[{"result": True}], home_logged_in=False))
        self.assertEqual(out["status"], "failed")
        self.assertFalse(sports._session_file().exists())

    def test_membership_needed_is_handed_to_the_student(self):
        sports.sports_login(FAKE_UID, client=FakeAthletics())
        out = sports.sports_login_check(client=FakeAthletics(login_results=[{"result": False, "error_code": "EZ07"}]))
        self.assertEqual(out["status"], "needs_site_membership")
        self.assertFalse(sports._session_file().exists())

    def test_not_registered_for_mobile_auth_and_bad_ids(self):
        out = sports.sports_login(FAKE_UID, client=FakeAthletics(login_results=[{"result": False, "error_code": "ESY007"}]))
        self.assertFalse(out["ok"])
        self.assertIn("Pass-Ni", out["help"])
        for bad in ("", "a b", "x" * 41):
            with self.assertRaises(security.InputValidationError):
                sports.sports_login(bad, client=FakeAthletics())

    def test_check_without_start_and_after_timeout(self):
        self.assertEqual(sports.sports_login_check()["status"], "not_started")
        sports.sports_login(FAKE_UID, client=FakeAthletics())
        with mock.patch.object(sports.time, "time", return_value=10**10):
            self.assertEqual(sports.sports_login_check(client=FakeAthletics())["status"], "expired")

    def test_logout_local_forgets_cookies(self):
        sports.sports_login(FAKE_UID, client=FakeAthletics())
        self.assertTrue(sports.sports_logout_local()["removed"])
        with self.assertRaises(auth.AuthRequiredError):
            sports.sports_my_reservations()


class Booking(_DataDir):
    def test_preview_without_login_validates_and_sends_nothing(self):
        fake = FakeAthletics(logged_in=False)
        members = [{"name": "가짜A", "student_id": "2099-00001"}]
        out = sports.sports_book(901, date="2099-03-04", start="18:00", hours=2, members=members, public_client=fake)
        self.assertEqual(out["status"], "preview")
        self.assertEqual(out["plan"]["slot_values"], ["11,12", "13,14"])
        self.assertIn("form_note", out)
        self.assertTrue(any("최소 4명" in p for p in out["problems"]))
        self.assertEqual([i["id"] for i in out["needs_confirmation"]], ["members", "pledge"])
        self.assertFalse([c for c in fake.calls if c[0] == "post"])

    def test_rejects_busy_long_and_closed_bookings(self):
        fake = FakeAthletics()
        with self.assertRaises(security.InputValidationError):
            sports.sports_book(901, date="2099-03-04", start="20:00", hours=1, public_client=fake)  # taken
        with self.assertRaises(security.InputValidationError):
            sports.sports_book(901, date="2099-03-04", start="18:00", hours=3, public_client=fake)  # > 120 min
        with self.assertRaises(security.InputValidationError):
            sports.sports_book(901, date="2099-03-02", start="18:00", hours=1, public_client=fake)  # day not open
        with self.assertRaises(security.InputValidationError):
            sports.sports_book(901, date="2099-03-04", start="18:30", hours=1, public_client=fake)  # off-grid

    def test_execute_needs_the_students_own_confirmations(self):
        fake = FakeAthletics(logged_in=True)
        members = [{"name": f"가짜{i}", "student_id": f"2099-0000{i}"} for i in range(3)]
        out = sports.sports_book(901, date="2099-03-04", start="18:00", hours=2, members=members, confirm=["members"], execute=True, client=fake)
        self.assertEqual(out["status"], "needs_confirmation")
        self.assertIn("pledge", out["missing_confirmations"])
        self.assertIn("box:agree", out["missing_confirmations"])
        self.assertIn("서약", out["pledge_text"])
        self.assertFalse([c for c in fake.calls if c[0] == "post"])

    def test_execute_fills_the_sites_form(self):
        fake = FakeAthletics(logged_in=True)
        members = [{"name": f"가짜{i}", "student_id": f"2099-0000{i}"} for i in range(3)]
        out = sports.sports_book(
            901, date="2099-03-04", start="18:00", hours=2, members=members,
            confirm=["members", "pledge", "box:agree"], execute=True, client=fake,
        )
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["status"], "sent")
        post = [c for c in fake.calls if c[0] == "post"][-1]
        self.assertEqual(post[1], "/facility/reservation")
        pairs = post[2]
        # jQuery serialize: document order, repeats kept, unchecked boxes left out; no ajax=y on a POST
        self.assertEqual(pairs, [
            ("mode", "save"), ("facility_idx", "901"), ("date", "2099-03-04"),
            ("time_value[]", "11,12"), ("time_value[]", "13,14"),
            ("member_name[]", "가짜0"), ("member_hakbun[]", "2099-00000"),
            ("member_name[]", "가짜1"), ("member_hakbun[]", "2099-00001"),
            ("member_name[]", "가짜2"), ("member_hakbun[]", "2099-00002"),
            ("agree", "y"),
        ])

    def test_site_refusal_is_reported(self):
        fake = FakeAthletics(logged_in=True, post_result={"errcode": 1, "message": "이번 주 예약 횟수를 넘었습니다."})
        members = [{"name": f"가짜{i}", "student_id": f"2099-0000{i}"} for i in range(3)]
        out = sports.sports_book(901, date="2099-03-04", start="21:00", hours=1, members=members,
                                 confirm=["members", "pledge", "box:agree"], execute=True, client=fake)
        self.assertFalse(out["ok"])
        self.assertIn("횟수", out["message"])


class MyReservations(_DataDir):
    def test_my_page_drops_personal_columns(self):
        out = sports.sports_my_reservations(client=FakeAthletics(logged_in=True))
        text = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("본인테스트", text)
        self.assertNotIn("010-0000-0000", text)
        self.assertIn("예약완료", text)
        self.assertEqual(out["cancel_candidates"][0]["reservation"], "5551")

    def test_cancel_preview_then_execute(self):
        fake = FakeAthletics(logged_in=True)
        out = sports.sports_cancel("5551", client=fake)
        self.assertEqual(out["status"], "preview")
        self.assertEqual(out["request"]["path"], "/facility/reservation?mode=cancel&reservation_idx=5551")
        self.assertFalse([c for c in fake.calls if "mode=cancel" in c[1]])
        out = sports.sports_cancel("5551", execute=True, client=fake)
        self.assertEqual(out["status"], "sent")
        self.assertIn("취소", out["site_message"])
        self.assertEqual(sports.sports_cancel("1234", client=fake)["status"], "not_found")

    def test_expired_site_session_asks_to_log_in_again(self):
        with self.assertRaises(auth.AuthRequiredError):
            sports.sports_my_reservations(client=FakeAthletics(logged_in=False))


POSCO_HOURS = """
<div id="contArea"><div class="calendar-box">
<ul><li><div class="won c1"></div> 당월회원 재접수</li></ul>
<!-- <h3 class="tit">2월 (03월 강습 접수 일정)</h3> -->
<h3 class="tit">2월 (3월 강습 접수 일정)</h3>
<table><thead><tr><th>SUN</th><th>MON</th><th>TUE</th><th>WED</th><th>THU</th><th>FRI</th><th>SAT</th></tr></thead>
<tr><td></td><td><div class="day"><div class="arrow blue">15</div></div></td><td><div class="day"><div class="arrow green">25</div></div></td><td></td><td></td><td></td><td></td></tr></table>
</div>
<h3>이용시간</h3><table><caption>이용시간</caption><tr><th>평일</th><td>전종목 06:00 ~ 22:00</td></tr><tr><th>토요일</th><td>전종목 10:00 ~ 17:00</td></tr></table>
<h3>접수안내</h3><p>접수장소 : 1층 안내데스크</p>
</div><div id="footer">x</div>
"""

POSCO_FITNESS = """
<div id="contArea">
<h3 class="doc-title">헬스 프로그램</h3>
<table><tr><th>프로그램</th><th>기간</th><th>학생</th><th>교직원</th><th>강사</th></tr>
<tr><td rowspan="2">헬스</td><td>1개월</td><td>11,111</td><td>22,222</td><td>가짜강사</td></tr>
<tr><td>일일입장</td><td>1,111</td><td>2,222</td><td>가짜강사</td></tr>
<tr><td colspan="5">헬스 회원은 토요일 무료</td></tr></table>
<!-- <table><tr><th>Pro</th></tr><tr><td>99,999</td></tr></table> -->
<p>헬스는 수시 접수</p>
</div>
"""


class Posco(unittest.TestCase):
    def test_hours_and_registration_calendar(self):
        with mock.patch.object(sports, "_now", return_value=NOW):
            out = sports.sports_posco_info("hours", fetcher=lambda p: POSCO_HOURS)
        self.assertEqual(out["registration_schedule"], [
            {"date": "2099-02-15", "kind": "당월회원 재접수", "calendar": "2월 (3월 강습 접수 일정)"},
            {"date": "2099-02-25", "kind": "신규회원 접수", "calendar": "2월 (3월 강습 접수 일정)"},
        ])
        secs = {s["heading"]: s for s in out["pages"][0]["sections"]}
        self.assertEqual(secs["이용시간"]["tables"][0]["rows"][0], ["평일", "전종목 06:00 ~ 22:00"])
        self.assertIn("접수장소 : 1층 안내데스크", secs["접수안내"]["notes"])
        self.assertIn("안내데스크", out["registration"])
        self.assertNotIn("SUN", json.dumps(out))

    def test_fee_table_ignores_commented_table_and_instructor_column(self):
        out = sports.sports_posco_info("fitness", fetcher=lambda p: POSCO_FITNESS)
        text = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("99,999", text)
        self.assertNotIn("가짜강사", text)
        rows = out["pages"][0]["sections"][0]["tables"][0]["rows"]
        self.assertEqual(rows[1], ["헬스", "1개월", "11,111", "22,222"])
        self.assertEqual(rows[2], ["헬스", "일일입장", "1,111", "2,222"])
        self.assertEqual(rows[3], ["헬스 회원은 토요일 무료"])

    def test_unknown_topic(self):
        with self.assertRaises(security.InputValidationError):
            sports.sports_posco_info("sauna", fetcher=lambda p: "")


if __name__ == "__main__":
    unittest.main()
