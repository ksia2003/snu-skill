"""Library reading-room seats and study rooms (offline, fake booking-site answers with made-up values)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402
from snu_core import auth, cli, library_seats as ls, mcp_server, registry, security

NOW = dt.datetime(2099, 3, 2, 10, 5, tzinfo=ls.KST)  # a Monday morning
FAKE_PHONE = "010-0000-0000"
FAKE_EMAIL = "nobody@example.invalid"
SELF_NAME = "본인테스트"
SELF_ID = "209900000"

FACILITY_HTML = """
<table><tbody>
<tr>
  <td class="kboard-list-places-image"><img src="x.jpg"></td>
  <td class="kboard-list-places-info"><div><h3>그룹스터디룸(관정관)</h3>
    <div class="location"><span class="material-icons">place</span> 중앙도서관 관정관</div>
    <div class="floor"><span class="material-icons">stairs</span> 2층, 4층</div>
    <div class="hours"><span class="material-icons">schedule</span> 월~일 09:00~23:00</div>
    <div class="contact"><span class="material-icons">phone</span> 880-0000</div>
  </div></td>
  <td class="kboard-list-places-desc"><div><p>ㆍ최대 3시간<br />ㆍ최소 인원 이상</p></div></td>
  <td class="kboard-list-places-book"><div><a href="https://k-rsv.snu.ac.kr/NEW_SNU_BOOKING/LibLogin1.jsp">예약</a></div></td>
</tr>
<tr>
  <td class="kboard-list-places-image"></td>
  <td class="kboard-list-places-info"><div><h3>그룹스터디룸(가상분관)</h3>
    <div class="location"><span class="material-icons">place</span> 가상분관도서관</div>
    <div class="hours"><span class="material-icons">schedule</span> 월~금 09:00~18:00</div>
  </div></td>
  <td class="kboard-list-places-desc"><div><p>ㆍ신청서 제출</p></div></td>
  <td class="kboard-list-places-book"><div><span>신청서로<br/>예약</span></div></td>
</tr>
<tr>
  <td class="kboard-list-places-info"><div><h3>노트북 열람실</h3>
    <div class="location"><span class="material-icons">place</span> 중앙도서관 본관</div>
  </div></td>
  <td class="kboard-list-places-desc"><div><p>ㆍ24시간</p></div></td>
  <td class="kboard-list-places-book"><div><span>현장</span></div></td>
</tr>
</tbody></table>
"""


def _sector(no, room, name, *, lib=1, floor="7층", room_name="열람실", booking="Y", typeno=11, day_to=0, start="0000", end="0000"):
    return {
        "SECTORNO": no, "ROOMNO": room, "NAME": name, "LIBNAME": "관정관" if lib == 1 else "본관", "FLOORNAME": floor,
        "ROOM_NAME": room_name, "BOOKING_YN": booking, "TYPENO": typeno, "DAY_FROM": 0, "DAY_TO": day_to,
        "TIME_START": start, "TIME_END": end,
    }


SECTORS = {
    (1, 11): [_sector(11101, 111, "운초 세미나실", floor="1층", booking="N", typeno=0)],
    (1, 12): [
        _sector(12103, 121, "6인실", floor="2층", room_name="그룹스터디룸", typeno=21, day_to=3),
        _sector(12104, 121, "5인실", floor="2층", room_name="그룹스터디룸", booking="N", typeno=10),
    ],
    (1, 14): [_sector(14103, 141, "6인실", floor="4층", room_name="그룹스터디룸", typeno=21, day_to=3)],
    (1, 17): [
        _sector(17202, 172, "7A 열람실 2 구역", room_name="7A 열람실"),
        _sector(17401, 174, "캐럴", typeno=22),
    ],
    (2, 26): [_sector(26101, 261, "6A 열람실", lib=2, floor="6층")],
}

TOTAL_KJ = """<table><tbody>
<tr><td class="first" rowspan="3"><div>중앙도서관 관정관</div></td><td rowspan="2"><div>2층</div></td><td rowspan="2"><div>그룹스터디룸</div></td>
<td class="left"><div>6인실</div><div><a href="javascript:goSeatListPage('121','12103')"></a></div></td>
<td class="right bold"><div>3</div></td><td class="right bold gray"><div>3</div></td><td class="last right bold blue"><div>6</div></td></tr>
<tr><td class="left"><div>5인실</div></td>
<td class="right bold"><div>0</div></td><td class="right bold gray"><div>1</div></td><td class="last right bold blue"><div>1</div></td></tr>
<tr><td><div>7층</div></td><td><div>7A 열람실</div></td><td class="left"><div>7A 열람실 2 구역</div></td>
<td class="right bold"><div>470</div></td><td class="right bold gray"><div>8</div></td><td class="last right"><div>478</div></td></tr>
</tbody></table>"""

TOTAL_MAIN = """<table><tbody>
<tr><td class="first"><div>중앙도서관 본관</div></td><td><div>6층</div></td><td><div>6A</div></td><td class="left"><div>6A 열람실</div></td>
<td class="right"><div>0</div></td><td class="right"><div>0</div></td><td class="right"><div>0</div></td></tr>
</tbody></table>"""

ROOM_FORM = f"""<script>var tmpUserNames = "{SELF_NAME}"; var tmpSchoolNos = "{SELF_ID}";
function validate(){{ var grSeatMin = "4"; }} function addUserValidate(){{ var max = "6"; }}</script>
<ul class="studyroom_reservation_data_btn">
<li class="btn_sample02" onclick="javascript:setTime('03:00', this);"><div>3시간 00분</div></li>
<li class="btn_sample02" onclick="javascript:setTime('02:30', this);"><div>2시간 30분</div></li>
<li class="btn_sample02" onclick="javascript:setTime('02:00', this);"><div>2시간 00분</div></li>
<li class="btn_sample02" onclick="javascript:setTime('01:30', this);"><div>1시간 30분</div></li>
<li class="btn_sample02" onclick="javascript:setTime('01:00', this);"><div>1시간 00분</div></li>
<li class="btn_sample02" onclick="javascript:setTime('00:30', this);"><div>0시간 30분</div></li>
</ul>
<div><input type="text" class="useDesc" data-role="none" readonly/></div>
<span><div><input type="text" class="phoneNum" value="{FAKE_PHONE}" data-role="none" /></div></span>
<span><div><input type="text" class="eMail" value="{FAKE_EMAIL}" data-role="none" /></div></span>
<form id="addUserFrm" name="addUserFrm"><input type="hidden" id="pRoomNo" name="pRoomNo" value="121" />
<input type="text" name="pUserName" id="pUserName"/><input type="text" name="pSchoolNo" id="pSchoolNo"/></form>
<form id="bookingFrm" name="bookingFrm" >
<input type="hidden" id="roomNo" name="roomNo" value="121" />
<input type="hidden" id="sectorNo" name="sectorNo" value="12103" />
<input type="hidden" id="seatNo" name="seatNo" value="501" />
<input type="hidden" id="bookTime" name="bookTime" value="" />
<input type="hidden" id="bookDate" name="bookDate" value="20990303" />
<input type="hidden" id="useDesc" name="useDesc" value="" />
<input type="hidden" id="phoneNum" name="phoneNum" value="" />
<input type="hidden" id="eMail" name="eMail" value="" />
<input type="hidden" id="sMemberJsInfo" name="sMemberJsInfo" value="" />
</form>
<input type="hidden" id="unitCnt" name="unitCnt" value="" />"""

# mobile 배정/예약 현황 with booking 12 in use (its buttons as the list's scripts call them)
MY_LIST = """<div id="assignInfo_12"><div class="area"><div class="areainfo">관정관 &gt; 7A 열람실 2 구역 7001 </div>
<div class="atreatime">10:00 ~ 12:00</div></div>
<a href="javascript:extendForm('12', '172', '17202', '1001', '2099-03-02 12:00:00', '2099-03-02 10:00:00');">연장</a>
<a href="javascript:moveForm('12', '2099-03-02 10:00:00', '2099-03-02 12:00:00', '17202');">이동</a></div>
<form	id="actFrm" name="actFrm" method="post">
<input type="hidden" id="b_SeqNo" name="b_SeqNo" value=""/><input type="hidden" id="roomNo" name="roomNo" value=""/>
<input type="hidden" id="sectorNo" name="sectorNo" value=""/><input type="hidden" id="seatNo" name="seatNo" value=""/>
<input type="hidden" id="extendM" name="extendM" value=""/><input type="hidden" name="issueFrom" id="issueFrom" value="10"/>
<input type="hidden" name="issueDetail" id="issueDetail" value="mobile"/>
<input type="hidden" id="searchDate" name="searchDate" value=""/><input type="hidden" id="area" name="area" value=""/>
<input type="hidden" id="areatime" name="atreatime" value=""/><input type="hidden" id="USEEXPIRE" name="USEEXPIRE" value=""/>
<input type="hidden" id="USESTART" name="USESTART" value=""/></form>"""


def _extend_page(expire="2099-03-02 12:00:00", able="1200,1230,1300,1330", close="2099-03-02 23:00:00"):
    btns = "".join(
        f'<div class="btn_time disable" id="usingTime_{m}" value="{m}"\n onclick="javascript:selUseTime(\'172\', \'17202\', \'1001\', '
        f'\'{m // 60:02d}:{m % 60:02d}\',\'{expire}\');">\n<a href="#">{m // 60:02d}:{m % 60:02d}</a>\n</div>'
        for m in (180, 150, 120, 90, 60, 30)
    )
    return (f"<script>var expire = '{expire}'; var abletimeList = '{able}';"
            f" var closeTime = getHourMin('{close}').replace(\":\",\"\");</script>"
            '<form\tid="actFrm" name="actFrm" method="post"><input type="hidden" id="b_SeqNo" name="b_SeqNo" value="12"/>'
            '<input type="hidden" id="roomNo" name="roomNo" value="172"/><input type="hidden" id="sectorNo" name="sectorNo" value="17202"/>'
            '<input type="hidden" id="extendM" name="extendM" value=""/><input type="hidden" name="issueFrom" id="issueFrom" value="10"/>'
            '<input type="hidden" name="issueDetail" id="issueDetail" value="mobile"/>'
            f'<input type="hidden" id="useExpire" name="useExpire" value="{expire}"/></form>' + btns)


MOVE_PAGE = """<form id="moveFrm" name="moveFrm" method="POST" data-ajax="false">
<input type="hidden" name="bSeqNo" id="bSeqNo" value="12"/><input type="hidden" name="seatNo" id="seatNo" value=""/>
<input type="hidden" name="issueFrom" id="issueFrom" value="10"/><input type="hidden" name="issueDetail" id="issueDetail" value="mobile"/></form>
<div class="seatPiece disable"><a href="#">7002</a></div>
<div class="seatPiece"><a href="javascript:seatMoveDiv('7', '1004','7A 열람실 2 구역','7004');">7004</a></div>"""

PLEDGE_FORM = ROOM_FORM + '<div>서약서: 공간을 깨끗이 쓰겠습니다.<input type="checkbox" id="chk_pledge"></div>'


def _bookings():
    base = {"LIB_NAME": "관정관", "USER_NAME": SELF_NAME, "SCHOOLNO": SELF_ID, "PHONE": FAKE_PHONE, "EMAIL": FAKE_EMAIL}
    return [
        {**base, "BSEQNO": 11, "STATUS": 2, "STATUS_NAME": "예약완료", "FLOOR_NAME": "2층", "ROOM_NAME": "그룹스터디룸",
         "SECTOR_NAME": "6인실", "SEAT_VNAME": "G204", "USESTART": "2099-03-03 13:00:00", "USEEXPIRE": "2099-03-03 15:00:00",
         "SECTORNO": 12103, "ROOMNO": 121, "SEATNO": 501},
        {**base, "BSEQNO": 12, "STATUS": 3, "STATUS_NAME": "사용중", "FLOOR_NAME": "7층", "ROOM_NAME": "7A 열람실",
         "SECTOR_NAME": "7A 열람실 2 구역", "SEAT_VNAME": "7001", "USESTART": "2099-03-02 10:00:00",
         "USEEXPIRE": "2099-03-02 12:00:00", "SECTORNO": 17202, "ROOMNO": 172, "SEATNO": 1001, "EXTEND_YN": "Y", "MOVE_YN": "Y"},
        {**base, "BSEQNO": 9, "STATUS": 7, "STATUS_NAME": "예약취소", "FLOOR_NAME": "7층", "SECTOR_NAME": "7A 열람실 2 구역",
         "SEAT_VNAME": "7010", "USESTART": "2099-02-20 10:00:00", "USEEXPIRE": "2099-02-20 12:00:00", "SECTORNO": 17202},
    ]


class FakeKrsv:
    def __init__(self, *, form=ROOM_FORM, bookings=None, overrides=None, my_list=MY_LIST, extend_page=None):
        self.my_list = my_list
        self.extend_page = extend_page or _extend_page()
        self.calls: list[tuple[str, dict, str]] = []
        self.pages: list[tuple[str, dict | None]] = []
        self.lib = 1
        self.form = form
        self.bookings = _bookings() if bookings is None else bookings
        self.overrides = overrides or {}

    def json(self, endpoint, data=None, *, os_kind="WEB"):
        data = dict(data or {})
        self.calls.append((endpoint, data, os_kind))
        if endpoint in self.overrides:
            return self.overrides[endpoint](data)
        if endpoint == "getSectorList":
            return {"successYN": "Y", "SectorList": SECTORS.get((data["libno"], data["floorno"]), [])}
        if endpoint == "getSeatBookingList":
            return {"successYN": "Y", "vTimeBookable": "1", "SeatList": [
                {"SEATNO": 1001, "VNAME": "7001", "USECNT": 0, "STATUS": 1},
                {"SEATNO": 1002, "VNAME": "7002", "USECNT": 1, "STATUS": 1},
                {"SEATNO": 1003, "VNAME": "7003", "USECNT": 0, "STATUS": 9},
                {"SEATNO": 1004, "VNAME": "7004", "USECNT": 0, "STATUS": 1},
            ]}
        if endpoint == "getRoomList":
            d = f"{data['searchDate'][:4]}-{data['searchDate'][4:6]}-{data['searchDate'][6:]}"
            able = ",".join(f"{d} {t}:00" for t in ("09:00", "13:00", "13:30", "14:00", "14:30", "19:00"))
            return {"successYN": "Y", "BookingTimeList": [
                {"SEATNO": 501, "NAME": "G204", "ABLETIME": able, "OPENTIME": "0900", "CLOSETIME": "2300"},
                {"SEATNO": 502, "NAME": "G205", "ABLETIME": "", "OPENTIME": "0900", "CLOSETIME": "2300"},
            ]}
        if endpoint == "getSeatInfoFromList":
            if str(data.get("sectorNo")) == "17202":  # a reading room: one person
                return {"successYN": "Y", "seatInfo": {"GR_MIN": 1, "GR_MAX": 1}}
            return {"successYN": "Y", "seatInfo": {"GR_MIN": 4, "GR_MAX": 6}}
        if endpoint == "getUserCheck":
            if data["pSchoolNo"].startswith("2099"):
                return {"successYN": "Y", "useCheckInfo": {"NAME": data["pUserName"], "SCHOOLNO": data["pSchoolNo"]}}
            return {"successYN": "N", "msg": "이용자 정보가 없습니다."}
        if endpoint == "setRoomBooking":
            return {"successYN": "Y", "bookingResultInfo": {"USESEATDESC": "관정관|7층|7A 열람실|7A 열람실 2 구역", "VNAME": "7001",
                                                              "USER_NAME": SELF_NAME, "SCHOOLNO": SELF_ID}}
        if endpoint == "getMyBookingList":
            return {"successYN": "Y", "bookingList": self.bookings}
        if endpoint in ("setCancelBooking", "setReturnSeat", "setExtend", "setMove"):
            return {"successYN": "Y", "msg": "처리되었습니다."}
        if endpoint == "getNoExtendReason":
            return {"successYN": "Y", "reasonInfo": {"reason": "뒤에 예약이 있습니다."}}
        raise AssertionError(f"unexpected endpoint {endpoint}")

    def page(self, sub_path, data=None):
        self.pages.append((sub_path, data))
        if sub_path == "pc/totalstatus/list":
            return TOTAL_KJ if self.lib == 1 else TOTAL_MAIN
        if sub_path == "pc/login/changeLib":
            self.lib = 2 if self.lib == 1 else 1
            return ""
        if sub_path == "pc/booking/roomForm":
            return self.form
        if sub_path == "mobile/mybooking/list":
            return self.my_list
        if sub_path == "mobile/mybooking/extend":
            return self.extend_page
        if sub_path == "mobile/mybooking/move":
            return MOVE_PAGE
        raise AssertionError(f"unexpected page {sub_path}")

    def sent(self, endpoint):
        return [d for e, d, _ in self.calls if e == endpoint]


class _Clock(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(ls, "_now", return_value=NOW)
        p.start()
        self.addCleanup(p.stop)


class FacilityDirectoryTest(unittest.TestCase):
    def test_parse_and_filter(self):
        items = ls.parse_facility_directory(FACILITY_HTML)
        self.assertEqual(len(items), 3)
        kj = items[0]
        self.assertEqual(kj["name"], "그룹스터디룸(관정관)")
        self.assertEqual(kj["library"], "중앙도서관 관정관")
        self.assertEqual(kj["floor"], "2층, 4층")
        self.assertEqual(kj["hours"], "월~일 09:00~23:00")
        self.assertTrue(kj["bookable_here"])
        self.assertIn("최대 3시간", kj["rules"])
        self.assertEqual(items[1]["booking"], "신청서로 예약")
        self.assertNotIn("booking_url", items[1])
        out = ls.library_spaces("스터디룸", fetcher=lambda: FACILITY_HTML)
        self.assertEqual(out["count"], 2)
        out = ls.library_spaces("", library="본관", fetcher=lambda: FACILITY_HTML)
        self.assertEqual([x["name"] for x in out["spaces"]], ["노트북 열람실"])
        with self.assertRaises(RuntimeError):
            ls.library_spaces(fetcher=lambda: "<html></html>")


class SectorsAndStatusTest(_Clock):
    def test_kinds_and_lookup(self):
        c = FakeKrsv()
        secs = {s["SECTORNO"]: ls._sector_kind(s)[0] for s in ls._sectors(c)}
        self.assertEqual(secs, {11101: "onsite", 12103: "room", 12104: "not_online", 14103: "room", 17202: "seat",
                                17401: "not_online", 26101: "closed"})
        n = len(c.calls)
        ls._sectors(c)
        self.assertEqual(len(c.calls), n, "sector list is cached per client")
        self.assertEqual(ls._find_sector(c, "7A 2구역")["SECTORNO"], 17202)
        self.assertEqual(ls._find_sector(c, "17202")["SECTORNO"], 17202)
        with self.assertRaises(security.InputValidationError) as e:
            ls._find_sector(c, "6인실")
        self.assertIn("여럿", str(e.exception))
        self.assertEqual(ls._find_sector(c, "4층 6인실")["SECTORNO"], 14103)
        with self.assertRaises(security.InputValidationError):
            ls._find_sector(c, "99999")

    def test_status_reads_both_libraries_with_one_switch(self):
        # The site shows one library at a time. The session is the tool's own and every other page
        # names its library, so the view is not switched back (that cost two more round trips).
        for start_lib in (1, 2):
            c = FakeKrsv()
            c.lib = start_lib
            out = ls.library_seat_status(client=c)
            by = {s["sector"]: s for s in out["sectors"]}
            self.assertEqual((by[17202]["free"], by[17202]["total"]), (470, 478))
            self.assertEqual((by[12103]["free"], by[12103]["total"]), (3, 6))
            self.assertEqual(by[12104]["kind"], "not_online")
            self.assertEqual(by[12103]["book_days_ahead"], 3)
            self.assertEqual([p for p, _ in c.pages].count("pc/login/changeLib"), 1)
            self.assertEqual([p for p, _ in c.pages].count("pc/totalstatus/list"), 2)

    def test_a_view_switched_by_another_read_is_switched_again(self):
        c = FakeKrsv()
        real_page = c.page
        switched = []

        def page(sub_path, data=None):
            out = real_page(sub_path, data)
            if sub_path == "pc/login/changeLib" and not switched:
                switched.append(1)
                real_page(sub_path, data)  # someone else's changeLib lands at the same moment
            return out

        c.page = page
        out = ls.library_seat_status(client=c)
        by = {s["sector"]: s for s in out["sectors"]}
        self.assertNotIn("missing_libraries", out)
        self.assertEqual((by[17202]["free"], by[17202]["total"]), (470, 478))

    def test_a_library_that_never_shows_is_reported(self):
        c = FakeKrsv()
        real_page = c.page

        def page(sub_path, data=None):
            if sub_path == "pc/login/changeLib":
                return ""  # the view never moves
            return real_page(sub_path, data)

        c.page = page
        out = ls.library_seat_status(client=c)
        self.assertEqual(out["missing_libraries"], ["본관"])
        self.assertIn("못 읽었어", out["notes"][0])

    def test_total_status_parser(self):
        lib, rows = ls.parse_total_status(TOTAL_KJ)
        self.assertEqual(lib, "중앙도서관 관정관")
        self.assertEqual(rows[1]["floor"], "2층")
        self.assertEqual(rows[1]["name"], "5인실")
        self.assertEqual(rows[2]["floor"], "7층")
        self.assertEqual(rows[0]["sector"], 12103)


class SeatTest(_Clock):
    def test_free_seats(self):
        c = FakeKrsv()
        out = ls.library_seats_free("7A 2구역", start="11:00", hours=2, client=c)
        self.assertEqual(out["time"], "11:00~13:00")
        self.assertEqual(out["free_seats"], ["7001", "7004"])
        self.assertEqual(out["free_accessible_seats"], ["7003"])
        sent = c.sent("getSeatBookingList")[0]
        self.assertEqual((sent["bookDate"], sent["bookTime"], sent["useTime"]), ("20990302", "1100-1300", 120))
        # default: from the next half hour, 3 hours
        out = ls.library_seats_free("17202", client=c)
        self.assertEqual(out["time"], "10:30~13:30")

    def test_seat_window_rules(self):
        c = FakeKrsv()
        with self.assertRaises(security.InputValidationError) as e:
            ls.library_seats_free("17202", date="tomorrow", client=c)
        self.assertIn("오늘만", str(e.exception))
        with self.assertRaises(security.InputValidationError):
            ls.library_seats_free("17202", start="11:15", client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_seats_free("17202", start="20:00", hours=7, client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_seats_free("17202", start="22:00", hours=2, client=c)
        with self.assertRaises(security.InputValidationError) as e:
            ls.library_seats_free("12103", client=c)
        self.assertIn("library_rooms_free", str(e.exception))
        with self.assertRaises(security.InputValidationError) as e:
            ls.library_seats_free("캐럴", client=c)
        self.assertIn("온라인", str(e.exception))
        late = dt.datetime(2099, 3, 2, 22, 40, tzinfo=ls.KST)
        with mock.patch.object(ls, "_now", return_value=late), self.assertRaises(security.InputValidationError) as e:
            ls.library_seats_free("17202", client=c)
        self.assertIn("끝났어", str(e.exception))
        with mock.patch.object(ls, "_now", return_value=dt.datetime(2099, 3, 2, 21, 10, tzinfo=ls.KST)):
            self.assertEqual(ls.library_seats_free("17202", client=c)["time"], "21:30~23:00")

    def test_book_preview_then_execute(self):
        c = FakeKrsv()
        out = ls.library_seat_book("17202", "7001", start="11:00", hours=2, client=c)
        self.assertEqual(out["status"], "preview")
        self.assertFalse(out["executed"])
        self.assertEqual(c.sent("setRoomBooking"), [])
        out = ls.library_seat_book("17202", "7001", start="11:00", hours=2, execute=True, client=c)
        self.assertTrue(out["executed"])
        self.assertEqual(out["status"], "booked")
        sent = c.sent("setRoomBooking")[0]
        self.assertEqual(sent, {"roomNo": 172, "sectorNo": 17202, "useTime": 120, "bookDate": "20990302",
                                "bookTime": "1100-1300", "seatNo": 1001, "sMemberJsInfo": ""})
        text = json.dumps(out, ensure_ascii=False)
        self.assertNotIn(SELF_NAME, text)
        self.assertNotIn(SELF_ID, text)

    def test_book_refusals(self):
        c = FakeKrsv()
        out = ls.library_seat_book("17202", "7002", start="11:00", hours=2, execute=True, client=c)
        self.assertEqual(out["status"], "not_ready")
        self.assertEqual(c.sent("setRoomBooking"), [])
        with self.assertRaises(security.InputValidationError):
            ls.library_seat_book("17202", "9999", start="11:00", client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_seat_book("17202", "7001", start="09:00", client=c)  # already past
        refused = FakeKrsv(overrides={"setRoomBooking": lambda d: {
            "successYN": "N", "msg": "이미 예약이 있습니다.",
            "bookingFailInfo": {"BSEQNO": 12, "USESEATDESC": "관정관|7층|7A 열람실|7A 열람실 2 구역", "VNAME": "7001",
                                "USER_NAME": SELF_NAME, "USESTART": "2099-03-02 10:00", "USEEXPIRE": "2099-03-02 12:00"}}})
        out = ls.library_seat_book("17202", "7004", start="11:00", execute=True, client=refused)
        self.assertFalse(out["ok"])
        self.assertEqual(out["existing_booking"]["id"], 12)
        self.assertNotIn(SELF_NAME, json.dumps(out, ensure_ascii=False))


class RoomTest(_Clock):
    def test_rooms_free(self):
        c = FakeKrsv()
        out = ls.library_rooms_free(date="tomorrow", client=c)
        self.assertEqual([g["sector"] for g in out["sectors"]], [12103, 14103])
        g = out["sectors"][0]
        self.assertEqual((g["min_people"], g["max_people"]), (4, 6))
        self.assertEqual(g["rooms"][0]["free"], ["09:00~09:30", "13:00~15:00", "19:00~19:30"])
        self.assertEqual(g["rooms"][1]["free"], [])
        self.assertEqual(ls.library_rooms_free(date="tomorrow", people=8, client=c)["sectors"], [])
        today = ls.library_rooms_free(sector="12103", client=c)
        self.assertEqual(today["sectors"][0]["rooms"][0]["free"], ["13:00~15:00", "19:00~19:30"], "past slots dropped")
        with self.assertRaises(security.InputValidationError):
            ls.library_rooms_free(date="+4", client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_rooms_free(sector="17202", client=c)

    def test_room_book_checks(self):
        c = FakeKrsv()
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", hours=2, client=c)
        self.assertEqual(out["status"], "not_ready")
        self.assertIn("최소 4명", " ".join(out["problems"]))
        members = ["가나다:2099-11111", "라마바:209922222", {"name": "사아자", "student_id": "209933333"}]
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="14:00", hours=2, members=members, client=c)
        self.assertIn("15:00부터는 이미 예약돼", " ".join(out["problems"]))
        bad = ["가나다:2099-11111", "라마바:209922222", "없는사람:100000000"]
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", hours=2, members=bad, client=c)
        self.assertIn("없는사람", " ".join(out["problems"]))
        with self.assertRaises(security.InputValidationError):
            ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", hours=4, members=members, client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", members=["이름만"], client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", members=[f"나:{SELF_ID}"], client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", purpose="놀기", client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_room_book("12103", "G999", date="tomorrow", start="13:00", client=c)
        self.assertEqual(c.sent("setRoomBooking"), [])

    def test_room_book_preview_execute_and_privacy(self):
        c = FakeKrsv()
        members = ["가나다:2099-11111", "라마바:209922222", "사아자:209933333"]
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", hours=2, members=members, purpose="연구", client=c)
        self.assertEqual(out["status"], "preview", out)
        self.assertEqual(out["people"], 4)
        self.assertEqual(c.sent("setRoomBooking"), [])
        text = json.dumps(out, ensure_ascii=False)
        for secret in (FAKE_PHONE, FAKE_EMAIL, SELF_NAME, SELF_ID):
            self.assertNotIn(secret, text)
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", hours=2, members=members, purpose="연구",
                                   execute=True, client=c)
        self.assertTrue(out["executed"])
        sent = c.sent("setRoomBooking")[0]
        self.assertEqual(sent["bookDate"], "20990303")
        self.assertEqual(sent["bookTime"], "1300-1500")
        self.assertEqual(sent["useDesc"], "연구")
        self.assertEqual((sent["phoneNum"], sent["eMail"]), (FAKE_PHONE, FAKE_EMAIL))
        self.assertEqual(sent["sMemberJsInfo"], f"{SELF_NAME},{SELF_ID},가나다,209911111,라마바,209922222,사아자,209933333")
        for secret in (FAKE_PHONE, FAKE_EMAIL, SELF_ID):
            self.assertNotIn(secret, json.dumps(out, ensure_ascii=False))

    def test_pledge_needs_agreement(self):
        c = FakeKrsv(form=PLEDGE_FORM)
        members = ["가나다:2099-11111", "라마바:209922222", "사아자:209933333"]
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", members=members, execute=True, client=c)
        self.assertEqual(out["status"], "not_ready")
        self.assertIn("깨끗이", out["pledge"])
        self.assertEqual(c.sent("setRoomBooking"), [])
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", members=members, agree_pledge=True, client=c)
        self.assertEqual(out["status"], "preview")

    def test_broken_form_is_an_error(self):
        c = FakeKrsv(form="<html>login</html>")
        with self.assertRaises(RuntimeError):
            ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", client=c)


class MyBookingsAndActsTest(_Clock):
    def test_my_bookings_whitelist(self):
        c = FakeKrsv()
        out = ls.library_my_bookings(client=c)
        self.assertEqual([b["id"] for b in out["bookings"]], [11, 12, 9])
        self.assertEqual([b["id"] for b in out["active"]], [11, 12])
        b = {x["id"]: x for x in out["bookings"]}
        self.assertTrue(b[11]["can_cancel"])
        self.assertTrue(b[12]["can_return"] and b[12]["can_extend"] and b[12]["can_move"])
        self.assertFalse(b[9]["can_cancel"])
        self.assertEqual(c.sent("getMyBookingList")[0], {"start": "20990131", "end": "20990309"})
        text = json.dumps(out, ensure_ascii=False)
        for secret in (FAKE_PHONE, FAKE_EMAIL, SELF_NAME, SELF_ID):
            self.assertNotIn(secret, text)
        with self.assertRaises(security.InputValidationError):
            ls.library_my_bookings(since="2097-01-01", client=c)

    def test_cancel_and_return(self):
        c = FakeKrsv()
        out = ls.library_booking_act("cancel", 11, client=c)
        self.assertEqual(out["status"], "preview")
        self.assertEqual(c.sent("setCancelBooking"), [])
        out = ls.library_booking_act("cancel", 11, execute=True, client=c)
        self.assertEqual(out["status"], "done")
        self.assertEqual(c.sent("setCancelBooking"), [{"bseqno": 11}])
        self.assertIn("booking_after", out)
        out = ls.library_booking_act("cancel", 12, execute=True, client=c)
        self.assertEqual(out["status"], "not_ready")
        out = ls.library_booking_act("return", 12, execute=True, client=c)
        self.assertEqual(out["status"], "done")
        ret = [(d, k) for e, d, k in c.calls if e == "setReturnSeat"]
        self.assertEqual(ret[0][0]["b_SeqNo"], 12)
        self.assertEqual(ret[0][1], "APP")
        self.assertEqual(ls.library_booking_act("return", 11, client=c)["status"], "not_ready")
        with self.assertRaises(security.InputValidationError):
            ls.library_booking_act("cancel", 777, client=c)
        with self.assertRaises(security.InputValidationError):
            ls.library_booking_act("delete", 11, client=c)

    def test_extend(self):
        c = FakeKrsv()
        out = ls.library_booking_act("extend", 12, hours=1, client=c)
        self.assertEqual(out["status"], "preview", out)
        self.assertEqual(out["new_end"], "2099-03-02 13:00")
        out = ls.library_booking_act("extend", 12, hours=3, client=c)
        self.assertIn("고를 수 있는 시간은 00:30, 01:00, 01:30, 02:00", " ".join(out["problems"]))  # 14:00 slot taken
        out = ls.library_booking_act("extend", 12, hours=1, execute=True, client=c)
        self.assertEqual(out["status"], "done")
        sent = c.sent("setExtend")[0]
        self.assertEqual(sent, {"b_SeqNo": "12", "roomNo": "172", "sectorNo": "17202", "extendM": "60", "issueFrom": "10",
                                "issueDetail": "mobile", "useExpire": "2099-03-02 12:00:00"})
        no = FakeKrsv(bookings=[{**_bookings()[1], "EXTEND_YN": "N"}])
        out = ls.library_booking_act("extend", 12, execute=True, client=no)
        self.assertIn("뒤에 예약이 있습니다", " ".join(out["problems"]))
        self.assertEqual(no.sent("setExtend"), [])

    def test_move(self):
        c = FakeKrsv()
        out = ls.library_booking_act("move", 12, seat="7004", client=c)
        self.assertEqual((out["status"], out["to_seat"]), ("preview", "7004"))
        out = ls.library_booking_act("move", 12, seat="7002", execute=True, client=c)
        self.assertEqual(out["status"], "not_ready")
        out = ls.library_booking_act("move", 12, seat="7004", execute=True, client=c)
        self.assertEqual(out["status"], "done")
        self.assertEqual(c.sent("setMove")[0], {"bSeqNo": "12", "seatNo": "1004", "issueFrom": "10", "issueDetail": "mobile"})
        with self.assertRaises(security.InputValidationError):
            ls.library_booking_act("move", 12, client=c)

    def test_site_refusal(self):
        c = FakeKrsv(overrides={"setCancelBooking": lambda d: {"successYN": "N", "msg": "취소할 수 없습니다."}})
        out = ls.library_booking_act("cancel", 11, execute=True, client=c)
        self.assertEqual((out["ok"], out["status"]), (False, "refused"))
        self.assertIn("취소할 수 없습니다", out["message"])


class SessionTest(unittest.TestCase):
    def setUp(self):
        # a data folder of its own: nothing here reads or writes the student's real one
        self._data = tempfile.TemporaryDirectory()
        self.addCleanup(self._data.cleanup)
        env = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._data.name})
        env.start()
        self.addCleanup(env.stop)

    class _Resp:
        def __init__(self, body, url):
            self.body, self.url = body, url

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def geturl(self):
            return self.url

        def read(self, n=-1):
            return self.body

    def _client(self, answers, establish_count):
        def establish():
            establish_count.append(1)
            return [{"name": "JSESSIONID", "value": "x", "domain": "k-rsv.snu.ac.kr"}]

        class Opener:
            def open(_self, req, timeout=0):
                ans = answers.pop(0)
                if isinstance(ans, Exception):
                    raise ans
                return SessionTest._Resp(*ans)

        return ls.KrsvClient(establish=establish, opener_factory=lambda cookies: Opener())

    def test_relogin_once_then_auth_error(self):
        import urllib.error

        with mock.patch.object(ls.KrsvClient, "_load_cached", return_value=None), \
                mock.patch.object(ls.KrsvClient, "_save_cache"), mock.patch.object(ls.KrsvClient, "_drop_cache"), \
                mock.patch.object(ls.sso, "fingerprint", return_value="fp"), _sso_fakes.signed_out():
            count: list[int] = []
            ok = self._client([
                urllib.error.HTTPError("u", 999, "x", {}, None),
                (b'{"successYN":"Y","SectorList":[]}', "https://k-rsv.snu.ac.kr/NEW_SNU_BOOKING/json/getSectorList"),
            ], count)
            self.assertEqual(ok.json("getSectorList", {"libno": 1, "floorno": 12})["successYN"], "Y")
            self.assertEqual(len(count), 2)
            count = []
            bad = self._client([
                (b"<html>login</html>", "https://nsso.snu.ac.kr/sso/login"),
                (b"not json", "https://k-rsv.snu.ac.kr/NEW_SNU_BOOKING/json/getSectorList"),
            ], count)
            with self.assertRaises(auth.AuthRequiredError):
                bad.json("getSectorList", {})


class ToolsAndCliTest(_Clock):
    PUBLIC = ("library_spaces",)
    READS = ("library_seat_status", "library_seats_free", "library_rooms_free", "library_my_bookings")
    ACTS = ("library_seat_book", "library_room_book", "library_booking_act")

    def test_access_tiers(self):
        self.assertEqual(registry.TOOL_MAP["library_spaces"].access_tier, "public")
        for name in self.READS:
            spec = registry.TOOL_MAP[name]
            self.assertEqual(spec.access_tier, "personal-read")
            self.assertTrue(spec.read_only)
        for name in self.ACTS:
            spec = registry.TOOL_MAP[name]
            self.assertEqual(spec.access_tier, "full")
            self.assertFalse(spec.read_only)
        self.assertTrue(registry.TOOL_MAP["library_booking_act"].destructive)
        public = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="public")}
        self.assertIn("library_spaces", public)
        self.assertFalse(public & set(self.READS + self.ACTS))
        read = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="personal-read")}
        self.assertTrue(set(self.READS) <= read)
        self.assertFalse(read & set(self.ACTS))
        full = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="full")}
        self.assertTrue(set(self.PUBLIC + self.READS + self.ACTS) <= full)

    def test_blocked_modes_never_run(self):
        with mock.patch.object(ls, "KrsvClient", side_effect=AssertionError("must not run")):
            for i, (name, mode, args) in enumerate((
                ("library_seat_status", "public", {}),
                ("library_my_bookings", "public", {}),
                ("library_seat_book", "personal-read", {"sector": "17202", "seat": "7001"}),
                ("library_room_book", "personal-read", {"sector": "12103", "room": "G204", "start": "13:00"}),
                ("library_booking_act", "personal-read", {"action": "cancel", "id": 11}),
            )):
                resp = mcp_server.handle_jsonrpc_message(
                    {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}, access_mode=mode
                )
                self.assertEqual(resp["error"]["code"], -32602, name)

    def test_mcp_calls_in_full_mode(self):
        fake = FakeKrsv()
        with mock.patch.object(ls, "KrsvClient", return_value=fake):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "library_room_book", "arguments": {
                     "sector": "12103", "room": "G204", "date": "tomorrow", "start": "13:00", "hours": 2,
                     "members": [{"name": "가나다", "student_id": "209911111"}, {"name": "라마바", "student_id": "209922222"},
                                 {"name": "사아자", "student_id": "209933333"}]}}},
                access_mode="full",
            )
            self.assertNotIn("error", resp)
            text = json.dumps(resp, ensure_ascii=False)
            self.assertIn("preview", text)
            self.assertNotIn(FAKE_PHONE, text)
            self.assertEqual(fake.sent("setRoomBooking"), [])
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "library_booking_act", "arguments": {"action": "extend", "id": 12, "hours": 1}}},
                access_mode="full",
            )
            self.assertIn("13:00", json.dumps(resp, ensure_ascii=False))
        bad = mcp_server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "library_booking_act", "arguments": {"action": "steal", "id": 1}}},
            access_mode="full",
        )
        self.assertTrue(bad.get("error") or bad["result"].get("isError"))

    def test_cli_commands(self):
        def run(*argv):
            out = io.StringIO()
            with mock.patch.object(ls, "KrsvClient", return_value=FakeKrsv()), redirect_stdout(out):
                code = cli.main(list(argv))
            return code, out.getvalue()

        code, text = run("library", "seat", "status")
        self.assertEqual(code, 0)
        self.assertIn("17202", text)
        self.assertIn("470/478", text)
        code, text = run("library", "seat", "free", "7A 2구역", "--start", "11:00", "--hours", "2")
        self.assertIn("7001, 7004", text)
        self.assertIn("장애인석: 7003", text)
        code, text = run("library", "seat", "rooms", "--date", "tomorrow", "--people", "4")
        self.assertIn("G204: 09:00~09:30, 13:00~15:00", text)
        code, text = run("library", "seat", "my")
        self.assertIn("#12 사용중", text)
        self.assertNotIn(SELF_NAME, text)
        code, text = run("library", "seat", "book", "17202", "7001", "--start", "11:00")
        self.assertIn("미리 보기", text)
        code, text = run("library", "seat", "room-book", "12103", "G204", "--date", "tomorrow", "--start", "13:00",
                         "--member", "가나다:209911111", "--member", "라마바:209922222", "--member", "사아자:209933333")
        self.assertIn("미리 보기", text)
        self.assertNotIn(FAKE_EMAIL, text)
        code, text = run("library", "seat", "extend", "12", "--hours", "1")
        self.assertIn("미리 보기", text)
        code, text = run("library", "seat", "move", "12", "7004", "--json")
        self.assertEqual(json.loads(text)["to_seat"], "7004")
        code, text = run("library", "seat", "cancel", "12")
        self.assertEqual(code, 1)
        self.assertIn("아직 못 보냄", text)
        out = io.StringIO()
        with mock.patch.object(ls, "_fetch_facility_html", return_value=FACILITY_HTML), redirect_stdout(out):
            self.assertEqual(cli.main(["library", "spaces", "스터디룸"]), 0)
        self.assertIn("그룹스터디룸(가상분관)", out.getvalue())


class BookingPublicTest(unittest.TestCase):
    def test_ended_by_only_for_ended_bookings(self):
        live = ls._booking_public({"BSEQNO": "1", "STATUS": "2", "EXPIREREASON_NAME": "사용중"})
        self.assertNotIn("ended_by", live)
        done = ls._booking_public({"BSEQNO": "1", "STATUS": "7", "EXPIREREASON_NAME": "취소완료"})
        self.assertEqual(done["ended_by"], "취소완료")


if __name__ == "__main__":
    unittest.main()
