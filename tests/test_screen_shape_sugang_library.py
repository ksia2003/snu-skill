"""Request shapes of the 수강신청 and library seat acts, pinned to what the sites' own screens send.

Every body here is the one the school's page script would build for the same click (same fields, same
order, same values), checked offline with made-up courses, people and bookings. Nothing is sent: the
fake clients record the request, and the wire-level tests use a transport that only records.
"""

from __future__ import annotations

import datetime as dt
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402
import test_library_seats as lib_fakes  # noqa: E402
import test_sugang_plan_and_acts as sugang_fakes  # noqa: E402
from snu_core import library_seats as ls, security, sugang, sugang_account as sa  # noqa: E402

SEARCH_REFERER = "https://sugang.snu.ac.kr/sugang/cc/cc100InterfaceSrch.action"

# The 강좌검색 result form (CC100) for X100.001(001), ticked, as `$("#CC100").serialize()` gives it
# after fnInit (hTotalSearch = 교과목번호) and the act's workType.
CC100_PAIRS = [
    ("pageNo", "1"), ("workType", "I"), ("srchOpenSchyy", "2099"), ("srchSbjtCd", "X100.001"), ("hTotalSearch", "X100.001"),
    ("check", "0"), ("openSchyy", "2099"), ("openShtmFg", "U000200001"), ("openDetaShtmFg", "U000300001"),
    ("sbjtNm", "가상수학"), ("sbjtCd", "X100.001"), ("ltNo", "001"), ("ltTimeForTT", ""), ("sbjtSubhCd", "000"),
    ("lsnTmtablFormaSmryCtnt_hidden", ""), ("inputTextView", ""), ("inputText", ""),
]


class _SugangData(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"SNU_DATA_DIR": tmp.name})
        env.start()
        self.addCleanup(env.stop)
        for target, attr, fake in ((sugang, "sugang_search", sugang_fakes.fake_search),
                                   (sa, "_fetch_search_result", sugang_fakes.fake_search_page)):
            p = mock.patch.object(target, attr, side_effect=fake)
            p.start()
            self.addCleanup(p.stop)
        guard = _sso_fakes.no_network_probe()
        guard.start()
        self.addCleanup(guard.stop)


class ScreenFormSerializeTest(unittest.TestCase):
    """`ScreenPage` gives the same pairs a browser's `$(form).serialize()` gives (checked against Chromium)."""

    def test_form_ownership_and_successful_controls(self):
        page = sa.ScreenPage(
            '<div><form id="A"><input name="a1" value="1">'
            '<form id="B"><input name="inner" value="2"></form>'  # nested form dropped; </form> closes A
            '<input name="after" value="3"></div>'  # after A closed: owned by no form (A is no ancestor any more)
            '<form id="C"><div><input name="c1" value="x y&z"><input type="checkbox" name="off" value="1">'
            '<input type="checkbox" name="on" value="v" checked><input type="radio" name="r" checked>'
            '<input name="dis" value="1" disabled><button name="btn" value="b">b</button><input type="submit" name="s" value="s">'
            '<select name="sel"><option value="p">P</option><option value="q">Q</option></select>'
            '<select name="sel2"><option selected>one</option><option value="two" selected>Two</option></select>'
            '<textarea name="ta">\nline1\nline2</textarea></div></form>'
            '<input name="outside" form="C" value="o">'
        )
        self.assertEqual(page.form("A").pairs(), [("a1", "1"), ("inner", "2")])
        self.assertIsNone(page.form("B"))
        self.assertEqual(page.form("C").pairs(), [
            ("c1", "x y&z"), ("on", "v"), ("r", "on"), ("sel", "p"), ("sel2", "two"), ("ta", "line1\r\nline2"), ("outside", "o"),
        ])

    def test_jquery_encoding(self):
        self.assertEqual(sa.encode_form([("a b", "x y"), ("k", "가!*'()~"), ("k", "&=+/")]),
                         "a+b=x+y&k=%EA%B0%80!*'()~&k=%26%3D%2B%2F")

    def test_list_rows_get_their_time_value_from_the_page_script(self):
        html = (
            '<form id="CA510"><div class="course-info-item"><input type="checkbox" name="check" value="0">'
            '<input type="hidden" name="sbjtCd" value="X100.001"><input type="hidden" name="ltNo" value="001">'
            '<input type="hidden" id="lsnTmtablFormaSmryCtnt_hidden_0" name="lsnTmtablFormaSmryCtnt" value="">'
            '<span name="lsnTmtablFormaSmryCtnt_main" id="lsnTmtablFormaSmryCtnt_main_0">월(10:00~11:50)\n / 수(10:00~11:50)</span>'
            "</div></form><script>$(\"span[name='lsnTmtablFormaSmryCtnt_main']\").each(function(){});</script>"
        )
        page = sa.ScreenPage(html)
        page.run_lsn_script()
        self.assertEqual(dict(page.form("CA510").pairs())["lsnTmtablFormaSmryCtnt"], sa._lsn_time_string("월(10:00~11:50)\n / 수(10:00~11:50)"))
        self.assertEqual(sa._lsn_time_string("월(10:00~11:50)\n / 수(10:00~11:50)"), " 월(10:00~11:50) 수(10:00~11:50) ")


class SugangActShapeTest(_SugangData):
    def _send(self, act, answers, **kw):
        c = sugang_fakes.FakeClient(answers=answers)
        r = sa.sugang_act(act, "X100.001(001)", execute=True, client=c, **kw)
        return r, c.raw

    def test_adds_send_the_whole_search_form(self):
        for act, path, answer in (
            ("interest_add", "/sugang/cc/cc210InDelajax.action", {"DATA": {"code": "cc009", "message": ""}}),
            ("cart_add", "/sugang/ca/ca501ajax.action", {"RST": {"msg": "담았어", "success": "Y"}}),
            ("precart_add", "/sugang/ca/ca701ajax.action", {"RST": {"msg": "담았어", "success": "Y"}}),
        ):
            r, raw = self._send(act, [answer])
            self.assertEqual(r["status"], "done", act)
            self.assertFalse(r["request_verified"])
            self.assertEqual(raw, [(path, CC100_PAIRS, SEARCH_REFERER)], act)

    def test_register_and_preregister_key_order(self):
        for act, path in (("register", "/sugang/ca/ca101InDelajax.action"), ("preregister", "/sugang/ca/ca201InDelajax.action")):
            r, raw = self._send(act, [{"RST": {"code": "", "msg": "신청됐어", "success": "Y"}}], security_code="42")
            self.assertEqual(r["status"], "done")
            self.assertEqual(raw, [(path, [("sbjtCd", "X100.001"), ("ltNo", "001"), ("workType", "I"), ("check", "0"),
                                           ("inputText", "42"), ("repeat", " ")], SEARCH_REFERER)])

    def test_retake_confirmations(self):
        retake = {"RST": {"code": "cc007", "msg": "재이수?", "success": "N"}}
        r, raw = self._send("register", [retake, {"RST": {"code": "", "msg": "됐어", "success": "Y"}}],
                            security_code="42", confirm_retake=True)
        self.assertEqual(r["status"], "done")
        self.assertEqual(raw[1][1], [("sbjtCd", "X100.001"), ("ltNo", "001"), ("workType", "I"), ("check", "0"),
                                     ("inputText", "42"), ("repeat", "C")])
        # 장바구니: the retake question's answer carries the course; the second request is built from it
        r, raw = self._send("cart_add", [{"code": "cc007", "message": "재이수?", "sbjtCd": "X100.001", "ltNo": "001"},
                                         {"RST": {"msg": "담았어", "success": "Y"}}], confirm_retake=True)
        self.assertEqual(r["status"], "done")
        self.assertEqual(raw[1][:2], ("/sugang/ca/ca501ajax.action", [("workType", "I"), ("repeat", "C"), ("check", "0"),
                                                                      ("sbjtCd", "X100.001"), ("ltNo", "001")]))
        r, raw = self._send("cart_add", [{"code": "cc007", "message": "재이수?", "sbjtCd": "X100.001", "ltNo": "001"}])
        self.assertEqual((r["status"], len(raw)), ("needs_retake_confirmation", 1))

    def test_removes_send_the_list_form_with_only_that_row_ticked(self):
        for act, form, list_path, path in (
            ("interest_remove", "CC210", "/sugang/cc/cc210.action", "/sugang/cc/cc210InDelajax.action"),
            ("cart_remove", "CA510", "/sugang/ca/ca510.action", "/sugang/ca/ca501ajax.action"),
            ("precart_remove", "CA710", "/sugang/ca/ca710.action", "/sugang/ca/ca701ajax.action"),
        ):
            listed = sugang_fakes.list_page(form, [("X100.002", "001"), ("X100.001", "001")])
            after = sugang_fakes.list_page(form, [("X100.002", "001")])
            r, raw = self._send(act, [listed, {"RST": {"msg": "삭제", "success": "Y"}}, after])
            self.assertEqual(r["status"], "done", act)
            self.assertEqual(raw[0], (list_path, None, ""))
            self.assertEqual(raw[1], (path, [("workType", "D"), ("sbjtCd", "X100.002"), ("ltNo", "001"), ("check", "1"),
                                             ("sbjtCd", "X100.001"), ("ltNo", "001")], "https://sugang.snu.ac.kr" + list_path))
            self.assertEqual(raw[2][:2], (list_path, None))  # read back

    def test_cancels_submit_the_list_page_form(self):
        for act, form, path in (("cancel", "CA110", "/sugang/ca/ca110.action"), ("precancel", "CA210", "/sugang/ca/ca210.action")):
            listed = sugang_fakes.list_page(form, [("X100.001", "001")])
            r, raw = self._send(act, [listed, sugang_fakes.list_page(form, [])])
            self.assertEqual(r["status"], "done", act)
            self.assertEqual(raw[1], (path, [("workType", "D"), ("check", "0"), ("sbjtCd", "X100.001"), ("ltNo", "001")],
                                      "https://sugang.snu.ac.kr" + path))

    def test_not_in_list_sends_nothing(self):
        r, raw = self._send("cart_remove", [sugang_fakes.list_page("CA510", [("X100.002", "001")])])
        self.assertEqual(r["status"], "not_in_list")
        self.assertEqual(len(raw), 1)

    def test_duplicate_login_answer(self):
        listed = sugang_fakes.list_page("CA710", [("X100.001", "001")])
        r, _raw = self._send("precart_remove", [listed, {"status": "dup"}])
        self.assertEqual(r["status"], "taken_over")


class SugangWireTest(unittest.TestCase):
    """The real client's bytes: form-encoded like jQuery, ajax headers, the screen's Referer; `status: N` is a lost session."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"SNU_DATA_DIR": tmp.name})
        env.start()
        self.addCleanup(env.stop)

    def test_wire(self):
        seen = []

        def transport(method, url, data, headers, jar):
            seen.append((method, url, data, headers))
            return 200, "application/json", b'{"status":"N"}' if len(seen) > 1 else b'{"RST":{"success":"Y"}}', url

        c = sa.SugangClient(transport=transport, establish=lambda: [])
        c.json("/sugang/ca/ca501ajax.action", [("workType", "D"), ("sbjtCd", "X100.001"), ("check", "가 나")],
               referer="https://sugang.snu.ac.kr/sugang/ca/ca510.action")
        method, url, data, headers = seen[0]
        self.assertEqual((method, url), ("POST", "https://sugang.snu.ac.kr/sugang/ca/ca501ajax.action"))
        self.assertEqual(data, b"workType=D&sbjtCd=X100.001&check=%EA%B0%80+%EB%82%98")
        self.assertEqual(headers["Referer"], "https://sugang.snu.ac.kr/sugang/ca/ca510.action")
        self.assertEqual(headers["X-Requested-With"], "XMLHttpRequest")
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded; charset=UTF-8")
        with self.assertRaises(sa.SessionExpired):
            c.json("/sugang/ca/ca501ajax.action", [("workType", "D")])


# ---------------------------------------------------------------------------
# Library seat booking site
# ---------------------------------------------------------------------------


class _LibClock(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(ls, "_now", return_value=lib_fakes.NOW)
        p.start()
        self.addCleanup(p.stop)


class LibrarySeatShapeTest(_LibClock):
    def test_seat_book_body_is_the_seat_maps_search_form(self):
        c = lib_fakes.FakeKrsv()
        out = ls.library_seat_book("17202", "7001", start="11:00", hours=2, execute=True, client=c)
        self.assertEqual((out["status"], out["request_verified"]), ("booked", True))
        endpoint, body, kind = [x for x in c.calls if x[0] == "setRoomBooking"][0]
        self.assertEqual(list(body.items()), [("roomNo", 172), ("sectorNo", 17202), ("useTime", 120), ("bookDate", "20990302"),
                                              ("bookTime", "1100-1300"), ("seatNo", 1001), ("sMemberJsInfo", "")])
        self.assertEqual(kind, "WEB")

    def test_seats_the_map_does_not_book(self):
        c = lib_fakes.FakeKrsv()
        out = ls.library_seat_book("17202", "7003", start="11:00", execute=True, client=c)  # 장애인석 (STATUS 9)
        self.assertEqual(out["status"], "not_ready")
        self.assertIn("장애인석", " ".join(out["problems"]))
        group = lib_fakes.FakeKrsv(overrides={"getSeatInfoFromList": lambda d: {"successYN": "Y", "seatInfo": {"GR_MIN": 2, "GR_MAX": 4}}})
        out = ls.library_seat_book("17202", "7001", start="11:00", execute=True, client=group)
        self.assertIn("2명 이상", " ".join(out["problems"]))
        self.assertEqual(c.sent("setRoomBooking") + group.sent("setRoomBooking"), [])


class LibraryRoomShapeTest(_LibClock):
    MEMBERS = ["가나다:2099-11111", "라마바:209922222", "사아자:209933333"]

    def test_form_open_request_and_booking_body(self):
        c = lib_fakes.FakeKrsv()
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", hours=2, members=self.MEMBERS,
                                   purpose="기타: 스터디 모임", execute=True, client=c)
        self.assertEqual((out["status"], out["request_verified"]), ("booked", False))
        self.assertEqual(out["verified_note"], ls.UNVERIFIED_NOTE)
        form_req = [d for p, d in c.pages if p == "pc/booking/roomForm"][0]
        self.assertEqual(list(form_req.items()), [
            ("searchDate", "20990303"), ("roomNo", 121), ("sectorNo", 12103), ("seatNo", "501"), ("TIME_START", "0900"),
            ("TIME_END", "2300"), ("ABLETIME", "0900,1300,1330,1400,1430,1900"), ("NAME", "G204"), ("sectorName", "6인실"),
            ("roomName", "그룹스터디룸"), ("tab_on", ""), ("libNo", 1),
        ])
        self.assertEqual(c.sent("getUserCheck")[0], {"pRoomNo": "121", "pUserName": "가나다", "pSchoolNo": "209911111"})
        endpoint, body, kind = [x for x in c.calls if x[0] == "setRoomBooking"][0]
        self.assertEqual(kind, "WEB")
        self.assertEqual(list(body.items()), [
            ("roomNo", "121"), ("sectorNo", "12103"), ("seatNo", "501"), ("bookTime", "1300-1500"), ("bookDate", "20990303"),
            ("useDesc", "기타: 스터디 모임"), ("phoneNum", lib_fakes.FAKE_PHONE), ("eMail", lib_fakes.FAKE_EMAIL),
            ("sMemberJsInfo", f"{lib_fakes.SELF_NAME},{lib_fakes.SELF_ID},가나다,209911111,라마바,209922222,사아자,209933333"),
        ])

    def test_purpose_and_page_limits(self):
        self.assertEqual(ls._use_desc("기타"), "기타: ")
        self.assertEqual(ls._use_desc("기타:세미나"), "기타: 세미나")
        self.assertEqual(ls._use_desc("연구"), "연구")
        with self.assertRaises(security.InputValidationError):
            ls._use_desc("놀기")
        c = lib_fakes.FakeKrsv(form=lib_fakes.ROOM_FORM.replace("var max = \"6\"", "var max = \"4\""))
        five = self.MEMBERS + ["차카타:209944444"]
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", members=five, client=c)
        self.assertIn("최대 4명", " ".join(out["problems"]))
        c = lib_fakes.FakeKrsv(form=lib_fakes.ROOM_FORM.replace("setTime('02:30'", "setTimeX('02:30'"))
        out = ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", minutes=150, members=self.MEMBERS, client=c)
        self.assertIn("사용시간은", " ".join(out["problems"]))

    def test_form_for_another_room_is_not_sent(self):
        c = lib_fakes.FakeKrsv(form=lib_fakes.ROOM_FORM.replace('value="501"', 'value="502"'))
        with self.assertRaises(RuntimeError):
            ls.library_room_book("12103", "G204", date="tomorrow", start="13:00", members=self.MEMBERS, client=c)

    def test_time_list(self):
        self.assertEqual(ls._time_list(""), "")
        self.assertEqual(ls._time_list("2099-03-03 09:00:00,2099-03-03 21:30:00"), "0900,2130")


class LibraryBookingActShapeTest(_LibClock):
    def test_cancel_and_return_bodies(self):
        c = lib_fakes.FakeKrsv()
        out = ls.library_booking_act("cancel", 11, execute=True, client=c)
        self.assertTrue(out["request_verified"])
        self.assertEqual([x for x in c.calls if x[0] == "setCancelBooking"], [("setCancelBooking", {"bseqno": 11}, "APP")])
        out = ls.library_booking_act("return", 12, execute=True, client=c)
        self.assertFalse(out["request_verified"])
        _e, body, kind = [x for x in c.calls if x[0] == "setReturnSeat"][0]
        self.assertEqual(kind, "APP")
        self.assertEqual(list(body.items()), [
            ("b_SeqNo", 12), ("roomNo", ""), ("sectorNo", ""), ("seatNo", ""), ("extendM", ""), ("issueFrom", "10"),
            ("issueDetail", "mobile"), ("searchDate", ""), ("area", ""), ("atreatime", ""), ("USEEXPIRE", ""), ("USESTART", ""),
        ])

    def test_extend_goes_through_the_list_and_extend_pages(self):
        c = lib_fakes.FakeKrsv()
        out = ls.library_booking_act("extend", 12, minutes=90, execute=True, client=c)
        self.assertEqual((out["status"], out["request_verified"], out["new_end"]), ("done", False, "2099-03-02 13:30"))
        self.assertEqual(out["extend_options"], [30, 60, 90, 120])
        pages = [(p, d) for p, d in c.pages if p.startswith("mobile/")]
        self.assertEqual(pages[0], ("mobile/mybooking/list", None))
        self.assertEqual(pages[1][0], "mobile/mybooking/extend")
        self.assertEqual(list(pages[1][1].items()), [
            ("b_SeqNo", "12"), ("roomNo", "172"), ("sectorNo", "17202"), ("seatNo", "1001"), ("extendM", ""), ("issueFrom", "10"),
            ("issueDetail", "mobile"), ("searchDate", ""), ("area", "7A 열람실 2 구역 7001"), ("atreatime", "10:00 ~ 12:00"),
            ("USEEXPIRE", "2099-03-02 12:00:00"), ("USESTART", "2099-03-02 10:00:00"),
        ])
        _e, body, kind = [x for x in c.calls if x[0] == "setExtend"][0]
        self.assertEqual(kind, "APP")
        self.assertEqual(list(body.items()), [("b_SeqNo", "12"), ("roomNo", "172"), ("sectorNo", "17202"), ("extendM", "90"),
                                              ("issueFrom", "10"), ("issueDetail", "mobile"), ("useExpire", "2099-03-02 12:00:00")])

    def test_extend_needs_the_lists_button(self):
        c = lib_fakes.FakeKrsv(my_list=lib_fakes.MY_LIST.replace("extendForm(", "extendNo(").replace(
            "'12', '172', '17202', '1001', '2099-03-02 12:00:00', '2099-03-02 10:00:00'", "12"))
        out = ls.library_booking_act("extend", 12, hours=1, execute=True, client=c)
        self.assertEqual(out["status"], "not_ready")
        self.assertIn("뒤에 예약이 있습니다", " ".join(out["problems"]))
        c = lib_fakes.FakeKrsv(my_list=lib_fakes.MY_LIST.replace("extendForm(", "nothing("))
        out = ls.library_booking_act("extend", 12, hours=1, execute=True, client=c)
        self.assertIn("연장 버튼이 없어", " ".join(out["problems"]))
        self.assertEqual(c.sent("setExtend"), [])

    def test_extend_button_rules(self):
        # Results of the extend page's own load script (run in node) for these inputs: which buttons
        # (03:00 ... 00:30) keep their onclick.
        cases = (
            ("2026-12-12 22:00:00", "2130,2200,2230", "2026-12-18 23:00:00", [False, False, False, False, True, True]),
            ("2099-03-02 12:00:00", "1200,1230,1300,1330", "2099-03-02 23:00:00", [False, False, True, True, True, True]),
            ("2099-03-02 21:30:00", "2130,2200", "2099-03-02 23:00:00", [False, False, False, False, True, True]),
            ("2099-03-02 12:00:00", "", "2099-03-02 23:00:00", [False] * 6),
            ("2099-03-02 12:15:00", "1200,1230,1300", "2099-03-02 23:00:00", [False, False, False, False, True, True]),
        )
        for expire, able, close, want in cases:
            page = lib_fakes._extend_page(expire=expire, able=able, close=close)
            got = [b["clickable"] for b in ls._extend_options(page)["buttons"]]
            self.assertEqual(got, want, (expire, able))

    def test_move_goes_through_the_list_and_move_pages(self):
        c = lib_fakes.FakeKrsv()
        out = ls.library_booking_act("move", 12, seat="7004", execute=True, client=c)
        self.assertEqual((out["status"], out["to_seat"], out["request_verified"]), ("done", "7004", False))
        move_req = [d for p, d in c.pages if p == "mobile/mybooking/move"][0]
        self.assertEqual(list(move_req.items()), [
            ("b_SeqNo", "12"), ("roomNo", ""), ("sectorNo", "17202"), ("seatNo", ""), ("extendM", ""), ("issueFrom", "10"),
            ("issueDetail", "mobile"), ("searchDate", ""), ("area", "7A 열람실 2 구역 7001"), ("atreatime", "10:00 ~ 12:00"),
            ("USEEXPIRE", "2099-03-02 12:00:00"), ("USESTART", "2099-03-02 10:00:00"),
        ])
        _e, body, kind = [x for x in c.calls if x[0] == "setMove"][0]
        self.assertEqual((list(body.items()), kind),
                         ([("bSeqNo", "12"), ("seatNo", "1004"), ("issueFrom", "10"), ("issueDetail", "mobile")], "APP"))
        out = ls.library_booking_act("move", 12, seat="7002", execute=True, client=c)
        self.assertIn("이미 쓰는 중", " ".join(out["problems"]))
        out = ls.library_booking_act("move", 12, seat="7999", client=c)
        self.assertIn("옮길 수 있는 좌석: 7004", " ".join(out["problems"]))

    def test_page_helpers(self):
        self.assertEqual(ls._js_calls("a(1); f('x', \"y\", 3 ,'' ); f(b_SeqNo, z)", "f"), [["x", "y", "3", ""], ["b_SeqNo", "z"]])
        self.assertEqual(ls._area_value("관정관 > 7A 열람실 7001 "), "7A 열람실 7001")
        self.assertEqual(ls._area_value(""), "")
        self.assertEqual(ls._area_value("x"), "")
        self.assertEqual(ls._change_after_time("20:00"), "1930")
        self.assertEqual(ls._change_after_time("20:11"), "2000")
        self.assertEqual(ls._change_after_time("20:31"), "2030")
        self.assertEqual(ls._after_time("03:00", "2099-03-02 22:30:00"), "01:30")


if __name__ == "__main__":
    unittest.main()
