"""Campus spaces (예약하샤), repair reports (시설고장신고) and the venue guide (offline, made-up values)."""

from __future__ import annotations

import base64
import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402
from snu_core import auth, facility as fc, security

NOW = dt.datetime(2099, 3, 2, 10, 0, tzinfo=fc.KST)  # a Monday
PERSNO = "2099-00001"
SELF_NAME = "본인테스트"
SELF_PHONE = "01000000000"
SELF_EMAIL = "nobody@example.invalid"
SF_EMAIL = "nobody@example.org"  # the repair site only takes 2-3 letter endings
DEPT = "가상대학 가상학과"
SPACE = "11X0990BF01B101"
ROOM = {
    "SPACE_CD": SPACE, "BD_NM": "관악 99동[가상관]", "ROOM_NM": "음악연습실", "ROOM_CD": "B101",
    "RESER_BASI_CD": "BASI0000000000000001", "BUSS_BASI_SEQ": "1001", "RM_BREU_CD": "0001",
    "RESER_POSB_YN": "Y", "GRP_RESER_POSB_YN": "Y", "THUMB_URL": "data:image/png;base64,AAAA",
}


# -- a small RSA key made from primes found at test time ----------------------

def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime_from(n: int) -> int:
    while not _is_prime(n):
        n += 1
    return n


P = _prime_from(2**300 + 12345)
Q = _prime_from(2**301 + 67890)
N = P * Q
E = 0x10001
D = pow(E, -1, (P - 1) * (Q - 1))
N_HEX = format(N, "x")


def rsa_decrypt(hex_text: str) -> str:
    m = pow(int(hex_text, 16), D, N)
    k = (N.bit_length() + 7) // 8
    block = m.to_bytes(k, "big")
    assert block[:2] == b"\x00\x02", block[:4]
    sep = block.index(b"\x00", 2)
    assert sep >= 10 and all(b != 0 for b in block[2:sep])
    return block[sep + 1:].decode("utf-8")


def strip_ts(v: str) -> str:
    assert v[-14:].isdigit(), v
    return v[:-14]


# -- fake 예약하샤 ------------------------------------------------------------

MYPAGE = f"""<html><script>
if( '{PERSNO}' != '' ){{ sessionStorage.setItem('storg_persno', '{PERSNO}'); }}
fn_setResvBasiBiztpFg('CM09000002', '400', '458');
</script></html>"""

RESV_PAGE = f"""<html><script>
var RSA = new RSAKey(); RSA.setPublic( '{N_HEX}', '10001' );
$('#APLYT_NM').val( NEW_FLAG? (LANGUAGE_EN_FLAG? 'EN NAME': '{SELF_NAME}'): Dtlmap.APLYT_NM );
$('#POSI_NMS').val( NEW_FLAG? (LANGUAGE_EN_FLAG? 'EN DEPT': '{DEPT}'): Dtlmap.APLYT_BREU_NM );
$('#APLYT_CNTINFO').val( NEW_FLAG? '{SELF_PHONE}': Dtlmap.APLYT_CNTINFO);
$('#APLYT_EMAIL').val( NEW_FLAG? '{SELF_EMAIL}': Dtlmap.APLYT_EMAIL );
$(tr).find('input[name="PERS_NM"]').val( LANGUAGE_EN_FLAG? 'EN NAME': '{SELF_NAME}' );
</script></html>"""

PURPOSES = ("<option value=''>선택</option><option data-up_cd='RV14' value='RV14000004'>동아리활동</option>"
            "<option data-up_cd='RV14' value='RV14000099'>기타</option>")
KNOWN_PEOPLE = {(SELF_NAME, PERSNO), ("동료테스트", "2099-00002")}


def basi(**kw):
    d = {
        "APLY_POSB_YN": "Y", "IMPOSB_YN": "N", "LMT_YN": "N", "POSB_FR_DT": "2099-02-15", "POSB_TO_DT": "2099-03-02",
        "RESER_POSB_MIN_TM": "1", "RESER_POSB_MAX_TM": "3", "DD_LMT_CNT": "5", "MM_LMT_CNT": "5", "RESER_DD_CNT": "0",
        "RESER_MM_CNT": "1", "MIN_ACCEPT_RCNT": "1", "MAX_ACCEPT_RCNT": "30", "MIN_INCAMP_NECE_RCNT": "1",
        "MAX_INCAMP_NECE_RCNT": "30", "RESER_ACCP_ND_YN": "Y", "RESER_EXPS_OCCR_YN": "N", "STTL_MOMENT_FG": "RV07000002",
        "BASE_FEE": "0", "OFCDOC_ATTC_ND_YN": "N", "PERS_INFO_CONSNT_NECE_YN": "Y", "ATTNT_CTNT_CONSNT_NECE_YN": "Y",
        "INUS_CONSNT_NECE_YN": "Y", "RESER_INST_CLSF_CD": "RC04000005", "SPACE_KOR_NMS": "관악 99동[가상관] B101 음악연습실",
        "ACCP_POSB_TM": "09:00 ~ 18:00",
    }
    d.update(kw)
    return d


class FakeSsims:
    def __init__(self, *, basi_map=None, insert_resp=None, my_rows=None, search_rows=None, chk="Y", posb=1):
        self.calls: list[tuple[str, dict]] = []
        self.basi_map = basi_map or basi()
        self.insert_resp = insert_resp or {"result": "success", "chkMap": {"PASS_FLAG": True}, "dtlMap": {"SPACE_RESER_NO": "R0000000001"}}
        self.my_rows = my_rows if my_rows is not None else []
        self.search_rows = search_rows
        self.chk = chk
        self.posb = posb
        self.uploads: list = []

    def page(self, path, data=None):
        self.calls.append((path, dict(data or {})))
        if path == "/resvuser/mypage.do":
            return MYPAGE
        if path == "/resvuser/resv.do":
            return RESV_PAGE
        raise AssertionError(path)

    def json(self, path, data=None):
        data = dict(data or {})
        self.calls.append((path, data))
        if path == "/resvuser/main/getBiztpFgList.do":
            assert data["S_PERS_NO"] == PERSNO
            return {"result": "success", "data": [{"value": "CM09000002", "text": "(학생)재학생-가상학과", "persno": PERSNO,
                                                    "persnms": SELF_NAME, "posibreu": "400", "posidept": "458"}]}
        if path == "/resvuser/main/getGrpNoList.do":
            return {"result": "success", "data": [], "rComboStr": "<option value=''>선택</option><option value='G001' data-posbyn='Y' data-outyn='N'>가상동아리</option>"}
        if path == "/resvuser/posipage/getPosiPageRmList.do":
            assert data["campFg"] == "C010500001"
            return {"data": [dict(ROOM), dict(ROOM, SPACE_CD="11X0990BF01B102", ROOM_CD="B102")]}
        if path == "/space/searchEngine.do":
            assert data["reserUseDt"]
            rows = self.search_rows
            if rows is None:
                rows = [dict(ROOM, RESER_INST_CLSF_NM="연습실", UP_RESER_INST_CLSF_NM="문화시설", ROOM_ACCEPT_RCNT=30,
                             MIN_ACCEPT_RCNT="1", MAX_ACCEPT_RCNT="30", RESER_ACCP_ND_YN="Y", RESER_EXPS_OCCR_YN="N",
                             SPACE_MNGT_FR_TM="09:00", SPACE_MNGT_TO_TM="22:00", POSB_DAY_NM_ARR="월,화,수,목,금",
                             APLYT_NM="다른사람", TOTAL_COUNT=1)]
            return {"data": rows, "chkMap": {"RV032_CNT": 1, "RV032_TIME_CTNT": "시험 기간"} if not rows else None}
        if path == "/resvuser/resv/getReservationUserYn.do":
            return {"resultAddData": "Y"}
        if path == "/resvuser/mypage/getReserList.do":
            return {"data": self.my_rows}
        if path == "/comboMake/getCmCdCombo.do":
            return {"rComboStr": PURPOSES}
        if path == "/resvuser/resv/getReserBasiInfo.do":
            assert data["SPACE_CD"] == SPACE and data["P_com_rv21_use"] == "USE"
            return {"dtlMap": self.basi_map}
        if path == "/resvuser/resv/getReservationUserYnChk.do":
            return {"resultAddData": self.chk, "resultMsg": "예약 제한 사용자입니다."}
        if path == "/resvuser/resv/getReserImPosbDaysList.do":
            return {"data": [{"TODAY_CNT": self.posb}]}
        if path == "/resvuser/resv/getReserNotiPhraseList.do":
            return {"data": [
                {"NOTI_PHRASE_FG": "SY04000008", "EMAIL_PHRASE_CTNT": "<p>개인정보 수집 동의 문구</p><img src='data:image/png;base64,QUFB'>"},
                {"NOTI_PHRASE_FG": "SY04000009", "EMAIL_PHRASE_CTNT": "<div>이용 안내 문구</div>"},
            ]}
        if path == "/resvuser/resv/isExistPers.do":
            ts = None
            plain = {}
            for k in ("CHK_NEW", "PERS_NM", "PERS_NO"):
                v = rsa_decrypt(data[k])
                ts = ts or v[-14:]
                assert v[-14:] == ts
                plain[k] = strip_ts(v)
            assert plain["PERS_NM"] == data["A_PERS_NM"] and plain["PERS_NO"] == data["A_PERS_NO"]
            ok = (plain["PERS_NM"], plain["PERS_NO"]) in KNOWN_PEOPLE
            return {"result": "success", "isExistPers": ok, "encrypStr": f"KEY-{plain['PERS_NO']}" if ok else ""}
        if path == "/resvuser/resv/insert.do":
            return self.insert_resp
        if path == "/resvuser/resv/insertAccp.do":
            for r in self.my_rows:
                if r["SPACE_RESER_NO"] == data["SPACE_RESER_NO"]:
                    r["ACCP_ST_FG"] = "RV16000005"
            return {"result": "success", "dtlMap": {"ACTIVENO": 1}}
        if path == "/resvuser/detail/getRmDtl.do":
            return {"dtlMap": dict(ROOM, RESER_INST_CLSF_NM="연습실", SPACE_MNGT_FR_TM="09:00", SPACE_MNGT_TO_TM="22:00",
                                   POSB_DAY_NM_ARR="월,화,수,목,금", RESER_POSB_MIN_TM="1", HLDY_EXCP_YN="Y",
                                   RESER_SPACE_DESCT="<div>&lt;사용 시간&gt;</div><div>- 평일 9:00~22:00</div><img src='data:image/png;base64,QQ'>")}
        if path == "/resvuser/status/getMngrTmList.do":
            return {"data": [{"MNGR_TMS": "09:00 ~ 18:00"}, {"MNGR_TMS": "09:00 ~ 22:00"}]}
        if path == "/resvuser/status/getAccpTmList.do":
            return {"data": [{"ACCP_TMS": "09:00 ~ 18:00"}]}
        if path == "/resvuser/status/getCalendarMngList.do":
            return {"data": [{"start": "2099-03-04", "title": "가상휴일"}, {"start": "2098-01-01", "title": "지난휴일"}]}
        if path == "/resvuser/status/getCalendarReserBlockList.do":
            return {"data": [{"start": "2099-03-03T09:00:00", "end": "2099-03-03T12:00:00", "ETC_REMK": "점검 문의 010-1111-2222",
                              "PERS_KOR_NM": "관리자테스트"},
                             {"start": "2098-05-01T09:00:00", "end": "2098-05-01T18:00:00", "ETC_REMK": "지난 차단"}]}
        if path == "/resvuser/status/getCalendarLtList.do":
            return {"data": [{"start": "2099-03-02T13:00:00", "end": "2099-03-02T15:00:00", "SBJT_NM": "가상과목", "RESP_PROF_NM": "교수테스트"}]}
        if path == "/resvuser/status/getCalendarReserList.do":
            assert data.get("YET_YN") == "Y"
            return {"data": [
                {"start": "2099-03-02T19:00:00", "end": "2099-03-02T21:00:00", "ACCP_ST_FG": "RV16000002",
                 "APLYT_NM": "타인테스트", "APLYT_CNTINFO": "01099998888", "APLYT_EMAIL": "other@example.invalid",
                 "SPACE_RESER_TTL": "남의 예약 제목"},
                {"start": "2099-03-02T10:00:00", "end": "2099-03-02T11:00:00", "ACCP_ST_FG": "RV16000005"},
            ]}
        if path == "/resvuser/emptyroom/getMainList.do":
            assert data["ALL_EMPTY_ROOM_CHECK"] == "Y"
            return {"data": [
                {"BD_NM": "관악 99동[가상관]", "ROOM_NM": "강의실", "ROOM_CD": "101", "RESER_INST_CLSF_NM": "강의실",
                 "ROOM_ACCEPT_RCNT": 80, "SPACE_MNGT_TMS": "[평일] 09:00~18:00", "THUMB_URL": "data:...", "TOTAL_COUNT": 2},
                {"BD_NM": "관악 98동[예시관]", "ROOM_NM": "세미나실", "ROOM_CD": "201", "RESER_INST_CLSF_NM": "세미나실",
                 "ROOM_ACCEPT_RCNT": 12, "TOTAL_COUNT": 2},
            ]}
        raise AssertionError(path)

    def upload(self, path, fields, files, *, tail=None, want="text", referer=""):
        self.uploads.append((path, fields, files, tail))
        return "OK"

    def paths(self):
        return [c[0] for c in self.calls]


def no_private(test: unittest.TestCase, out) -> None:
    text = json.dumps(out, ensure_ascii=False)
    for secret in (PERSNO, SELF_NAME, SELF_PHONE, SELF_EMAIL, SF_EMAIL, DEPT, "타인테스트", "01099998888", "other@example.invalid",
                   "교수테스트", "관리자테스트", "010-1111-2222", "남의 예약", "data:image"):
        test.assertNotIn(secret, text)


def book_args(**kw):
    a = dict(room=SPACE, date="2099-03-03", start="19:00", end="21:00", purpose="RV14000004", title="합주 연습", content="동아리 합주 연습")
    a.update(kw)
    return a


class RsaAndParsing(unittest.TestCase):
    def test_rsa_round_trip_matches_jsbn_padding(self):
        h = fc.rsa_encrypt_hex("Y20990302100000", N_HEX, "10001")
        self.assertEqual(len(h) % 2, 0)
        self.assertEqual(rsa_decrypt(h), "Y20990302100000")
        self.assertEqual(rsa_decrypt(fc.rsa_encrypt_hex("동료테스트", N_HEX)), "동료테스트")
        with self.assertRaises(security.InputValidationError):
            fc.rsa_encrypt_hex("x" * 200, N_HEX)

    def test_options_and_dates(self):
        opts = fc._options(PURPOSES)
        self.assertEqual([o["value"] for o in opts], ["RV14000004", "RV14000099"])
        self.assertEqual(opts[0]["label"], "동아리활동")
        with mock.patch.object(fc, "_now", return_value=NOW):
            self.assertEqual(fc._parse_date("tomorrow"), dt.date(2099, 3, 3))
        self.assertEqual(fc._parse_date("20990310"), dt.date(2099, 3, 10))
        self.assertEqual(fc._parse_time("9"), ("09", "00"))
        self.assertEqual(fc._parse_time("19:30"), ("19", "30"))
        for bad in ("25:00", "aa", "12:75"):
            with self.assertRaises(security.InputValidationError):
                fc._parse_time(bad)

    def test_scrub_and_html_text(self):
        self.assertNotIn("010-1234-5678", fc._scrub("연락 010-1234-5678 a@b.co"))
        self.assertNotIn("a@b.co", fc._scrub("a@b.co"))
        self.assertEqual(fc._html_text("<div>a&nbsp;b</div><img src='data:image/png;base64,AAA'><p>c</p>"), "a b\nc")

    def test_auto_form_and_login_markers(self):
        self.assertTrue(fc._logged_in_html(fc.SSIMS, "if( 'X' != '' )"))
        self.assertFalse(fc._logged_in_html(fc.SSIMS, "if( '' != '' )"))
        self.assertTrue(fc._looks_logged_out(fc.SFIMS, 'const _USER_ID = "";'))
        self.assertFalse(fc._looks_logged_out(fc.SFIMS, 'const _USER_ID = "u1";'))


class _Resp(io.BytesIO):
    def __init__(self, url, body):
        super().__init__(body)
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class SiteClientTests(unittest.TestCase):
    def setUp(self):
        # a data folder of its own: nothing here reads or writes the student's real one
        self._data = tempfile.TemporaryDirectory()
        self.addCleanup(self._data.cleanup)
        env = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._data.name})
        env.start()
        self.addCleanup(env.stop)

    def _client(self, answers):
        state = {"est": 0}

        def establish():
            state["est"] += 1
            return [{"domain": "ssims.snu.ac.kr", "name": "JSESSIONID", "value": f"v{state['est']}", "path": "/"}]

        class Opener:
            def open(self, req, timeout=0):
                return answers.pop(0)

        c = fc.SiteClient(fc.SSIMS, establish=establish, opener_factory=lambda cookies: Opener())
        return c, state

    def test_json_ok_and_bom(self):
        c, _ = self._client([_Resp("https://ssims.snu.ac.kr/x.do", '﻿{"result":"success","data":[]}'.encode())])
        with mock.patch.object(fc.paths, "read_private_json", return_value=None), mock.patch.object(fc.paths, "write_private_json"), \
                mock.patch.object(fc.sso, "fingerprint", return_value="fp"):
            self.assertEqual(c.json("/x.do"), {"result": "success", "data": []})

    def test_waf_page_is_site_error(self):
        c, _ = self._client([_Resp("https://snucert.snu.ac.kr/waf/error.html", b"Server Error Occurred!!")])
        with mock.patch.object(fc.paths, "read_private_json", return_value=None), mock.patch.object(fc.paths, "write_private_json"), \
                mock.patch.object(fc.sso, "fingerprint", return_value="fp"):
            with self.assertRaises(fc.SiteError):
                c.json("/x.do")

    def test_expired_session_reopens_once_then_asks_login(self):
        sso = lambda: _Resp("https://ssims.snu.ac.kr/SSOService.do", b"<form name='frmSSO'></form>")  # noqa: E731
        c, state = self._client([sso(), sso()])
        with mock.patch.object(fc.paths, "read_private_json", return_value=None), mock.patch.object(fc.paths, "write_private_json"), \
                mock.patch.object(fc.sso, "fingerprint", return_value="fp"), _sso_fakes.signed_out():
            with self.assertRaises(auth.AuthRequiredError):
                c.json("/x.do")
        self.assertEqual(state["est"], 2)

    def test_multipart_order(self):
        body, ctype = fc._multipart({"a": "1"}, [("f", "x.png", b"PNG", "image/png")], {"z": "9"})
        self.assertIn("multipart/form-data; boundary=", ctype)
        self.assertLess(body.index(b'name="a"'), body.index(b'name="f"'))
        self.assertLess(body.index(b'name="f"'), body.index(b'name="z"'))


class MissingIdentityTests(unittest.TestCase):
    """A page without the student's number is a new login only when it is the signed-out page."""

    def _ssims(self, page):
        fake = FakeSsims()
        fake.page = lambda path, data=None: page
        return fc.Ssims(fake)

    def test_signed_out_page_asks_for_login(self):
        with _sso_fakes.signed_out(), self.assertRaises(fc.auth.AuthRequiredError):
            self._ssims("<script>if( '' != '' ){ go(); }</script>").identity()

    def test_unreadable_page_is_a_site_change_not_a_login(self):
        with self.assertRaises(fc.SiteError) as cm:
            self._ssims("<html><body>새 화면</body></html>").identity()
        self.assertNotIsInstance(cm.exception, fc.auth.AuthRequiredError)


@mock.patch.object(fc, "_now", return_value=NOW)
class SsimsReads(unittest.TestCase):
    def test_status_hides_number(self, _now):
        out = fc.facility_status(client=fc.Ssims(FakeSsims()))
        self.assertTrue(out["can_book"])
        self.assertEqual(out["booking_as"], "(학생)재학생-가상학과")
        self.assertEqual(out["groups"][0]["name"], "가상동아리")
        self.assertTrue(out["groups"][0]["can_book_as_group"])
        no_private(self, out)

    def test_rooms_with_date_whitelist(self, _now):
        fake = FakeSsims()
        out = fc.facility_rooms(client=fc.Ssims(fake), date="2099-03-03", start="14:00", end="16:00", people=4)
        self.assertEqual(out["count"], 1)
        r = out["rooms"][0]
        self.assertEqual(r["type"], "문화시설 > 연습실")
        self.assertTrue(r["approval_needed"])
        self.assertFalse(r["paid"])
        self.assertNotIn("THUMB_URL", json.dumps(out))
        no_private(self, out)
        search = [d for p, d in fake.calls if p == "/space/searchEngine.do"][0]
        self.assertEqual((search["S_SPACE_RESER_FR_TM"], search["S_SPACE_RESER_TO_TM"], search["S_ACCEPT_RCNT"]), ("1400", "1600", "4"))

    def test_rooms_empty_explains(self, _now):
        out = fc.facility_rooms(client=fc.Ssims(FakeSsims(search_rows=[])), date="2099-03-07")
        self.assertEqual(out["count"], 0)
        self.assertTrue(any("시험 기간" in w for w in out["why_empty"]))
        self.assertTrue(any("주말" in w for w in out["why_empty"]))

    def test_rooms_without_date_merges_details(self, _now):
        out = fc.facility_rooms(client=fc.Ssims(FakeSsims()), query="b101")
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["rooms"][0]["capacity"], 30)
        self.assertEqual(out["details_from"], ["2099-03-03", "2099-03-04"])

    def test_room_detail_keeps_only_times(self, _now):
        out = fc.facility_room_detail(client=fc.Ssims(FakeSsims()), room=SPACE, date="2099-03-02", days=3)
        no_private(self, out)
        self.assertEqual(out["bookings"], [{"date": "2099-03-02", "time": "19:00-21:00", "status": "승인(확정)"}])
        self.assertEqual(out["classes"], [{"date": "2099-03-02", "time": "13:00-15:00", "class": "가상과목"}])
        self.assertEqual(len(out["blocked"]), 1)
        self.assertIn("[전화번호 생략]", out["blocked"][0]["reason"])
        self.assertEqual(out["holidays"], [{"date": "2099-03-04", "name": "가상휴일"}])
        free = {d["date"]: d["free"] for d in out["free_slots"]}
        self.assertEqual(free["2099-03-02"], ["09:00-13:00", "15:00-19:00", "21:00-22:00"])
        self.assertEqual(free["2099-03-03"], ["12:00-22:00"])
        self.assertNotIn("2099-03-04", free)
        self.assertIn("사용 시간", out["rules_text"])
        self.assertEqual(out["booking_rules"]["consents"], ["privacy", "usage_guide", "rules_pledge"])

    def test_my_reservations_cancel_rules(self, _now):
        rows = [
            {"SPACE_RESER_NO": "R0001", "SPACE_CD": SPACE, "ACCP_ST_FG": "RV16000001", "GV_ST_FG": "RV15000004", "POSB_CNCL_YN": "Y",
             "SPACE_KOR_NMS": "관악 99동 B101", "SPACE_RESER_USE_DT": "2099-03-03", "RESER_DTTMS": "19:00~21:00", "APLYT_NM": SELF_NAME},
            {"SPACE_RESER_NO": "R0002", "SPACE_CD": "11B0670FL01101", "RESER_INST_CLSF_CD": "RC04000004", "ACCP_ST_FG": "RV16000002",
             "GV_ST_FG": "RV15000004", "POSB_CNCL_YN": "Y"},
            {"SPACE_RESER_NO": "R0003", "SPACE_CD": SPACE, "ACCP_ST_FG": "RV16000002", "GV_ST_FG": "RV15000002", "POSB_CNCL_YN": "Y"},
        ]
        out = fc.facility_my_reservations(client=fc.Ssims(FakeSsims(my_rows=rows)))
        no_private(self, out)
        by = {r["reservation_no"]: r for r in out["reservations"]}
        self.assertTrue(by["R0001"]["can_cancel"])
        self.assertFalse(by["R0002"]["can_cancel"])
        self.assertIn("student@snu.ac.kr", by["R0002"]["cancel_note"])
        self.assertIn("결제", by["R0003"]["cancel_note"])

    def test_empty_classrooms(self, _now):
        out = fc.facility_empty_classrooms(client=fc.Ssims(FakeSsims()), date="2099-03-03", start="14:00", end="15:00", min_capacity=50)
        self.assertEqual([r["room_no"] for r in out["rooms"]], ["101"])
        self.assertEqual(out["total_empty"], 2)
        self.assertNotIn("THUMB_URL", json.dumps(out))

    def test_purposes(self, _now):
        out = fc.facility_purposes(client=fc.Ssims(FakeSsims()))
        self.assertEqual(out["purposes"][0], {"code": "RV14000004", "label": "동아리활동"})


@mock.patch.object(fc, "_now", return_value=NOW)
class SsimsBooking(unittest.TestCase):
    def test_preview_sends_nothing_and_lists_statements(self, _now):
        fake = FakeSsims()
        out = fc.facility_book(client=fc.Ssims(fake), **book_args(companions=[{"name": "동료테스트", "student_no": "209900002"}]))
        self.assertEqual(out["status"], "preview")
        self.assertFalse(out["executed"])
        self.assertNotIn("/resvuser/resv/insert.do", fake.paths())
        self.assertEqual([c["id"] for c in out["needs_confirmation"]], ["privacy", "usage_guide", "rules_pledge"])
        self.assertIn("개인정보 수집 동의 문구", out["needs_confirmation"][0]["text"])
        self.assertEqual(out["summary"]["campus_people"], 2)
        self.assertIn("승인", out["after"])
        no_private(self, out)
        self.assertNotIn("209900002", json.dumps(out))

    def test_needs_input(self, _now):
        out = fc.facility_book(client=fc.Ssims(FakeSsims()), **book_args(purpose="", title=""))
        self.assertEqual(out["status"], "needs_input")
        self.assertTrue(any(m.startswith("purpose") for m in out["missing"]))
        self.assertTrue(any(m.startswith("title") for m in out["missing"]))

    def test_blockers(self, _now):
        out = fc.facility_book(client=fc.Ssims(FakeSsims()), **book_args(start="09:00", end="14:00"))
        self.assertEqual(out["status"], "blocked")
        self.assertTrue(any("최대 3시간" in b for b in out["blockers"]))
        out = fc.facility_book(client=fc.Ssims(FakeSsims()), **book_args(companions=[{"name": "모르는사람", "student_no": "2099-09999"}]))
        self.assertEqual(out["status"], "blocked")
        self.assertIn("2099******", json.dumps(out, ensure_ascii=False))
        out = fc.facility_book(client=fc.Ssims(FakeSsims(chk="N")), **book_args())
        self.assertIn("예약 제한 사용자입니다.", " ".join(out["blockers"]))
        out = fc.facility_book(client=fc.Ssims(FakeSsims(posb=0)), **book_args())
        self.assertEqual(out["status"], "blocked")

    def test_execute_needs_confirmations(self, _now):
        fake = FakeSsims()
        out = fc.facility_book(client=fc.Ssims(fake), execute=True, confirmations=["privacy"], **book_args())
        self.assertEqual(out["status"], "needs_confirmation")
        self.assertEqual(out["missing_confirmations"], ["usage_guide", "rules_pledge"])
        self.assertNotIn("/resvuser/resv/insert.do", fake.paths())

    def test_execute_sends_booking(self, _now):
        fake = FakeSsims()
        out = fc.facility_book(
            client=fc.Ssims(fake), execute=True, confirmations=["privacy", "usage_guide", "rules_pledge"],
            attachments=[{"name": "a" * 40 + ".pdf", "content_base64": base64.b64encode(b"%PDF-1").decode()}],
            **book_args(companions=[{"name": "동료테스트", "student_no": "2099-00002"}], outside_people=1),
        )
        self.assertEqual(out["status"], "done")
        self.assertEqual(out["reservation_no"], "R0000000001")
        no_private(self, out)
        sent = [d for p, d in fake.calls if p == "/resvuser/resv/insert.do"][0]
        self.assertEqual(strip_ts(rsa_decrypt(sent["DRWUPR_PERS_NO"])), PERSNO)
        self.assertEqual(json.loads(sent["USER_GRID"]), [
            {"CHK_NEW": "Y", "PERS_NM": SELF_NAME, "PERS_NO": PERSNO}, {"CHK_NEW": "Y", "PERS_NM": "동료테스트", "PERS_NO": "2099-00002"}])
        self.assertEqual(json.loads(sent["USERKEY_LIST"]), [f"KEY-{PERSNO}", "KEY-2099-00002"])
        self.assertEqual((sent["PERS_INFO_UTILIZ_CONSNT_YN"], sent["INUS_CONSNT_YN"], sent["ATTNT_CTNT_CONSNT_YN"], sent["AMT_AGREE_YN"]), ("Y", "Y", "Y", "N"))
        self.assertEqual((sent["ACCP_ST_FG"], sent["GV_ST_FG"], sent["SUBST_DRWUP_YN"], sent["USE_INSD_RCNT"]), ("RV16000001", "RV15000004", "N", "2"))
        self.assertEqual((sent["SPACE_RESER_USE_DT"], sent["SPACE_RESER_FR_TM"], sent["SPACE_RESER_TO_TM"]), ("20990303", "1900", "2100"))
        self.assertEqual((sent["APLYT_CNTINFO"], sent["APLYT_EMAIL"], sent["RESER_APLY_TYPE_CD"]), (SELF_PHONE, SELF_EMAIL, "RV14000004"))
        path, fields, files, tail = fake.uploads[0]
        self.assertEqual(path, "/attachFile/fileUpload.do")
        self.assertEqual(tail, {"space_file_grp_no": "R0000000001", "space_file_fg": "CM06000003"})
        self.assertLessEqual(len(files[0][1]), 36)

    def test_execute_refused_reasons(self, _now):
        fake = FakeSsims(insert_resp={"result": "success", "chkMap": {"PASS_FLAG": False, "A6_1": 1}, "dtlMap": {}})
        out = fc.facility_book(client=fc.Ssims(fake), execute=True, confirmations="privacy,usage_guide,rules_pledge", **book_args())
        self.assertEqual(out["status"], "refused")
        self.assertTrue(any("이미 다른 예약" in r for r in out["reasons"]))

    def test_paid_room_needs_fee_statement_and_never_pays(self, _now):
        fake = FakeSsims(basi_map=basi(RESER_EXPS_OCCR_YN="Y", BASE_FEE="10000", STTL_MOMENT_FG="RV07000001", RESER_ACCP_ND_YN="N"))
        out = fc.facility_book(client=fc.Ssims(fake), **book_args())
        self.assertIn("fee", [c["id"] for c in out["needs_confirmation"]])
        self.assertTrue(any("결제는 이 도구가 하지 않아" in w for w in out["warnings"]))
        self.assertIn("자동 승인", out["after"])
        out = fc.facility_book(client=fc.Ssims(fake), execute=True, confirmations=["privacy", "usage_guide", "rules_pledge", "fee"], **book_args())
        sent = [d for p, d in fake.calls if p == "/resvuser/resv/insert.do"][0]
        self.assertEqual((sent["AMT_AGREE_YN"], sent["GV_ST_FG"], sent["ACCP_ST_FG"], sent["STTL_AMT"]), ("Y", "RV15000003", "RV16000002", "0"))
        self.assertFalse(any("toss" in p.lower() for p in fake.paths()))

    def test_cancel(self, _now):
        rows = [{"SPACE_RESER_NO": "R0001", "SPACE_CD": SPACE, "ACCP_ST_FG": "RV16000001", "GV_ST_FG": "RV15000004", "POSB_CNCL_YN": "Y"},
                {"SPACE_RESER_NO": "R0002", "SPACE_CD": SPACE, "ACCP_ST_FG": "RV16000001", "GV_ST_FG": "RV15000004", "POSB_CNCL_YN": "N"}]
        fake = FakeSsims(my_rows=rows)
        out = fc.facility_cancel(client=fc.Ssims(fake), reservation_no="R0001")
        self.assertEqual(out["status"], "preview")
        self.assertNotIn("/resvuser/resv/insertAccp.do", fake.paths())
        out = fc.facility_cancel(client=fc.Ssims(fake), reservation_no="R0001", execute=True)
        self.assertEqual(out["status"], "done")
        sent = [d for p, d in fake.calls if p == "/resvuser/resv/insertAccp.do"][0]
        self.assertEqual((sent["ACCP_ST_FG"], sent["GV_ST_FG"]), ("RV16000005", "RV15000004"))
        out = fc.facility_cancel(client=fc.Ssims(fake), reservation_no="R0002", execute=True)
        self.assertEqual(out["status"], "blocked")
        with self.assertRaises(security.InputValidationError):
            fc.facility_cancel(client=fc.Ssims(fake), reservation_no="NOPE1")


# -- fake 시설고장신고 ----------------------------------------------------------

SF_WRITE = f"""<html><script>const _USER_ID = "fakeuser";</script>
<form id="form_voc" name="form_voc" >
<input type="hidden" name="COMP_CD"  id="COMP_CD" value="100">
<input type="hidden" name="TRUST_PORTAL_ID"  id="TRUST_PORTAL_ID" value="fakeuser">
<input type="text" id="TRUST_PSN_NM" name="TRUST_PSN_NM" class="form-control" value='{SELF_NAME}'>
<input type="text" id="tel_no1" name="tel_no1" value="010">
<input type="text" id="tel_no2" name="tel_no2" value="00000000">
<input type="text" id="TRUST_PSN_EMAIL" name="TRUST_PSN_EMAIL" value='{SF_EMAIL}'>
<input class="form-check-input" type="checkbox" id="chk_piagree_yn"> <label>[필수] 개인정보 수집 및 이용 동의</label>
<div>성명, 학번, 연락처 수집 (가상 문구)</div>
<label for="TRUST_CTNT">신고 내용</label><textarea id="TRUST_CTNT" name="TRUST_CTNT"></textarea></form></html>"""

SF_LIST_EMPTY = """<script>const _USER_ID = "fakeuser";</script><div class="voc-list mb-4"><div class="card space"><div class="card-body">
<div class="text-center">시설고장신고 데이터가 없습니다.</div></div></div></div><!-- //content -->"""

SF_LIST = """<script>const _USER_ID = "fakeuser";</script><div class="voc-list mb-4">
<div class="card mb-2"><div class="card-body"><div>접수번호 : 77</div><div>위치 : 관악 99동 1층</div>
<div>신청인 : 본인테스트</div><div>내용 : 문이 안 닫혀요 010-2222-3333</div>
<button class="voc-cancel" target-seq="77">취소</button></div></div>
<div class="card mb-2"><div class="card-body"><div>접수번호 : 78</div><div>상태 : 처리완료</div></div></div>
</div><!-- //content -->"""


class FakeSfims:
    def __init__(self, listing=SF_LIST):
        self.listing = listing
        self.calls: list = []

    def page(self, path, data=None):
        self.calls.append((path, data))
        return SF_WRITE if path == "/voc/voc_write.jsp" else self.listing

    def text(self, path, data=None, referer=""):
        self.calls.append((path, dict(data or {})))
        if path == "/voc/voc_input.jsp":
            return "OK"
        div = data["job_div"]
        if div == "camp":
            return '[{"CODE":"11","LABEL":"관악"}]\r\n'
        if div == "fld":
            return '[{"CODE":"01","LABEL":"건축"}]'
        if div == "dong":
            return '[{"DONG_CD":"99","DONG_NM":"관악 99동[가상관]"}]˛[{"DONG_CD":"98","DONG_NM":"관악 98동[예시관]"}]'
        if div == "flr":
            return '[{"FLR_CD":"FL01","FLR_NM":"지상1층"}]'
        if div == "room":
            return '[{"ROOM_CD":"101","ROOM_NM":"(101)화장실"}]'
        if div == "delUserVoc":
            return "OK"
        raise AssertionError(div)

    def upload(self, path, fields, files, *, tail=None, want="text", referer=""):
        self.calls.append((path, fields, [f[1] for f in files], tail))
        return "FILE123\r\n"


@mock.patch.object(fc, "_now", return_value=NOW)
class SfimsTests(unittest.TestCase):
    def test_voc_json_split(self, _now):
        self.assertEqual(len(fc._voc_json('[{"a":1}]˛[{"a":2}]')), 2)
        self.assertEqual(fc._voc_json("[]"), [])

    def test_options(self, _now):
        out = fc.facility_repair_options(client=fc.Sfims(FakeSfims()), campus="관악", building="99", floor="FL01")
        self.assertEqual(out["campus"], "11")
        self.assertEqual(out["floors"][0]["code"], "FL01")
        self.assertEqual(out["rooms"][0]["name"], "(101)화장실")
        out = fc.facility_repair_options(client=fc.Sfims(FakeSfims()), campus="11", query="예시")
        self.assertEqual([b["code"] for b in out["buildings"]], ["98"])

    def test_reports_parse_and_scrub(self, _now):
        out = fc.facility_repair_reports(client=fc.Sfims(FakeSfims()))
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["reports"][0]["report_id"], "77")
        self.assertTrue(out["reports"][0]["can_cancel"])
        self.assertFalse(out["reports"][1]["can_cancel"])
        self.assertEqual(out["reports"][1]["report_id"], "78")
        self.assertEqual(out["reports"][0]["details"][0], "접수번호 : 77")
        no_private(self, out)
        self.assertNotIn("010-2222-3333", json.dumps(out, ensure_ascii=False))
        self.assertEqual(fc.facility_repair_reports(client=fc.Sfims(FakeSfims(SF_LIST_EMPTY)))["count"], 0)

    def test_submit_preview_and_execute(self, _now):
        fake = FakeSfims()
        args = dict(campus="11", building="99", floor="FL01", room="101", category="01", content="세면대(물) 안 나옴 <b>",
                    visit_date="2099-03-03", visit_time="10:00")
        out = fc.facility_repair_submit(client=fc.Sfims(fake), **args)
        self.assertEqual(out["status"], "preview")
        self.assertEqual(out["summary"]["content"], "세면대물 안 나옴 b")
        self.assertIn("가상 문구", out["needs_confirmation"][0]["text"])
        no_private(self, out)
        self.assertFalse(any(c[0] == "/voc/voc_input.jsp" for c in fake.calls))
        out = fc.facility_repair_submit(client=fc.Sfims(fake), execute=True, **args)
        self.assertEqual(out["status"], "needs_confirmation")
        photo = {"name": "leak.png", "content_base64": base64.b64encode(b"\x89PNG....").decode()}
        out = fc.facility_repair_submit(client=fc.Sfims(fake), execute=True, confirmations=["privacy"], photos=[photo], **args)
        self.assertEqual(out["status"], "done")
        up = [c for c in fake.calls if c[0] == "/file/upload2.do"][0]
        self.assertEqual(up[1], {"subdir": "DS", "fileid": ""})
        sent = [c[1] for c in fake.calls if c[0] == "/voc/voc_input.jsp"][0]
        self.assertEqual(list(sent)[:3], ["COMP_CD", "TRUST_PORTAL_ID", "DONG_CD"])
        self.assertEqual((sent["DONG_CD"], sent["FLR_CD"], sent["ROOM_CD"], sent["FLD_CD"]), ("99", "FL01", "101", "01"))
        self.assertEqual((sent["RESER_DT"], sent["RESER_TM"], sent["PI_AGREE_YN"], sent["IO_AGREE_YN"]), ("2099-03-03", "1000", "Y", "N"))
        self.assertEqual((sent["FILE_ID_USER"], sent["tel_no1"], sent["tel_no2"], sent["TRUST_PSN_NM"]), ("FILE123", "010", "00000000", SELF_NAME))

    def test_submit_checks(self, _now):
        fake = FakeSfims()
        out = fc.facility_repair_submit(client=fc.Sfims(fake), building="99", content="x", visit_date="2099-03-01", visit_time="10:00")
        self.assertEqual(out["status"], "blocked")
        with self.assertRaises(security.InputValidationError):
            fc.facility_repair_submit(client=fc.Sfims(fake), building="12345", content="x")
        with self.assertRaises(security.InputValidationError):
            fc.facility_repair_submit(client=fc.Sfims(fake), building="99", content="x",
                                      photos=[{"name": "a.txt", "content_base64": base64.b64encode(b"hi").decode()}])

    def test_cancel(self, _now):
        fake = FakeSfims()
        self.assertEqual(fc.facility_repair_cancel(client=fc.Sfims(fake), report_id="77")["status"], "preview")
        self.assertFalse(any(isinstance(c[1], dict) and c[1].get("job_div") == "delUserVoc" for c in fake.calls))
        out = fc.facility_repair_cancel(client=fc.Sfims(fake), report_id="77", execute=True)
        self.assertEqual(out["status"], "done")
        sent = [c[1] for c in fake.calls if isinstance(c[1], dict) and c[1].get("job_div") == "delUserVoc"][0]
        self.assertEqual((sent["recv_seq"], sent["user_id"]), ("77", "fakeuser"))
        self.assertEqual(fc.facility_repair_cancel(client=fc.Sfims(fake), report_id="78")["status"], "blocked")


STUDENT_PAGE = """<h3 class="elementor-heading-title elementor-size-default">[학생지원과] NH농협두레문예관(67동) 연습실(이하 두레 연습실)</h3>
<a href="https://ssims.snu.ac.kr/index.do;jsessionid=ABC">예약하샤 바로가기</a><p>가상 안내 문구</p>
<a href="https://evil.example/phish">다른 곳</a>
<h3 class="elementor-heading-title elementor-size-default">[총동아리연합회] 학생회관(63동) 및 풍산마당 2층 연습실</h3><p>동연 문의</p>
<footer>개인정보처리방침</footer>"""
CULTURE_PAGE = """<div>파워플랜트 설명 <a href="https://docs.google.com/forms/d/e/FAKEFORM1/viewform">대관신청</a></div>
<div>풍산마당 설명 <a href="https://docs.google.com/forms/d/e/FAKEFORM2/viewform">대관신청</a></div>"""


class VenueTests(unittest.TestCase):
    def test_live_merge_and_link_whitelist(self):
        def fetch(url):
            if "culture.snu.ac.kr" in url:
                return CULTURE_PAGE
            if "%ec%97%b0%ec%8a%b5%ec%8b%a4" in url:
                return STUDENT_PAGE
            raise OSError("offline")
        out = fc.facility_venues(fetch=fetch)
        by = {v["id"]: v for v in out["venues"]}
        self.assertTrue(out["live"])
        self.assertEqual(by["dure_practice"]["links"], [{"label": "예약하샤 바로가기", "url": "https://ssims.snu.ac.kr/index.do"}])
        self.assertIn("가상 안내 문구", by["dure_practice"]["official_text"])
        self.assertEqual(by["powerplant"]["links"][0]["url"], "https://docs.google.com/forms/d/e/FAKEFORM1/viewform")
        self.assertEqual(by["pungsan"]["links"][0]["url"], "https://docs.google.com/forms/d/e/FAKEFORM2/viewform")
        self.assertEqual(by["munhwagwan"]["closed_until"], "2028")
        self.assertNotIn("evil.example", json.dumps(out))
        self.assertTrue(out["problems"])

    def test_offline_guide_and_filter(self):
        out = fc.facility_venues(venue="pungsan", live=False)
        self.assertEqual([v["id"] for v in out["venues"]], ["pungsan"])
        self.assertIn("student_union", [v["id"] for v in fc.facility_venues(venue="풍산", live=False)["venues"]])
        self.assertIn("culture.snu@snu.ac.kr", json.dumps(out, ensure_ascii=False))
        with self.assertRaises(security.InputValidationError):
            fc.facility_venues(venue="없는곳", live=False)


if __name__ == "__main__":
    unittest.main()
