"""관악학생생활관 (snu_core.dorm): public parsers, personal reads and acts (offline, made-up values)."""

from __future__ import annotations

import json
import unittest
from unittest import mock

from snu_core import dorm, security

FAKE_STUNO = "2099-10000"
FAKE_ID = "fakeuser"
FAKE_PHONE = "010-1111-2222"
FAKE_ACCOUNT = "999-888-777666"
NEW_ACCOUNT = "111-222-333444"
FAKE_HOLDER = "가예금"
FAKE_EMAIL = "nobody@example.invalid"
FAKE_PARENT = "가부모"
FAKE_MATE = "2099-12345"

CODES = {
    "A0614": [("A061400001", "가상은행"), ("A061400002", "나상은행")],
    "A0199": [("A019900001", "A형"), ("A019900002", "B형")],
    "A0169": [("A016900003", "부"), ("A016900004", "모")],
    "U0710": [("U071000013", "1구간")],
    "C0170": [("C017000002", "지체장애")],
    "C0192": [("C019200001", "중증")],
    "F0109": [("F010900001", "관악사"), ("F010900006", "LnL")],
    "F0151": [("F015100009", "종강", "F015000004")],
}


def _code_rows(groups: str) -> list[dict]:
    out = []
    for g in groups.split("|"):
        for item in CODES.get(g, []):
            code, name = item[0], item[1]
            out.append({"grpCd": g, "cmmnCd": code, "korNm": name, "usrDef1": item[2] if len(item) > 2 else ""})
    return out


class FakeDorm:
    """Routes SHINE dormitory calls by action name and records them."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.now = "202612150900"
        self.apply_open = True
        self.saved_app: dict | None = None
        self.std = "F010100001"
        self.foreigner = "N"
        self.guardians_saved: list[dict] = []
        self.addr_bad = False
        self.gpa_bad = False
        self.join_rows = [{"dormFg": "F010900001", "dormFgNm": "관악사", "schyy": "2099"}]
        self.join_st = "F010200001"
        self.d400: dict | None = None
        self.checkout_window = {"schyy": "2099", "shtmFg": "U000200002", "detaShtmFg": "U000300001", "choicePosbLeavdormDt": "20261231",
                                "recvFrDttm": "2026-09-01 00:00:00", "recvToDttm": "2026-12-27 00:00:00"}
        self.temp_window: dict | None = {"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300002", "choicePosbLeavdormDt": "20261231"}
        self.abandon_window: dict | None = {"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}
        self.late_term = False
        self.certify_ok = True
        self.room_row: dict | None = {"dormAplyStFg": "F010300004", "dormPassChk": "N", "roomYn": "Y", "singleRoomYn": "N",
                                      "dormJoinStdFg": "F010100001", "roomFixTrmnYn": "N", "rmmateStunoYn": "N",
                                      "femaleDvrsDongYn": "N", "sleepTmMnightBfYn": "N", "dormJoinPsnNo": FAKE_STUNO,
                                      "roomInfo": "919동 101호"}
        self.mate_ok = True
        self.saves: list[tuple[str, dict]] = []

    def names(self) -> list[str]:
        return [p.rsplit("/", 1)[1].replace(".action", "") for p, _ in self.calls]

    def call(self, path: str, body: dict, pgm: str, **kw) -> dict:  # noqa: C901 - a router
        self.calls.append((path, json.loads(json.dumps(body))))
        n = path.rsplit("/", 1)[1].replace(".action", "")
        snu = body.get("SNU") if isinstance(body.get("SNU"), dict) else {}
        if n == "findWebUserInfo":
            return {"USER_INFO": [{"loginUserNo": FAKE_STUNO, "loginUserId": FAKE_STUNO, "userFg": "C020100008", "userNm": "가학생"}]}
        if n == "findWebUserAuthInfo":
            return {"X": [{"userNo": FAKE_STUNO, "genFg": "C010600001"}]}
        if n == "findWebNofltComMultiCd":
            return {"WebCommCd": _code_rows(snu["grpCdList"])}
        if n == "findDbNowTime":
            return {"GRD_DORM400": [{"nowTime": self.now}]}
        if n == "findGwsaYear":
            return {"YEAR": [{"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}]}
        if n == "findGwsaLivinAplyCheck7":
            return {"CHECK": {"cnt": 0}}
        if n == "findGwsaLivinAplyCheck2":
            return {"DATE_CHECK": [{"check5": "Y", "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}] if self.apply_open else None}
        if n == "findGwsaLivinAplyUser":
            stud = {"stuno": FAKE_STUNO, "korNm": "가학생", "handTelno": FAKE_PHONE, "email": FAKE_EMAIL, "zipNo": "12345", "addr": "가상시 가상로",
                    "detaAddr": "1동", "aplyYn": "Y", "stdFg": "U030500001", "dormPnshScorYn": "Y", "dormJoinStdFg": self.std,
                    "dormJoinStdFgNm": dorm.STD_NAMES.get(self.std, ""), "foreignerYn": self.foreigner, "genFg": "C010600001", "aplySeq": 1,
                    "colgCd": "C1", "sustCd": "S1", "avgMrks": "3.5", "progCorsFg": "P1", "cptnCorsFg": "K1", "docYn": "N",
                    "bankFg": "A061400001", "bacctNo": FAKE_ACCOUNT, "depotrNm": FAKE_HOLDER, "bldtpFg": "A019900002",
                    "mediInsuAmt": 120000, "stdYn": "N", "recherYn": "N"}
            # DS_GUARD's real keys: "parent" + the grid's own lower-case field names
            guard = {"parentfmNm": FAKE_PARENT, "parentfmRelFg": "A016900003", "parentzipNo": "54321", "parentcurrAddr": "가상도 가상군",
                     "parentdetaAddr": "2호", "parenttelno": "02-000-0000", "parentjobNm": ""}
            return {"GRD_HURT200": [stud], "DS_GUARD": [guard], "GRD_DORM200": [self.saved_app] if self.saved_app else None,
                    "GRD_DORM205": self.guardians_saved or None}
        if n == "findGwsaLivinAplyCheck6":
            return {"CHECK": {"value": True}}
        if n == "findGwsaLivinAplyCheck3_1":
            return {"CHECK": {"cnt": 1 if self.addr_bad else 0}}
        if n == "findGwsaLivinAplyCheck3_2":
            return {"CHECK": {"cnt": 1 if self.gpa_bad else 0}}
        if n == "certifyPsMoveoutAply":
            return {"GRD": [{"depotrNm": FAKE_HOLDER}] if self.certify_ok else None}
        if n.startswith("save") or n.startswith("update"):
            self.saves.append((n, body))
            if n == "saveGwsaLivinAplyUser":
                row = body["MSG_DORM200"][0]
                self.saved_app = None if row["rowStatus"] == "delete" else dict(row)
            elif n in ("saveGwsaLivinAbanAplyUser", "saveGwsaChkoutAplyUser"):
                self.d400 = dict(body["DORM400Model"][0])
            elif n == "updateGwsaTmpChkoutAplyUser":
                self.d400 = dict(body["DORM300Model"])
            elif n == "saveGwsaRoomSelctAplyUser":
                self.room_row = dict(body["MSV_DORM200"][0])
            return {}
        # status reads
        if n == "findGwsaLivinAplyPrsnt01_1":
            return {"GRD_DORM200_CHK": [{"dormFg": "F010900001"}]}
        if n == "findGwsaLivinAplyPrsnt01_2":
            return {"GRD_DORM200_01": [{"dormFg": "F010900001", "dormFgNm": "관악사", "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001",
                                        "shtmDetaShtmFgNm": "1학기", "aplySeq": 1, "dormJoinStdFg": "F010100001", "eqpdDocSubmSeq": 7, "passSeq": 1}]}
        if n == "findGwsaLivinAplyPrsntYearTerm":
            return {"GRD_DORM400": [{"passSeq": 1}]}
        if n == "findGwsaLivinAplyPrsnt02":
            return {"GRD": [{"dormAplyStNm": "합격", "sttScor": "40", "earnScor": "60", "mrksScor": "18", "totalScor": "118",
                             "dormPassDongNm": "일반동", "dormPassRoomRmmNm": "2인실", "rmm2IdleNo": "0", "passSeq": 1, "dormJoinPsnNo": FAKE_STUNO}]}
        if n == "findGwsaLivinAplyPrsnt05":
            return {"GRD": [{"eqpdDocNm": "건강진단서", "submYn": "Y", "cfmDt": "20990201"}]}
        if n == "findGwsaLivinAplyPrsnt04":
            return {"GRD": [{"dormDongNm": "919동", "dormRoomNm": "101호", "dormRoomSeatFg": "A", "docSubmYn": "Y", "recivNm": "납부", "passSeq": 1}]}
        if n == "GwsaLivinPrsntInit":
            return {"GRD_DORM300": [{"schyy": "2099", "shtmNm": "1학기", "dormDongNm": "919동", "dormRoomNm": "101호", "dormRoomSeatNm": "A",
                                     "dormJoinStFg": "F010200001", "korNm": "가학생"}],
                    "GRD_DORM360": [{"schyy": "2099", "mm": "03", "recivNm": "관리비", "joinAmt": "100000", "recivDt": "20990302"}],
                    "GRD_DORM360_CMS": [{"cmsPaidPsnNo": FAKE_STUNO, "cmsBacctNo": FAKE_ACCOUNT}],
                    "GRD_DORM350": [{"mm": "03", "recivNm": "보증금", "grntAmt": "100000", "dt": "20990302"}],
                    "GRD_DORM400": None, "GRD_DORM200": None}
        if n == "findGwsaLivinPrsntStudPriceFlag":
            return {"FLAG_PRINT_YN": {"value": True}, "FLAG_SW906_YN": {"value": False}}
        # windows / acts reads
        if n == "checkGwsaRoomSelctAplyUser":
            return {"GRD_CHECK": [{"x": 1}], "GRD_DORM010": [{"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001",
                                                               "recvFrDttm": "2026-12-14 11:00:00", "recvToDttm": "2026-12-18 18:00:00"}]}
        if n == "findGwsaRoomSelctAplyUser":
            return {"GRD_DORM200": [self.room_row] if self.room_row else None}
        if n == "findRmmateStunoYn":
            return {"GRD_DORM200_1": [{"cnt": "1" if self.mate_ok else "0"}]}
        if n == "findGwsaChkoutAplyGetYearTerm":
            return {"GRD_DORM400": [self.checkout_window] if self.checkout_window else None}
        if n == "findGwsaTmpChkoutAplyGetYearTerm":
            return {"GRD_DORM400": [self.temp_window] if self.temp_window else None}
        if n == "findGetYearTerm":
            return {"GRD_DORM400": [self.abandon_window] if self.abandon_window else None}
        if n == "findGwsaLivinAplyPrsnt01":
            return {"GRD_DORM200_01": self.join_rows or None}
        if n == "checkGwsaChkoutAply":
            return {"RESULT": {"cnt": 0}}
        if n in ("findGwsaChkoutAplyUser", "findGwsaLivinAbanAplyUser"):
            d300 = {"dormJoinStFg": self.join_st, "dormDongNm": "919동", "joinFrDt": "20990301", "korNm": "가학생", "handTelno": FAKE_PHONE,
                    "bankFg": "A061400001", "bacctNo": FAKE_ACCOUNT, "depotrNm": FAKE_HOLDER, "foreignerYn": self.foreigner}
            return {"GRD_DORM300": [d300], "GRD_DORM400": [self.d400] if self.d400 else None}
        if n == "checkGwsaLivinAbanAply":
            return {"RESULT": {"cnt": 0}}
        if n == "findGwsaTmpChkoutAplyUser":
            r = {"dormJoinStFg": self.join_st, "korNm": "가학생", "handTelno": FAKE_PHONE, "email": FAKE_EMAIL, "gubun": ""}
            if self.d400:
                r.update(self.d400)
            return {"GRD_DORM400": [r]}
        if n == "findleavdormApplyLmtTerm":
            return {"GRD_DORM400": [{"x": 1}] if self.late_term else None}
        raise AssertionError(f"unexpected call {n}")


def _dump(x: dict) -> str:
    return json.dumps(x, ensure_ascii=False)


class _Private(unittest.TestCase):
    def assertNoPersonal(self, res: dict) -> None:
        s = _dump(res)
        for v in (FAKE_STUNO, FAKE_ACCOUNT, NEW_ACCOUNT, FAKE_HOLDER, FAKE_PHONE, FAKE_EMAIL, FAKE_PARENT, FAKE_MATE, "가학생"):
            self.assertNotIn(v, s)


PAGE_HTML = """
<html><body><script>var x='data-elementor-type="wp-page"';</script>
<div data-elementor-type="header">헤더 메뉴</div>
<div data-elementor-type="wp-page" class="elementor">
 <h2>선발</h2>
 <div class="tab_wrap type_01"><ul><li><a>신청자격</a></li><li><a>입주신청</a></li><li><a>선발</a></li></ul></div>
 <div>신청자격 입주신청 선발 등록 관리비 입실절차 입주포기</div>
 <h3>가상 선발 기준</h3>
 <p>가상 학생을 점수로 뽑아.</p>
 <ul><li>첫째 줄</li><li>둘째 <b>줄</b></li></ul>
 <table>
  <tr><th rowspan="2">구분</th><th colspan="2">배점</th></tr>
  <tr><th>신입</th><th>재학</th></tr>
  <tr><td>소득</td><td colspan="2">60</td></tr>
 </table>
 <h3>절차</h3>
 <img alt="01, 조교실 방문" src="x.png"/><img alt="장식" src="y.png"/><img alt="02, 카드키 수령" src="z.png"/>
</div>
<div data-elementor-type="footer">개인정보처리방침 푸터</div>
</body></html>
"""

FEE_HTML = """
<div data-elementor-type="wp-page">
 <div>학부생활관 생활관비</div>
 <table>
  <tr><th rowspan="3">구분</th><th colspan="2">가상동</th><th>나상동</th></tr>
  <tr><th colspan="2">801~802동</th><th>803동</th></tr>
  <tr><th>2인 1실</th><th>4인 4실</th><th>1인 1실</th></tr>
  <tr><td>월 관리비</td><td>100,000</td><td>90,000</td><td>120,000</td></tr>
  <tr><td>보증금</td><td>100,000</td><td>90,000</td><td>120,000</td></tr>
  <tr><td>납부 총액</td><td>200,000</td><td>180,000</td><td>240,000</td></tr>
 </table>
 <div>보증금은 최초 입사 시 1회만 납부하는 가상 규칙</div>
 <div>대학원생활관 생활관비</div>
 <table>
  <tr><th rowspan="3">구분</th><th>다상동</th></tr><tr><th>804동</th></tr><tr><th>1인 1실</th></tr>
  <tr><td>월 관리비</td><td>150,000</td></tr><tr><td>보증금</td><td>150,000</td></tr><tr><td>납부 총액</td><td>300,000</td></tr>
 </table>
 <div>관리비 징수 기준</div>
 <table><tr><th>입주기준일</th><th>징수금액</th></tr><tr><td>매월 1일 ~ 4일</td><td>관리비의 전액</td></tr></table>
 <h2>관리비 납부 체계</h2>
 <ul><li>매월 2일 가상 자동이체</li></ul>
 <div>관리비 환불 기준</div>
 <table><tr><th>퇴거일</th><th>환불 금액</th></tr><tr><td>매월 1일 ~ 8일</td><td>납부한 금액의 70%</td></tr></table>
</div>
<div data-elementor-type="footer">푸터</div>
"""

MENU_HTML = """
<table class="menu-table"><tbody>
<tr><td class="title">가상식당(901동)</td><td class="breakfast">가상죽 : 1,000원<br/>※운영시간 : 08:00~09:30</td>
<td class="lunch">가상비빔밥 : 2,000원</td><td class="dinner"></td></tr>
<tr><td class="title">나상식당(919동)</td><td class="breakfast"></td><td class="lunch">나상국수 : 3,000원</td><td class="dinner">나상밥 : 4,000원</td></tr>
</tbody></table>
"""


class PublicTests(unittest.TestCase):
    def test_page_parser_sections_tables_steps(self) -> None:
        secs = dorm.parse_dorm_page(PAGE_HTML, "선발")
        heads = [s["heading"] for s in secs]
        self.assertEqual(heads, ["가상 선발 기준", "절차"])
        self.assertEqual(secs[0]["lines"], ["가상 학생을 점수로 뽑아.", "• 첫째 줄", "• 둘째 줄"])
        self.assertEqual(secs[0]["tables"][0], [["구분", "배점", "배점"], ["구분", "신입", "재학"], ["소득", "60", "60"]])
        self.assertEqual(secs[1]["lines"], ["1단계: 조교실 방문", "2단계: 카드키 수령"])
        self.assertNotIn("푸터", _dump(secs))
        self.assertNotIn("헤더", _dump(secs))

    def test_fee_page(self) -> None:
        fees = dorm.parse_fee_page(FEE_HTML)
        self.assertEqual(len(fees["undergraduate"]), 3)
        self.assertEqual(fees["undergraduate"][1], {"building": "가상동", "dongs": "801~802동", "room": "4인 4실", "monthly_fee": 90000,
                                                    "deposit": 90000, "first_payment_total": 180000})
        self.assertEqual(fees["graduate"][0]["monthly_fee"], 150000)
        self.assertEqual(fees["proration"], [{"입주기준일": "매월 1일 ~ 4일", "징수금액": "관리비의 전액"}])
        self.assertEqual(fees["refund"][0]["환불 금액"], "납부한 금액의 70%")
        self.assertIn("매월 2일 가상 자동이체", fees["payment"])
        res = dorm.dorm_fees(fetcher=lambda u: (FEE_HTML, u))
        self.assertTrue(res["ok"])
        self.assertTrue(res["source_url"].startswith("https://snudorm.snu.ac.kr/"))

    def test_info_topics_and_fetcher(self) -> None:
        seen = []

        def fetch(url: str) -> tuple[str, str]:
            seen.append(url)
            return PAGE_HTML, url

        res = dorm.dorm_info(topic="선발,환불", fetcher=fetch)
        self.assertEqual([p["topic"] for p in res["pages"]], ["selection", "refund"])
        self.assertEqual(len(seen), 2)
        self.assertIn("외박", res["outing_note"])
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_info(topic="없는주제", fetcher=fetch)

        def boom(url: str) -> tuple[str, str]:
            raise RuntimeError("down")

        res = dorm.dorm_info(topic="fees", fetcher=boom)
        self.assertFalse(res["ok"])
        self.assertEqual(res["errors"][0]["topic"], "fees")

    def test_menu(self) -> None:
        urls = []

        def fetch(url: str) -> tuple[str, str]:
            urls.append(url)
            return MENU_HTML, url

        res = dorm.dorm_menu(date="2099-03-02", meal="점심", fetcher=fetch)
        self.assertIn("date=2099-03-02", urls[0])
        self.assertTrue(urls[0].startswith("https://snudorm.snu.ac.kr/foodmenu/"))
        self.assertEqual(res["count"], 2)
        self.assertIn("lunch", res["cafeterias"][0])
        self.assertNotIn("breakfast", res["cafeterias"][0])
        res = dorm.dorm_menu(date="2099-03-02", query="나상밥", fetcher=fetch)
        self.assertEqual([c["name"] for c in res["cafeterias"]], ["나상식당(919동)"])
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_menu(date="03/02", fetcher=fetch)
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_menu(meal="brunch", fetcher=fetch)


class StatusTests(_Private):
    def test_status_whitelist(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_status(client=f)
        self.assertTrue(res["ok"])
        self.assertNotIn("errors", res)
        app = res["applications"][0]
        self.assertEqual(app["status"], "합격")
        self.assertEqual(app["scores"]["합계"], "118")
        self.assertNotIn("waitlist_numbers", app)  # "0" is not a waitlist number
        self.assertEqual(app["assignment"][0]["room"], "101호")
        self.assertTrue(app["health_documents"][0]["submitted"])
        resid = res["residence"][0]
        self.assertTrue(resid["cms_auto_debit_registered"])
        self.assertEqual(resid["fees"][0]["amount"], 100000)
        self.assertTrue(res["bills"]["bill_printable"])
        self.assertTrue(res["windows"]["room_option"]["open"])
        self.assertEqual(res["windows"]["full_checkout"]["latest_checkout_date"], "2026-12-31")
        self.assertEqual(res["apply_windows"][0]["term"], "2099년 1학기")
        self.assertNoPersonal(res)
        self.assertFalse([n for n in f.names() if n.startswith(("save", "update", "certify"))])

    def test_result_hidden_until_announced(self) -> None:
        f = FakeDorm()
        orig = f.call

        def call(path: str, body: dict, pgm: str) -> dict:
            if path.endswith("findGwsaLivinAplyPrsntYearTerm.action"):
                f.calls.append((path, body))
                return {"GRD_DORM400": [{"passSeq": 0}]}
            return orig(path, body, pgm)

        f.call = call  # type: ignore[method-assign]
        app = dorm.dorm_status(client=f)["applications"][0]
        self.assertEqual(app["status"], "결과 발표 전")
        self.assertNotIn("passed_building", app)
        self.assertNotIn("assignment", app)

    def test_codes(self) -> None:
        res = dorm.dorm_codes(kind="checkout_reason_detail,bank", client=FakeDorm())
        self.assertEqual(res["tables"]["checkout_reason_detail"]["codes"][0], {"code": "F015100009", "name": "종강", "reason": "F015000004"})
        self.assertEqual(len(res["tables"]["bank"]["codes"]), 2)
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_codes(kind="nope", client=FakeDorm())


class CheckoutTests(_Private):
    def _args(self, **kw: object) -> dict:
        a = dict(date="2026-12-30", reason="학적 관련", reason_detail="종강", refund_bank="나상은행", refund_account=NEW_ACCOUNT,
                 refund_change_reason="새 계좌")
        a.update(kw)
        return a

    def test_preview_sends_nothing_and_masks(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_checkout(client=f, **self._args())
        self.assertEqual(res["status"], "preview", res)
        self.assertFalse(res["executed"])
        self.assertFalse(res["verified"])
        self.assertFalse(f.saves)
        self.assertNotIn("certifyPsMoveoutAply", f.names())
        self.assertEqual(res["summary"]["refund_account"]["last4"], "****3444")
        self.assertTrue(res["request"]["url"].endswith("glpm/saveGwsaLivinAbanAplyUser.action"))
        self.assertEqual(res["request"]["fields"]["leaveAplyDetaFg"], "F015100009")
        self.assertNoPersonal(res)

    def test_execute_certifies_then_saves_on_swapped_action(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_checkout(client=f, execute=True, **self._args())
        self.assertEqual(res["status"], "sent", res)
        names = f.names()
        self.assertLess(names.index("certifyPsMoveoutAply"), names.index("saveGwsaLivinAbanAplyUser"))
        cert = [b for p, b in f.calls if p.endswith("certifyPsMoveoutAply.action")][0]
        self.assertEqual(cert, {"SNU": {"strBankFg": "A061400002", "strBacctNo": NEW_ACCOUNT}})
        self.assertTrue([p for p, _ in f.calls if p == "/aff/adm/apat/sacm/certifyPsMoveoutAply.action"])
        row = f.saves[0][1]["DORM400Model"][0]
        self.assertEqual((row["leavdormAplyTypeFg"], row["dormLeavdormAplyStFg"], row["rowStatus"]), ("F012300001", "F012100001", "insert"))
        self.assertEqual((row["retiLeavdormDt"], row["depotrNm"], row["bacctNo"], row["joinGvupYn"]), ("20261230", FAKE_HOLDER, NEW_ACCOUNT, "N"))
        self.assertNoPersonal(res)

    def test_certify_failure_sends_nothing(self) -> None:
        f = FakeDorm()
        f.certify_ok = False
        res = dorm.dorm_checkout(client=f, execute=True, **self._args())
        self.assertEqual(res["status"], "account_check_failed")
        self.assertFalse(f.saves)

    def test_date_rules_and_inputs(self) -> None:
        res = dorm.dorm_checkout(client=FakeDorm(), **self._args(date="2026-12-17"))
        self.assertEqual(res["status"], "blocked")
        self.assertIn("4일 이후", res["blockers"][0])
        f = FakeDorm()
        f.late_term = True
        res = dorm.dorm_checkout(client=f, **self._args(date="2026-12-17"))
        self.assertEqual(res["status"], "preview")
        self.assertTrue(any("벌점" in w for w in res["warnings"]))
        res = dorm.dorm_checkout(client=FakeDorm(), **self._args(date="2027-01-05"))
        self.assertIn("2026-12-31", res["blockers"][0])
        res = dorm.dorm_checkout(client=FakeDorm(), **self._args(reason_detail="", refund_change_reason=""))
        self.assertEqual(res["status"], "needs_input")
        self.assertTrue(any(m.startswith("reason_detail") for m in res["missing"]))
        self.assertTrue(any(m.startswith("refund_change_reason") for m in res["missing"]))
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_checkout(client=FakeDorm(), **self._args(refund_account="12ab"))

    def test_on_file_account_needs_no_certify(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_checkout(client=f, execute=True, **self._args(refund_bank="", refund_account="", refund_change_reason=""))
        self.assertEqual(res["status"], "sent", res)
        self.assertNotIn("certifyPsMoveoutAply", f.names())
        self.assertEqual(res["summary"]["refund_account"]["source"], "등록된 계좌 그대로")

    def test_not_resident_and_cancel(self) -> None:
        f = FakeDorm()
        f.join_st = "F010200003"
        res = dorm.dorm_checkout(client=f, **self._args())
        self.assertEqual(res["status"], "blocked")
        f = FakeDorm()
        f.d400 = {"leavdormAplyTypeFg": "F012300001", "dormLeavdormAplyStFg": "F012100001", "retiLeavdormDt": "20261230"}
        res = dorm.dorm_checkout(client=f, **self._args())
        self.assertEqual(res["status"], "blocked")
        res = dorm.dorm_checkout(client=f, action="cancel", execute=True)
        self.assertEqual(res["status"], "sent", res)
        row = f.saves[0][1]["DORM400Model"][0]
        self.assertEqual((row["dormLeavdormAplyStFg"], row["tretDt"], row["rowStatus"]), ("F012100005", "20261215", "update"))
        self.assertNotIn("certifyPsMoveoutAply", f.names())

    def test_window_closed(self) -> None:
        f = FakeDorm()
        f.checkout_window = None
        res = dorm.dorm_checkout(client=f, **self._args())
        self.assertEqual(res["blockers"], ["퇴거신청 기간이 아니야."])


class AbandonTests(_Private):
    def test_abandon_uses_checkout_action_name(self) -> None:
        f = FakeDorm()
        f.join_st = "F010200003"
        res = dorm.dorm_abandon(client=f, reason="개인 사정", refund_bank="A061400002", refund_account=NEW_ACCOUNT, refund_change_reason="새 계좌")
        self.assertEqual(res["status"], "preview", res)
        self.assertTrue(res["request"]["url"].endswith("gscm/saveGwsaChkoutAplyUser.action"))
        self.assertFalse(f.saves)
        res = dorm.dorm_abandon(client=f, reason="개인 사정", refund_bank="A061400002", refund_account=NEW_ACCOUNT, refund_change_reason="새 계좌", execute=True)
        self.assertEqual(res["status"], "sent", res)
        self.assertEqual(f.names()[-3:-1], ["certifyPsMoveoutAply", "saveGwsaChkoutAplyUser"])
        row = f.saves[0][1]["DORM400Model"][0]
        self.assertEqual((row["leavdormAplyTypeFg"], row["joinGvupYn"], row["leavdormResn"], row["bacctChgYn"]), ("F012300002", "Y", "개인 사정", "Y"))
        self.assertNoPersonal(res)

    def test_abandon_needs_waiting_status_and_reason(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_abandon(client=f, reason="x")
        self.assertEqual(res["status"], "blocked")
        f.join_st = "F010200003"
        res = dorm.dorm_abandon(client=f)
        self.assertEqual(res["status"], "needs_input")
        f.abandon_window = None
        self.assertEqual(dorm.dorm_abandon(client=f, reason="x")["blockers"], ["입주포기 신청 기간이 아니야."])


class TempCheckoutTests(_Private):
    def test_requires_notice_confirmation(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_temp_checkout(client=f, date="2026-12-28")
        self.assertEqual(res["status"], "preview", res)
        self.assertEqual(res["needs_confirmation"][0]["id"], "temp_checkout_no_cancel")
        res = dorm.dorm_temp_checkout(client=f, date="2026-12-28", execute=True)
        self.assertEqual(res["status"], "needs_confirmation")
        self.assertFalse(f.saves)
        res = dorm.dorm_temp_checkout(client=f, date="2026-12-28", confirmations=["temp_checkout_no_cancel"], execute=True)
        self.assertEqual(res["status"], "sent", res)
        name, body = f.saves[0]
        self.assertEqual(name, "updateGwsaTmpChkoutAplyUser")
        self.assertIsInstance(body["DORM300Model"], dict)
        self.assertEqual((body["DORM300Model"]["tmpLeavdormAplyDt"], body["DORM300Model"]["leavdormAplyTypeFg"]), ("20261228", "F012300003"))
        self.assertNoPersonal(res)

    def test_full_checkout_applicant_blocked(self) -> None:
        f = FakeDorm()
        orig = f.call

        def call(path: str, body: dict, pgm: str) -> dict:
            out = orig(path, body, pgm)
            if path.endswith("findGwsaTmpChkoutAplyUser.action"):
                out["GRD_DORM400"][0].update(gubun="F012300001", dormLeavdormAplyStFg01="F012100001")
            return out

        f.call = call  # type: ignore[method-assign]
        res = dorm.dorm_temp_checkout(client=f, date="2026-12-28")
        self.assertIn("완전퇴거 신청자는 임시퇴거를 신청할 수 없어.", res["blockers"])


class RoomOptionTests(_Private):
    def test_roommate_flow(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_room_option(client=f, option="roommate", roommate_student_id=FAKE_MATE)
        self.assertEqual(res["status"], "preview", res)
        self.assertIn("findRmmateStunoYn", f.names())
        self.assertFalse(f.saves)
        self.assertTrue(any("방고정 해지" in w for w in res["warnings"]))
        self.assertNoPersonal(res)
        res = dorm.dorm_room_option(client=f, option="roommate", roommate_student_id=FAKE_MATE, execute=True)
        self.assertEqual(res["status"], "sent", res)
        row = f.saves[0][1]["MSV_DORM200"][0]
        self.assertEqual((row["rmmateStunoYn"], row["rmmateStuno"], row["sleepTmMnightBfYn"], row["schyy"]), ("Y", FAKE_MATE, "N", "2099"))
        # the 신청/미신청 labels are page text only; the screen's click and roomInfoNm setValue mark the row "update"
        self.assertFalse([k for k in row if k.endswith("Label")])
        self.assertEqual((row["rowStatus"], row["roomInfoNm"]), ("update", "919동 101호"))

    def test_room_option_blocks(self) -> None:
        f = FakeDorm()
        f.mate_ok = False
        self.assertEqual(dorm.dorm_room_option(client=f, option="roommate", roommate_student_id=FAKE_MATE)["status"], "blocked")
        self.assertEqual(dorm.dorm_room_option(client=FakeDorm(), option="female_only")["status"], "blocked")
        f = FakeDorm()
        f.room_row["dormAplyStFg"] = "F010300002"
        self.assertEqual(dorm.dorm_room_option(client=f, option="unfix")["blockers"], ["합격생만 호실선택사항을 신청할 수 있어."])
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_room_option(client=FakeDorm(), option="roommate", roommate_student_id="abc")
        res = dorm.dorm_room_option(client=FakeDorm(), option="")
        self.assertEqual(res["status"], "needs_input")


GUARDIANS = [
    {"relation": "부", "name": FAKE_PARENT, "zip_code": "54321", "address": "가상도 가상군", "address_detail": "2호", "phone": "02-000-0000", "mobile": "010-3333-4444"},
    {"relation": "모", "name": "나부모", "zip_code": "54321", "address": "가상도 가상군", "address_detail": "2호", "phone": "02-000-0000", "mobile": "010-5555-6666"},
]


class ApplyTests(_Private):
    def _args(self, **kw: object) -> dict:
        a = dict(building="일반동", guardians=GUARDIANS, blood_type="A형", emergency_relation="부", emergency_name=FAKE_PARENT,
                 emergency_phone="010-3333-4444")
        a.update(kw)
        return a

    def test_closed_window_blocks(self) -> None:
        f = FakeDorm()
        f.apply_open = False
        res = dorm.dorm_apply(client=f, **self._args())
        self.assertEqual(res["status"], "blocked")
        self.assertIn("입사신청 기간이 아니야.", res["blockers"])
        self.assertFalse(f.saves)

    def test_missing_guardians(self) -> None:
        res = dorm.dorm_apply(client=FakeDorm(), **self._args(guardians=None))
        self.assertEqual(res["status"], "needs_input")
        self.assertTrue(any(m.startswith("guardians") and "mobile" in m for m in res["missing"]))
        self.assertNoPersonal(res)

    def test_pledge_then_execute(self) -> None:
        f = FakeDorm()
        res = dorm.dorm_apply(client=f, **self._args())
        self.assertEqual(res["status"], "preview", res)
        self.assertEqual(res["needs_confirmation"][0]["id"], "pledge_general_building")
        self.assertEqual(res["summary"]["building"], "일반동 2인1실(919,925~926동)")
        self.assertIn("findGwsaLivinAplyCheck3_1", f.names())
        self.assertNoPersonal(res)
        res = dorm.dorm_apply(client=f, execute=True, **self._args())
        self.assertEqual(res["status"], "needs_confirmation")
        self.assertFalse(f.saves)
        res = dorm.dorm_apply(client=f, execute=True, confirmations=["pledge_general_building"], **self._args())
        self.assertEqual(res["status"], "sent", res)
        # a new application's account box starts empty; the registered account is used through the 인증 check
        names = f.names()
        self.assertLess(names.index("certifyPsMoveoutAply"), names.index("saveGwsaLivinAplyUser"))
        body = f.saves[0][1]
        row = body["MSG_DORM200"][0]
        self.assertEqual((row["rowStatus"], row["dormAplyDongFg"], row["dorm1DesireAplyRoomRmmFg"], row["chkRd02"]), ("insert", "F010400001", "F011200002", "Y"))
        self.assertEqual((row["dormJoinPsnNo"], row["schyy"], row["dormAplyStFg"], row["bldtpFg"]), (FAKE_STUNO, "2099", "F010300001", "A019900001"))
        self.assertEqual([g["fmRelFg"] for g in body["MSG_DORM205"]], ["A016900003", "A016900004"])
        self.assertEqual(body["MSG_DORM205"][0]["rowStatus"], "insert")
        self.assertEqual(body["SNU"]["reDocYn"], "N")
        self.assertNoPersonal(res)

    def test_new_account_certified_and_priority(self) -> None:
        f = FakeDorm()
        args = self._args(refund_bank="나상은행", refund_account=NEW_ACCOUNT, priority="basic_livelihood")
        res = dorm.dorm_apply(client=f, **args)
        ids = [x["id"] for x in res["needs_confirmation"]]
        self.assertEqual(ids, ["pledge_general_building"])
        res = dorm.dorm_apply(client=f, execute=True, confirmations=ids, **args)
        self.assertEqual(res["status"], "sent", res)
        names = f.names()
        self.assertLess(names.index("certifyPsMoveoutAply"), names.index("saveGwsaLivinAplyUser"))
        body = f.saves[0][1]
        row = body["MSG_DORM200"][0]
        self.assertEqual((row["sangboYn"], row["personInforYn"], row["parentInsuAmtTtAmt"], row["depotrNm"]), ("Y", "N", 0, FAKE_HOLDER))
        self.assertEqual(body["SNU"]["reDocYn"], "Y")
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_apply(client=FakeDorm(), **self._args(priority="basic_livelihood", income_bracket="1구간"))
        # 맞춤형 복지: the screens keep that row hidden (display:none, its .show() commented out)
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_apply(client=FakeDorm(), **self._args(priority="welfare"))

    def test_server_checks_and_cancel(self) -> None:
        f = FakeDorm()
        f.addr_bad = True
        res = dorm.dorm_apply(client=f, **self._args())
        self.assertIn("보호자 주소가 신청할 수 없는 지역(서울·서울 근교)이야.", res["blockers"])
        f = FakeDorm()
        f.saved_app = {"dormAplyStFg": "F010300001", "dormAplyDongFg": "F010400001", "dorm1DesireAplyRoomRmmFg": "F011200002", "schyy": "2099",
                       "dormJoinPsnNo": FAKE_STUNO}
        f.guardians_saved = [{"fmRelFg": "A016900003", "fmNm": FAKE_PARENT}]
        res = dorm.dorm_apply(client=f, action="cancel")
        self.assertEqual(res["status"], "preview", res)
        res = dorm.dorm_apply(client=f, action="cancel", execute=True)
        self.assertEqual(res["status"], "sent", res)
        body = f.saves[0][1]
        self.assertEqual(body["MSG_DORM200"][0]["rowStatus"], "delete")
        self.assertEqual(body["MSG_DORM205"][0]["rowStatus"], "delete")
        self.assertNoPersonal(res)

    def test_grad_buildings_and_lnl_gate(self) -> None:
        f = FakeDorm()
        f.std = "F010100002"
        res = dorm.dorm_apply(client=f, **self._args(building="new_single"))
        self.assertEqual(res["status"], "preview", res)
        self.assertNotIn("needs_confirmation", res)
        with self.assertRaises(security.InputValidationError):
            dorm.dorm_apply(client=f, **self._args(building="general_double", priority="multicultural"))
        res = dorm.dorm_apply(client=FakeDorm(), program="lnl")
        self.assertEqual(res["status"], "blocked")  # made-up student number is not this year's freshman
        f = FakeDorm()
        f.std = "F010100008"  # LnL freshman: GwsaLivinAplyLnL.js shows the building radios only for F010100006/8
        with mock.patch.object(dorm, "_now", return_value="20990301"):
            res = dorm.dorm_apply(client=f, program="lnl", **self._args(building="906"))
        self.assertEqual(res["status"], "preview", res)
        self.assertEqual(res["summary"]["building"], "LnL 906동")


if __name__ == "__main__":
    unittest.main()
