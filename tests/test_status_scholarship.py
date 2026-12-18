"""mySNU student-status applications and scholarships (offline, made-up values)."""

from __future__ import annotations

import base64
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from snu_core import cli, mcp_server, mysnu, registry, scholarship as sc, security, shine_forms as sf, shine_screens, student_status as ss

FAKE_STUNO = "2099-00000"
FAKE_ID = "fakeuser"
FAKE_PHONE = "010-1111-2222"
FAKE_ACCOUNT = "999-888-777666"
FAKE_ADDR = "가상시 가상구 가상로 1"

CODES = {
    "U0303": [("U030300004", "가사휴학", "", "U032600002"), ("U030300005", "질병휴학", "", "U032600002"), ("U030300014", "군휴학", "", "U032600002"),
              ("U030300015", "일반복학", "", "U032600003")],
    "U0304": [("U030400001", "가사 사유", "U030300004", ""), ("U030400005", "질병", "U030300005", ""), ("U030400006", "부상", "U030300005", ""),
              ("U030400007", "기타 질병", "U030300005", ""), ("U030400030", "제대", "", ""), ("U030400031", "귀가", "", ""),
              ("U030400036", "진로 변경", "U030300026", ""), ("U030400038", "기타", "U030300026", "")],
    "U0010": [("U001000001", "본인 사정", "", "")],
    "C0102": [("C010200018", "대한민국", "", "")],
    "A0614": [("A061400001", "가상은행", "", "")],
    "C0132": [("C013200001", "주간", "", ""), ("C013200002", "야간", "", "")],
    "A0114": [("A011400001", "자택", "", ""), ("A011400002", "자취", "", "")],
    "U0135": [("U013500001", "부모 지원", "", "")],
    "A0169": [("A016900001", "부", "", "Y")],
    "U0710": [("U071000013", "1구간", "", "")],
}


def _code_rows(groups: str) -> list[dict]:
    out = []
    for g in groups.split("|"):
        for code, name, up, d1 in CODES.get(g, []):
            out.append({"grpCd": g, "cmmnCd": code, "korNm": name, "upCd": up, "usrDef1": d1, "usrDef2": "Y" if g == "A0169" else ""})
    return out


class FakeShine:
    """Routes SHINE calls by endpoint name; records every call so tests can assert nothing was sent."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.uploads: list[tuple[str, dict, list]] = []
        self.period_open = True
        self.on_leave = True
        self.resh_state = ""  # "" = no application; APPLIED after a save
        self.windows = {
            "uniSchregModAplyPosbList": [
                {"aplyBussNm": "복학", "aplyCtnt": "2099학년도 1학기 복학 신청 (2098.12.15 ~ 2099.03.25)", "pgmSrcNm": "ReshAply.html", "aplyScreenUrl": "U031014", "notiCtnt": "복학 안내"},
                {"aplyBussNm": "휴학", "aplyCtnt": "휴학", "pgmSrcNm": "CeastAply.html", "aplyScreenUrl": "U031009"},
                {"aplyBussNm": "다전공", "aplyCtnt": "가상 다전공", "pgmSrcNm": "SomethingElse.html", "pgmNm": "가상 다전공 지원"},
            ],
            "uniChgsubAplyPosbList": [
                {"aplyBussNm": "전과", "aplyCtnt": "가상대학 가상학과 (2098.12.20 ~ 2099.01.07)", "pgmSrcNm": "ChgsubAply.html", "aplyScreenUrl": "S070102",
                 "strUnivCd": "U1", "strDepartmentCd": "D1", "strUnivsKorNm": "가상대학", "strDepartmentKorNm": "가상학과"},
            ],
            "uniScalAplyPosbList": [
                {"aplyBussNm": "2099-1학기 장학생 신청", "aplyCtnt": "2099-1학기 장학생 신청 (2098.11.20 ~ 2099.12.01)", "pgmSrcNm": "ScalSltAply.html",
                 "aplyScreenUrl": "U070201", "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"},
            ],
        }
        self.history_rows = {
            "uniSchregModAply": [{"aplyFgNm": "휴학", "aplyCtnt": "2098-2학기 가사휴학", "aplyDt": "20980814", "progStFgNm": "승인", "pgmSrcNm": "CeastAply.html",
                                  "schyy": "2098", "shtmFg": "U000200002", "stuno": FAKE_STUNO}],
            "uniScalAply": [{"aplyFgNm": "장학생", "aplyCtnt": "2098-2학기 장학생 신청", "aplyDt": "20980729", "progStFgNm": "신청완료", "pgmSrcNm": "ScalSltAply.html"}],
        }
        self.bank = True
        self.scal_state = ""
        self.consented = False
        self.transfer_ok = True
        self.leave_base_cnt = "2"

    def names(self) -> list[str]:
        return [p.rsplit("/", 1)[1] for p, _ in self.calls]

    def upload(self, path, fields, files, *, file_field="attcFile"):
        self.uploads.append((path, fields, files))
        return "<html>ok</html>"

    def call(self, path: str, body: dict, pgm: str, **kw) -> dict:  # noqa: C901 - a router
        self.calls.append((path, body))
        n = path.rsplit("/", 1)[1].replace(".action", "")
        snu = body.get("SNU") if isinstance(body.get("SNU"), dict) else {}
        if n == "findWebUserInfo":
            return {"USER_INFO": [{"loginUserNo": FAKE_STUNO, "loginUserId": FAKE_ID, "userFg": "C020100008", "userNm": "가학생"}]}
        if n == "findWebUserAuthInfo":
            return {"X": [{"userNo": FAKE_STUNO, "posiDeptCd": "D0", "posiBreuCd": "U0", "genFg": "C010600002"}]}
        if n == "findUserRepRoleList":
            return {"USER_REP_ROLE_LIST": [{"roleCd": "U00SS001"}]}
        if n == "findWebNofltComMultiCd":
            return {"WebCommCd": _code_rows(snu["grpCdList"])}
        if n == "findUniCommonDefaultSchaffSche":
            return {"GRD_COMM000": {"schyy": "2098", "shtmFg": "U000200002", "detaShtmFg": "U000300001", "shtmFgNm": "2학기"}}
        if n == "findUniCommonSchaffScheList":
            if snu.get("strDetaBussCd") in ("A0002", "A0003", "A0005"):
                return {"L": [{"schaffScheYn": "N", "frDt": "20980901", "toDt": "20991231"}]}
            return {"L": [{"schaffScheYn": "Y" if self.period_open else "N", "schaffScheKorNm": "신청기간", "frDt": "20981215", "toDt": "20990325"}]}
        if n == "findGnrAplyPsbl":
            return {"GRD_COMM450": self.windows.get(snu["funcName"], [])}
        if n == "findGnrAplyMngt":
            return {"GRD_COMM330": self.history_rows.get(snu["funcName"], [])}
        if n == "finConsntMngtFgChk":
            return {"L": [{"consntYn": "Y" if self.consented else "N", "persInfoConsntMngtFg": "C018300001"}]}
        if n == "findUtilzOffer":
            return {"L": [{"persInfoConsntMngtFg": "C018300001", "utilz": 1, "consntNeceUtilzYn": "Y"}]}
        if n == "findPrgmPersInfoAgreeCtntList":
            return {"L": [{"persInfoConsntOrginlNo": "9", "colectAndUtilizPurp": "장학 심사"}]}
        if n == "findPersInfoApplyOrginlCtnt":
            return {"L": [{"persInfoFgNm": "필수", "colectItemList": "이름", "concBussList": "장학"}]}
        if n.startswith("insertPersInfoAgree"):
            self.consented = True
            return {}
        # --- 복학 ---
        if n == "findPopUniCommonPopStdInfoList2":
            return {"L": [{"schregModFg": "U030300004" if self.on_leave else "U030300099"}]}
        if n == "findReshAply":
            return {"L": [{"accpStFg": self.resh_state, "schregModFg": "U030300015", "stuno": FAKE_STUNO}]} if self.resh_state else {"L": None}
        if n == "findCeastAplytPers":
            return {"L": [{"aplyCnt": "N", "posiDeptCd": "D0", "stuno": FAKE_STUNO, "thtmShyr": "3", "enroReg": "C017200001"}]}
        if n == "findSchregBase":
            return {"DET_HURT200": {"handTelno": FAKE_PHONE}}
        if n == "findLibrryConnApi":
            return {"BOOK_LOAD": {"bookLoanYn": "N"}}
        if n == "saveReshAplyList":
            self.resh_state = body["SNU"]["accpStFg"]
            return {"rData": ["저장되었습니다."]}
        # --- 휴학 ---
        if n == "findCeastQuitAplyInfoChk":
            return {"L": [{"ceastQuitChk": "Y"}]}
        if n == "findCeastAplyMaxShtmFg":
            return {"L": [{"cmmnCd": "U000200002"}]}
        if n in ("findCeastAplyChk", "findCeastReshDupChk"):
            return {"L": [{"isAplyPsb": "true"}]}
        if n in ("findCeastAplyChk3", "findCeastAplyChk4", "findCeastAplyChk5", "findCeastAplyChk2"):
            k = "isAplyPsb" + n[-1]
            return {"L": [{k: "true"}]}
        if n in ("findCeastAplyChk7", "findCeastAplyChk8"):
            return {"L": [{"isAplyPsb" + n[-1]: "N"}]}
        if n == "findCeastAply":
            return {"DET_SREG404": [{"schyy": "2098", "shtmFg": "U000200002", "enroRegFg": "C017200003", "stuno": FAKE_STUNO}]}
        if n == "findTuitRetAplyYnChk1":
            return {"L": [{"enroYn": "Y"}]}
        if n == "findTuitRetAplyYnChk2":
            return {"L": [{"enroYn2": "Y"}]}
        if n == "findTuitRetAplyYnChk3":
            return {"L": [{"enroYn3": "N"}]}
        if n == "findTuitRetAplyYnChk4":
            return {"L": [{"x": 1}]}
        if n == "findSchregModFgChk":
            return {"CEAST_INFO": [{"ceastToSchyy": "2099", "ceastToShtmFg": "U000200001", "schregModBaseShtmCnt": self.leave_base_cnt, "schregModPosbCnt": "4"}]}
        if n == "findCeastCntChk":
            return {"ceastCntInfo": [{"ceastCnt": "1", "baseCnt": "6"}]}
        if n == "saveCeastAply":
            return {"rData": ["ok"]}
        # --- 정정 ---
        if n == "findSchregBaseListWeb":
            return {"L": [{"korNm": "가학생", "engNm": "GA HAKSAENG", "chaNm": "", "resNo": "000000-0000000", "natiFg": "C010200018", "handTelno": FAKE_PHONE}]}
        if n == "findSchregChgAplyChkList":
            return {"L": None}
        # --- 전과 ---
        if n == "findMyPhoneno":
            return {"DET_HURT200": {"handTelno": FAKE_PHONE}}
        if n == "findChgsAplyChkList":
            return {"L": [{"chgsAplyCnt": 0, "mvotRcnt": 3, "mjReserYn": "N", "entrFg": "U032200001"}]}
        if n == "findChgsubAplyBasiRegCheck":
            return {"L": [{"mjAplyYn": "YES" if self.transfer_ok else "NO"}]}
        if n == "findAcadAffaOrgnDetaInfo":
            return {"L": [{"dayngtFg": "C013200001"}]}
        if n == "saveChgsubAplyList":
            return {"rData": ["ok"]}
        # --- 장학 ---
        if n == "findScalSltAplyWebDay":
            return {"L": [{"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "toDay": "20990101", "cnt": 1}]}
        if n == "findScalSltAplyWebCnt":
            return {"L": [{"cnt": 1 if self.scal_state else 0}]}
        if n == "findScalSltAplyWebStdInfo":
            row = {"natiFg": "C010200018", "currAddrZipNo": "00000", "currAddr": FAKE_ADDR, "currDetaAddr": "101호", "stuno": FAKE_STUNO}
            if self.bank:
                row.update({"bankFg": "A061400001", "bacctNo": FAKE_ACCOUNT, "depotrNm": "가학생"})
            return {"L": [row]}
        if n == "findScalSltAplyWeb":
            return {"DET_SCHO400": [{"progStFg": self.scal_state, "schyy": "2099", "shtmFg": "U000200001", "bankFg": "A061400001", "bacctNo": FAKE_ACCOUNT,
                                     "depotrNm": "가학생", "natiFg": "C010200018", "hsngTypeFg": "A011400001", "schexpSuppFg": "U013500001",
                                     "currAddrZipNo": "00000", "currAddr": FAKE_ADDR, "currDetaAddr": "101호"}]}
        if n == "saveScalSltAplyWeb":
            row = body.get("SNU") or body.get("SUN")
            self.scal_state = {"update": "U002000002", "normal": "U002000001", "delete": ""}[row["rowStatus"]]
            return {"success": ["ok"]}
        if n == "findScalAplySltInqAplyWeb":
            return {"GRD_SCHO500": [{"schyy": "2098", "shtmFgNm": "2학기", "scalBussFgNm": "교내", "scalNm": "가상장학", "scalTtAmt": "1,000,000",
                                     "sltDt": "20980901", "scalBussFg": "U070100001", "stuno": FAKE_STUNO, "earnDecileFg": "U071000013", "handTelno": FAKE_PHONE}]}
        if n == "findScalSlfDiagInq":
            return {"L": [{"c3": "<b>장학생 신청</b>"}]}
        if n in ("findOutcmpScalApplyPsblListWeb", "findOutcmpScalApplyHstrlListWeb"):
            return {"L": None}
        if n == "findScalSlfDiagList":
            return {"GRD_SCHO100": [{"shioFgNm": "교내", "scalNm": "가상장학", "scalSltBasiFgNm": "성적", "sltBasiCntn": "평점 3.0 이상"}]}
        if n == "findFileMngt":
            return {"GRD_SSTM040": [{"orginlFileNm": "proof.pdf"}]}
        return {}


FAKE_TODAY = "20990101"


def _run(fn, c):
    with mock.patch.object(mysnu, "ShineClient", return_value=c), mock.patch.object(sf, "today", return_value=FAKE_TODAY):
        return fn()


def _dump(d) -> str:
    return json.dumps(d, ensure_ascii=False)


class StatusReadTest(unittest.TestCase):
    def test_windows_and_history(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_changes(category="status"), c)
        forms = [w["form"] for w in r["open_windows"]]
        self.assertEqual(forms[:2], ["return", "leave"])
        self.assertEqual(r["open_windows"][0]["from"], "2098-12-15")
        self.assertIn("unsupported", r["open_windows"][2])
        self.assertEqual(r["history"][0]["kind"], "휴학")
        self.assertNotIn(FAKE_STUNO, _dump(r))

    def test_bad_category(self):
        with self.assertRaises(security.InputValidationError):
            _run(lambda: ss.mysnu_status_changes(category="nope"), FakeShine())


class ReturnTest(unittest.TestCase):
    def test_preview_sends_nothing_and_masks(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_apply("return"), c)
        self.assertEqual(r["status"], "preview")
        self.assertFalse(r["executed"])
        self.assertNotIn("saveReshAplyList.action", c.names())
        self.assertEqual(r["summary"]["term"], "2099년 1학기")  # follows the open window, not the stale default term
        out = _dump(r)
        self.assertNotIn(FAKE_PHONE, out)
        self.assertNotIn(FAKE_STUNO, out)

    def test_execute_sends_and_verifies(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_apply("return", execute=True), c)
        self.assertTrue(r["executed"])
        self.assertTrue(r["verified"])
        path, body = [x for x in c.calls if x[0].endswith("saveReshAplyList.action")][0]
        self.assertEqual(body["SNU"]["accpStFg"], ss.APPLIED)
        self.assertEqual(body["MSV_SREG404"][0]["schyy"], "2099")
        self.assertEqual(body["MSV_SREG404"][0]["schregModFg"], "U030300015")
        # The school answers an error page unless every field of its form is sent (blank when unused).
        self.assertEqual(shine_screens.missing_keys("ReshAply", "dFrmSreg404", body["MSV_SREG404"][0]), [])

    def test_only_students_on_leave(self):
        c = FakeShine()
        c.on_leave = False
        r = _run(lambda: ss.mysnu_status_apply("return", execute=True), c)
        self.assertEqual(r["status"], "blocked")
        self.assertNotIn("saveReshAplyList.action", c.names())

    def test_cancel_needs_application(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_apply("return", action="cancel", execute=True), c)
        self.assertEqual(r["status"], "blocked")
        c.resh_state = ss.APPLIED
        r = _run(lambda: ss.mysnu_status_apply("return", action="cancel", cancel_reason="계획 변경", execute=True), c)
        self.assertTrue(r["executed"])
        self.assertTrue(r["verified"])


class LeaveTest(unittest.TestCase):
    ARGS = dict(leave_type="질병", reason="부상", return_year=2099, return_term=2, attachments=[{"name": "proof.pdf", "content_base64": base64.b64encode(b"%PDF-1.4").decode()}])

    def test_missing_inputs(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_apply("leave"), c)
        self.assertEqual(r["status"], "needs_input")
        self.assertTrue(any(m.startswith("leave_type") for m in r["missing"]))
        self.assertTrue(any(m.startswith("tuition_refund") for m in r["missing"]))

    def test_refund_pledges_handed_to_caller(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_apply("leave", tuition_refund="refund", **self.ARGS), c)
        self.assertEqual(r["status"], "preview")
        ids = [x["id"] for x in r["needs_confirmation"]]
        self.assertEqual(ids, [f"tuition_refund_pledge_{i}" for i in range(1, 6)] + ["tuition_refund_final"])
        # execute without the student's confirmations: nothing goes out
        r = _run(lambda: ss.mysnu_status_apply("leave", tuition_refund="refund", execute=True, confirmations=ids[:3], **self.ARGS), c)
        self.assertEqual(r["status"], "needs_confirmation")
        self.assertEqual(r["missing_confirmations"], ids[3:])
        self.assertNotIn("saveCeastAply.action", c.names())
        self.assertEqual(c.uploads, [])
        # with every id
        r = _run(lambda: ss.mysnu_status_apply("leave", tuition_refund="refund", execute=True, confirmations=",".join(ids), **self.ARGS), c)
        self.assertTrue(r["executed"])
        body = [b for p, b in c.calls if p.endswith("saveCeastAply.action")][0]
        row = body["MSV_SREG404"]
        self.assertEqual(row["tuitRetAplyYn"], "Y")
        self.assertEqual(row["schregModFg"], "U030300005")
        self.assertEqual(row["schregModResnFg"], "U030400006")
        self.assertEqual(row["ceastToShtmFg"], "U000200002")
        self.assertTrue(row["attachNo"])
        self.assertEqual(len(c.uploads), 1)
        self.assertEqual(c.uploads[0][1]["attcFileNo"], row["attachNo"])

    def test_illness_requires_attachment(self):
        c = FakeShine()
        args = dict(self.ARGS)
        args.pop("attachments")
        r = _run(lambda: ss.mysnu_status_apply("leave", tuition_refund="carry_over", **args), c)
        self.assertEqual(r["status"], "needs_input")
        self.assertTrue(any(m.startswith("attachments") for m in r["missing"]))

    def test_too_many_semesters(self):
        c = FakeShine()
        c.leave_base_cnt = "1"
        r = _run(lambda: ss.mysnu_status_apply("leave", leave_type="가사", reason="가사", return_year=2099, return_term=2, tuition_refund="carry_over"), c)
        self.assertEqual(r["status"], "blocked")
        self.assertIn("1학기까지", " ".join(r["blockers"]))

    def test_closed_period_blocks_before_other_checks(self):
        c = FakeShine()
        c.period_open = False
        r = _run(lambda: ss.mysnu_status_apply("leave", execute=True, tuition_refund="carry_over", **self.ARGS), c)
        self.assertEqual(r["status"], "blocked")
        self.assertEqual(len(r["blockers"]), 1)
        self.assertNotIn("findSchregModFgChk.action", c.names())


class OtherFormsTest(unittest.TestCase):
    def test_resident_number_is_never_handled(self):
        with self.assertRaises(security.SecurityPolicyError):
            _run(lambda: ss.mysnu_status_apply("record_fix", new_resident_no="000000-0000000"), FakeShine())

    def test_record_fix_consent_handed_to_caller(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_apply("record_fix", new_korean_name="가새이름", new_english_name="GA SAEIREUM", new_hanja_name="假", reason="개명"), c)
        self.assertEqual(r["status"], "preview")
        self.assertIn("consent_utilz", [x["id"] for x in r["needs_confirmation"]])
        self.assertNotIn("000000-0000000", _dump(r))
        r = _run(lambda: ss.mysnu_status_apply("record_fix", new_korean_name="가새이름", new_english_name="GA SAEIREUM", new_hanja_name="假", reason="개명", execute=True), c)
        self.assertEqual(r["status"], "needs_confirmation")
        self.assertFalse(any(n.startswith("insertPersInfoAgree") or n == "saveSchregChgAply.action" for n in c.names()))

    def test_transfer_notice_confirmation(self):
        c = FakeShine()
        r = _run(lambda: ss.mysnu_status_apply("transfer", target="가상학과"), c)
        self.assertEqual(r["status"], "preview")
        self.assertEqual([x["id"] for x in r["needs_confirmation"]], ["transfer_cancels_linked_programs"])
        r = _run(lambda: ss.mysnu_status_apply("transfer", target="가상학과", execute=True, confirmations=["transfer_cancels_linked_programs"]), c)
        self.assertTrue(r["executed"])
        body = [b for p, b in c.calls if p.endswith("saveChgsubAplyList.action")][0]
        self.assertEqual(body["DET_SREG513"][0]["departmentCd"], "D1")

    def test_transfer_criteria(self):
        c = FakeShine()
        c.transfer_ok = False
        r = _run(lambda: ss.mysnu_status_apply("transfer", target="가상학과", execute=True, confirmations=["transfer_cancels_linked_programs"]), c)
        self.assertEqual(r["status"], "blocked")


class ScholarshipTest(unittest.TestCase):
    def test_reads_whitelist(self):
        c = FakeShine()
        r = _run(lambda: sc.mysnu_scholarships(year=2098), c)
        self.assertEqual(r["open_windows"][0]["kind"], "main")
        self.assertEqual(r["selections"][0]["amount"], 1000000)
        out = _dump(r)
        for secret in (FAKE_STUNO, FAKE_PHONE, "U071000013", "earnDecile"):
            self.assertNotIn(secret, out)
        self.assertIn("한국장학재단", r["national_scholarship"])
        self.assertEqual(r["calendar"]["3월"], "장학생 신청")

    def test_consent_and_declaration_handed_to_caller(self):
        c = FakeShine()
        r = _run(lambda: sc.mysnu_scholarship_apply("main", housing="자취", tuition_source="부모", reason="학비 부담", declaration="basic_livelihood"), c)
        self.assertEqual(r["status"], "preview")
        ids = [x["id"] for x in r["needs_confirmation"]]
        self.assertEqual(ids, ["consent_utilz", "declaration_basic_livelihood"])
        out = _dump(r)
        for secret in (FAKE_ACCOUNT, FAKE_ADDR, FAKE_STUNO):
            self.assertNotIn(secret, out)
        r = _run(lambda: sc.mysnu_scholarship_apply("main", housing="자취", tuition_source="부모", reason="학비 부담", declaration="basic_livelihood", execute=True, confirmations=["consent_utilz"]), c)
        self.assertEqual(r["status"], "needs_confirmation")
        self.assertNotIn("saveScalSltAplyWeb.action", c.names())
        r = _run(lambda: sc.mysnu_scholarship_apply("main", housing="자취", tuition_source="부모", reason="학비 부담", declaration="basic_livelihood", execute=True, confirmations=ids), c)
        self.assertTrue(r["executed"])
        self.assertTrue(r["verified"])
        self.assertTrue(c.consented)
        path, body = [x for x in c.calls if x[0].endswith("saveScalSltAplyWeb.action")][0]
        self.assertTrue(path.startswith("/uni//uni/"))
        # ScalSltAply: family grid untouched -> Controller.setParams("SUN", params)
        self.assertEqual(list(body), ["SUN"])
        self.assertEqual(body["SUN"]["basic"], "Y")
        self.assertEqual(body["SUN"]["progStFg"], "U002000002")
        self.assertEqual(body["SUN"]["hsngTypeFg"], "A011400002")

    def test_cancel_uses_sun_key(self):
        c = FakeShine()
        c.scal_state = "U002000002"
        c.consented = True
        r = _run(lambda: sc.mysnu_scholarship_apply("main", action="cancel", execute=True), c)
        self.assertTrue(r["executed"])
        body = [b for p, b in c.calls if p.endswith("saveScalSltAplyWeb.action")][0]
        self.assertIn("SUN", body)
        self.assertEqual(body["SUN"]["rowStatus"], "normal")

    def test_bank_missing_blocks(self):
        c = FakeShine()
        c.bank = False
        c.consented = True
        r = _run(lambda: sc.mysnu_scholarship_apply("main", housing="자취", tuition_source="부모", execute=True), c)
        self.assertEqual(r["status"], "blocked")
        self.assertIn("개인정보수정", " ".join(r["blockers"]))

    def test_simulate(self):
        r = _run(lambda: sc.mysnu_scholarship_simulate(registered_semesters=4, gpa=3.6, credits=18, income_bracket="1구간"), FakeShine())
        self.assertEqual(r["scholarships"][0]["scholarship"], "가상장학")
        with self.assertRaises(security.InputValidationError):
            _run(lambda: sc.mysnu_scholarship_simulate(registered_semesters=4, gpa=9, credits=18), FakeShine())


class UploadTest(unittest.TestCase):
    def test_multipart_body(self):
        client = object.__new__(mysnu.ShineClient)
        seen = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def geturl(self):
                return mysnu.SHINE_ORIGIN + sf.UPLOAD_URL

            def read(self, n):
                return b"<html>ok</html>"

        class Opener:
            def open(self, req, timeout=0):
                seen["req"] = req
                return Resp()

        text = client._post_multipart(Opener(), sf.UPLOAD_URL, {"attcFileNo": "G1", "masterId": "G1"}, [{"name": "a\"b.pdf", "data": b"PDFDATA"}], "attcFile")
        self.assertIn("ok", text)
        req = seen["req"]
        self.assertTrue(req.get_header("Content-type").startswith("multipart/form-data; boundary="))
        data = req.data
        self.assertIn(b'name="attcFileNo"\r\n\r\nG1\r\n', data)
        self.assertIn(b'name="attcFile"; filename="a%22b.pdf"', data)
        self.assertIn(b"PDFDATA", data)

    def test_upload_not_confirmed_stops(self):
        c = FakeShine()
        with mock.patch.object(sf, "attached_files", return_value=[]):
            with self.assertRaises(RuntimeError):
                sf.upload_attachments(c, [{"name": "x.pdf", "data": b"x"}], "P")


class ToolsAndCliTest(unittest.TestCase):
    READS = ("mysnu_status_changes", "mysnu_major_programs", "mysnu_scholarships", "mysnu_scholarship_simulate")
    ACTS = ("mysnu_status_apply", "mysnu_scholarship_apply")

    def test_tiers(self):
        for n in self.READS:
            self.assertEqual(registry.TOOL_MAP[n].access_tier, "personal-read")
        for n in self.ACTS:
            self.assertEqual(registry.TOOL_MAP[n].access_tier, "full")
            self.assertFalse(registry.TOOL_MAP[n].read_only)
        for mode in ("public", "personal-read"):
            names = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode=mode)}
            self.assertFalse(names & set(self.ACTS))
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mysnu_status_apply", "arguments": {"form": "return", "execute": True}}},
                access_mode=mode,
            )
            self.assertIn("error", resp)
        public = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="public")}
        self.assertFalse(public & set(self.READS))

    def test_mcp_full_preview(self):
        c = FakeShine()
        with mock.patch.object(mysnu, "ShineClient", return_value=c), mock.patch.object(sf, "today", return_value=FAKE_TODAY):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mysnu_status_apply", "arguments": {"form": "return"}}},
                access_mode="full",
            )
        self.assertNotIn("error", resp)
        self.assertNotIn("saveReshAplyList.action", c.names())

    def test_cli(self):
        c = FakeShine()
        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=c), mock.patch.object(sf, "today", return_value=FAKE_TODAY), redirect_stdout(out):
            rc = cli.main(["mysnu", "status-apply", "return"])
        self.assertEqual(rc, 0)
        self.assertIn("미리 보기", out.getvalue())
        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=c), mock.patch.object(sf, "today", return_value=FAKE_TODAY), redirect_stdout(out):
            cli.main(["mysnu", "scholarship-apply", "main", "--housing", "자취", "--tuition-source", "부모"])
        self.assertIn("확인 [consent_utilz]", out.getvalue())
        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=c), mock.patch.object(sf, "today", return_value=FAKE_TODAY), redirect_stdout(out):
            cli.main(["mysnu", "status"])
            cli.main(["mysnu", "scholarships", "--year", "2098"])
        self.assertIn("--form return", out.getvalue())
        self.assertIn("가상장학", out.getvalue())
        self.assertFalse(any(n.startswith("save") for n in c.names()))


if __name__ == "__main__":
    unittest.main()
