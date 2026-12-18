"""Scholarship / tuition-installment / consent / upload requests against the school's own screen code.

Each test runs an act with `execute=True` against a fake SHINE client (nothing leaves the machine) and checks the
save request is the one the screen itself builds: URL, program code, wrapper key, row keys and fixed values.
Screens: IntgrtnScalApply + ScalSltAply / LifScalAply / SOSScalApply, OutcmpScalApply, TuitPartAply,
PopPersInfoAgree, PopFileMngt. Made-up values only.
"""

from __future__ import annotations

import base64
import unittest
from unittest import mock

from snu_core import mysnu, scholarship as sc, shine_forms as sf, shine_screens, tuition

STUNO = "2099-12345"
NAME = "가학생"
TODAY = "20990105"
ACCT = "000-0000-0000"
ADDR = "가상시 가상로 1"
MAIN_URL = "/uni//uni/scho/stdw/saveScalSltAplyWeb.action"
PDF = {"name": "proof.pdf", "content_base64": base64.b64encode(b"%PDF-1.4 fake").decode()}


def _codes(groups: str) -> list[dict]:
    table = {
        "A0114": [("A011400001", "자택"), ("A011400002", "자취")],
        "U0135": [("U013500001", "부모 지원")],
        "A0169": [("A016900001", "부")],
    }
    out = []
    for g in groups.split("|"):
        for code, name in table.get(g, []):
            out.append({"grpCd": g, "cmmnCd": code, "korNm": name, "upCd": "", "usrDef1": "", "usrDef2": "Y"})
    return out


class Fake:
    """A SHINE stand-in routed by endpoint name; records (path, body, pgm) of every call."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, str]] = []
        self.uploads: list[tuple[str, dict, list]] = []
        self.window = {"aplyBussNm": "2099-1학기 장학생 신청", "aplyCtnt": "장학생 신청 (2099.01.01 ~ 2099.01.31)", "pgmSrcNm": "ScalSltAply.html",
                       "aplyScreenUrl": "U070202", "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}
        self.history: list[dict] = []
        self.consented = False
        self.state = ""  # progStFg of the existing application ("" = none)
        self.accp = "U001600004"
        self.aply_resn = "사유"
        self.nati = "C010200018"
        self.colg = 0
        self.token = {"fileToken": "t+k/1=", "errMsg": ""}
        self.outside_rows: list[dict] = [{"aplyBussNm": "가상재단 장학", "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001",
                                          "scalFoundtnCd": "F01", "scalFoundtnNm": "가상재단"}]
        self.bill = {"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "stuno": STUNO, "partCnt": "4", "totScalYn": "N",
                     "gvStYn": "Y", "gvEntrAmt": 0, "gvLsnAmt": 2_500_500, "gvSsoAmt": 0, "gvTtAmt": 2_500_500, "schregModFg": None}
        self.part_applied = False
        self.part_open = True

    # --- helpers
    def bodies(self, name: str) -> list[dict]:
        return [b for p, b, _ in self.calls if p.endswith("/" + name)]

    def pgms(self, name: str) -> list[str]:
        return [g for p, _, g in self.calls if p.endswith("/" + name)]

    def upload(self, path, fields, files, *, file_field="attcFile"):
        self.uploads.append((path, dict(fields), list(files)))
        return "<html>ok</html>"

    def call(self, path: str, body: dict, pgm: str, **kw) -> dict:  # noqa: C901 - a router
        self.calls.append((path, body, pgm))
        n = path.rsplit("/", 1)[1].split("?")[0].replace(".action", "")
        snu = body.get("SNU") if isinstance(body.get("SNU"), dict) else {}
        if n == "findWebUserInfo":
            return {"USER_INFO": [{"loginUserNo": STUNO, "loginUserId": "fake", "userFg": "C020100008", "userNm": NAME}]}
        if n == "findWebUserAuthInfo":
            return {"X": [{"userNo": STUNO, "posiDeptCd": "D0", "posiBreuCd": "B0", "posiDeptNm": "가상학과", "hoofStFg": "H1", "roleCd": "R1"}]}
        if n == "findUserRepRoleList":
            return {"USER_REP_ROLE_LIST": [{"roleCd": "R1"}]}
        if n == "findWebNofltComMultiCd":
            return {"WebCommCd": _codes(snu["grpCdList"])}
        if n == "findUniCommonDefaultSchaffSche":
            return {"GRD_COMM000": {"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "bdegrSystemFg": "U000100001"}}
        if n == "findUniCommonSchaffScheList":
            return {"L": [{"schaffScheYn": "Y" if self.part_open else "N", "schaffScheKorNm": "분납 신청", "frDt": "20990101", "toDt": "20990110"}]}
        if n == "findGnrAplyPsbl":
            return {"GRD_COMM450": [self.window] if self.window else []}
        if n == "findGnrAplyMngt":
            return {"GRD_COMM330": self.history}
        if n == "findGnrCerteCfmDocIssuMyInfo":
            return {"L": [{"natiFg": self.nati, "schregFg": "U030200001"}]}
        if n == "finConsntMngtFgChk":
            return {"L": [{"consntYn": "Y" if self.consented else "N", "persInfoConsntMngtFg": "C018300001"}]}
        if n == "findUtilzOffer":
            return {"L": [{"persInfoConsntMngtFg": "C018300001", "utilz": 1, "offer1": 1, "consntNeceUtilzYn": "Y", "consntNeceOfferYn1": "N"}]}
        if n == "findPrgmPersInfoAgreeCtntList":
            return {"L": [{"persInfoConsntOrginlNo": "9", "colectAndUtilizPurp": "장학 심사"}]}
        if n == "findPersInfoApplyOrginlCtnt":
            if snu.get("strPersInfoConsntTypeFg") == "C017900001":
                return {"L": [{"persInfoFgNm": "필수", "colectItemList": "이름 학번\n연락처", "concBussList": "장학", "lawordAndBasiCtnt": ""}]}
            return {"L": [{"offerBreuNm": "가상재단", "offerItemList": "이름 학번", "offerPurp": "선발"}]}
        if n.startswith("insertPersInfoAgree"):
            self.consented = True
            return {}
        if n == "issueFileToken":
            if isinstance(self.token, Exception):
                raise self.token
            return {"FILE_TOKEN": [self.token]}
        if n == "findFileMngt":
            return {"GRD_SSTM040": [{"orginlFileNm": "proof.pdf"}]} if self.uploads else {"GRD_SSTM040": []}
        if n == "findFileCtnt":
            return {"GRD_SSTM040": [{"fileCtnt": "proof.pdf 외 0건"}]}
        # --- scholarship sub-screens
        if n == "findScalSltAplyWebDay":
            return {"L": [{"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "toDay": TODAY, "cnt": 1, "progCnt": 1, "colgCnt": self.colg}]}
        if n == "findStuInfoCnt":
            return {"L": [{"warnCnt": 0, "stuCnt": 0, "shtmYn": "N"}]}
        if n in ("findScalSltAplyWebCnt", "findLaborScalAplyWebCnt"):
            return {"L": [{"cnt": 1 if self.state else 0}]}
        if n == "findScalSltAplyWebStdInfo":
            return {"L": [{"natiFg": "C010200018", "bankFg": "B1", "bacctNo": ACCT, "depotrNm": NAME, "currAddrZipNo": "00000", "currAddr": ADDR,
                           "currDetaAddr": "1호", "stuno": STUNO, "bdegrSystemFg": "U000100001", "hsngTypeFg": None, "fatherHinsAmt": None}]}
        if n in ("findScalSltAplyWeb", "findLifScalAplyWeb", "findSOSScalApplyWeb"):
            return {"DET": [{"progStFg": self.state, "accpStFg": self.accp, "schyy": "2099", "shtmFg": "U000200001", "natiFg": "C010200018",
                             "bankFg": "B1", "bacctNo": ACCT, "depotrNm": NAME, "currAddrZipNo": "00000", "currAddr": ADDR, "currDetaAddr": "1호",
                             "hsngTypeFg": "A011400001", "schexpSuppFg": "U013500001", "aplyResn": self.aply_resn, "attachNo": None,
                             "guardPsnZipNo": None, "fatherHinsAmt": 0, "motherHinsAmt": 12, "bdegrSystemFg": "U000100001"}]}
        if n in ("saveScalSltAplyWeb", "saveLifScalAplyWeb", "saveSOSScalApplyWeb"):
            row = body.get("SUN") or body.get("SNU")
            mode = row.get("rowStatus") if n == "saveScalSltAplyWeb" else row.get("saveMode")
            self.state = {"update": "U002000002", "normal": "U002000001", "delete": ""}.get(mode, self.state)
            return {"success": ["처리되었습니다."]}
        # --- outside
        if n == "findOutcmpScalApplyPsblListWeb":
            return {"L": self.outside_rows}
        if n == "findOutcmpScalApplyHstrlListWeb":
            if "scalFoundtnCd" in snu:
                return {"L": [dict(self.outside_rows[0], progStFg=self.state, accpStFg=self.accp, isPast="1", attachNo="A1")]} if self.state else {"L": []}
            return {"L": [dict(self.outside_rows[0], progStFg=self.state)]} if self.state else {"L": []}
        if n == "findScalFoundtnReg":
            return {"L": [{"scalFoundtnNm": "가상재단", "submDocCtnt": ""}]}
        if n == "findOutcmpScalApplyCntWeb":
            return {"L": [{"cnt": 1 if self.state else 0}]}
        if n == "saveOutcmpScalApplyWeb":
            ev = body["SNU"]["evntMode"]
            self.state = {"aply": "U002000002", "cancel": "U002000001", "delete": ""}[ev]
            return {"success": ["ok"]}
        # --- tuition
        if n == "findRegObjCtntInqList":
            return {"GRD_ENRO200": [self.bill]}
        if n == "findTuitPartAplyList":
            return {"GRD_ENRO220": [{"partAplyDt": "20990102", "partCnt": 4}]} if self.part_applied else {"GRD_ENRO220": []}
        if n == "findTuitNotiDocPrn03":
            return {"SNU": None}
        if n == "saveTuitPartAplyList":
            self.part_applied = body["MSV_ENRO200"]["rowStatus"] == "insert"
            return {}
        return {}


def _run(fn, c):
    with mock.patch.object(mysnu, "ShineClient", return_value=c), mock.patch.object(sf, "today", return_value=TODAY):
        return fn()


def _apply(c, kind, **kw):
    return _run(lambda: sc.mysnu_scholarship_apply(kind, execute=True, **kw), c)


class SearchRowTest(unittest.TestCase):
    def test_main_search_rows_are_addrow_rows(self):
        c = Fake()
        c.consented = True
        _apply(c, "main", housing="자택", tuition_source="부모", reason="학비")
        day = c.bodies("findScalSltAplyWebDay.action")[0]["SNU"]
        self.assertEqual(shine_screens.missing_keys("ScalSltAply", "dFrmSreg101", day), [])
        self.assertEqual(day["rowStatus"], "insert")  # rowStatus "" makes SHINE answer its error page
        self.assertEqual(day["searchDetaBussCd"], "A0057")
        self.assertEqual((day["searchSchyy"], day["searchStdno"]), ("2099", STUNO))
        cnt = c.bodies("findScalSltAplyWebCnt.action")[0]["SNU"]
        self.assertEqual((cnt["today"], cnt["searchKorNm"], cnt["searchSussNm"]), (TODAY, NAME, "가상학과"))
        info = c.bodies("findScalSltAplyWebStdInfo.action")[0]["SNU"]
        self.assertEqual(info["rowStatus"], "insert")
        # the hub's own reads carry S050202; the sub-screen's carry the window's aplyScreenUrl
        self.assertEqual(set(c.pgms("findGnrAplyPsbl.action")), {"S050202"})
        for name in ("findScalSltAplyWebDay.action", "findScalSltAplyWebCnt.action", "findScalSltAplyWebStdInfo.action", "saveScalSltAplyWeb.action"):
            self.assertEqual(set(c.pgms(name)), {"U070202"}, name)

    def test_missing_window_value_is_left_out_like_undefined(self):
        c = Fake()
        c.consented = True
        del c.window["detaShtmFg"]
        _apply(c, "main", housing="자택", tuition_source="부모", reason="학비")
        day = c.bodies("findScalSltAplyWebDay.action")[0]["SNU"]
        self.assertNotIn("searchDetaShtmFg", day)


class MainFormTest(unittest.TestCase):
    def test_apply_body_is_sun_row(self):
        c = Fake()
        r = _apply(c, "main", housing="자취", tuition_source="부모", reason="학비", declaration="basic_livelihood",
                   confirmations=["consent_utilz", "declaration_basic_livelihood"])
        self.assertTrue(r["executed"], r)
        self.assertFalse(r["request_verified"])
        self.assertIn("실제 전송", r["request_note"])
        (path, body, pgm), = [x for x in c.calls if x[0].endswith("saveScalSltAplyWeb.action")]
        self.assertEqual((path, pgm, list(body)), (MAIN_URL, "U070202", ["SUN"]))
        row = body["SUN"]
        self.assertEqual((row["rowStatus"], row["progStFg"], row["aplyDt"], row["progStFgNm"]), ("update", "U002000002", TODAY, "작성중"))
        self.assertEqual((row["scalAplyMthdFg"], row["persInfoOfferConsntYn"], row["adminCheck"]), ("U071200001", "N", ""))
        self.assertEqual((row["nation"], row["north"], row["basic"]), ("N", "N", "Y"))
        self.assertEqual((row["guardPsnZipNo"], row["guardPsnAddr"]), ("", ""))  # $("#x").val() of empty inputs
        for k in ("ptjobMmIncAmt", "fatherHinsAmt", "motherHinsAmt", "fatherPropTax", "motherPropTax"):
            self.assertEqual(row[k], 0, k)
        self.assertEqual(row["hsngTypeFg"], "A011400002")
        # consent: saved through the hub's popup (S050202 -> the Msg variant), before the save
        (cpath, cbody, cpgm), = [x for x in c.calls if "insertPersInfoAgree" in x[0]]
        self.assertTrue(cpath.endswith("insertPersInfoAgreeCtntListMsg.action"))
        self.assertEqual(cpgm, "S050202")
        self.assertEqual(cbody["SNU"]["utilzChk"], "Y")
        self.assertEqual(cbody["SNU"]["offerChk1"], "N")
        self.assertEqual(c.pgms("finConsntMngtFgChk.action")[0], "S050202")
        self.assertEqual(c.bodies("finConsntMngtFgChk.action")[0]["SNU"]["strPersNo"], "")

    def test_reason_required_like_the_screen(self):
        c = Fake()
        c.consented = True
        r = _apply(c, "main", housing="자택", tuition_source="부모")
        self.assertEqual(r["status"], "needs_input")
        self.assertIn("reason", " ".join(r["missing"]))

    def test_cancel_sends_only_what_the_cancel_path_adds(self):
        c = Fake()
        c.state = "U002000002"
        c.history = [dict(c.window, aplyFgNm="장학생")]
        c.window = None
        r = _apply(c, "main", action="cancel")
        self.assertTrue(r["executed"], r)
        (path, body, pgm), = [x for x in c.calls if x[0].endswith("saveScalSltAplyWeb.action")]
        self.assertEqual((path, pgm, list(body)), (MAIN_URL, "U070202", ["SUN"]))
        row = body["SUN"]
        self.assertEqual(row["rowStatus"], "normal")
        self.assertEqual((row["scalAplyMthdFg"], row["persInfoOfferConsntYn"]), ("U071200001", "N"))
        self.assertNotIn("nation", row)
        self.assertNotIn("fatherPropTax", row)
        self.assertIsNone(row["guardPsnZipNo"])  # untouched on cancel
        self.assertFalse(c.bodies("insertPersInfoAgreeCtntListMsg.action"))

    def test_delete_goes_through_the_full_save_path(self):
        c = Fake()
        c.state = "U002000001"
        c.consented = True
        r = _apply(c, "main", action="delete")
        self.assertTrue(r["executed"], r)
        row = c.bodies("saveScalSltAplyWeb.action")[0]["SUN"]
        self.assertEqual(row["rowStatus"], "delete")
        self.assertEqual((row["nation"], row["fatherPropTax"], row["motherHinsAmt"], row["guardPsnZipNo"]), ("N", 0, 12, ""))

    def test_gs_window_blocks_korean_only(self):
        c = Fake()
        c.consented = True
        c.window["aplyScreenUrl"] = "U070219"
        r = _apply(c, "main", housing="자택", tuition_source="부모", reason="x")
        self.assertEqual(r["status"], "blocked")
        c2 = Fake()
        c2.consented = True
        c2.nati = "C010200099"
        c2.window["aplyScreenUrl"] = "U070219"
        r2 = _apply(c2, "main", housing="자택", tuition_source="부모", reason="x")
        self.assertTrue(r2["executed"], r2)
        self.assertEqual(set(c2.pgms("saveScalSltAplyWeb.action")), {"U070219"})
        c3 = Fake()
        c3.consented = True
        _apply(c3, "main", housing="자택", tuition_source="부모", reason="x")
        self.assertFalse(c3.bodies("findGnrCerteCfmDocIssuMyInfo.action"))

    def test_guardian_workplace_is_not_a_main_form_field(self):
        c = Fake()
        c.consented = True
        with self.assertRaises(Exception):
            _apply(c, "main", housing="자택", tuition_source="부모", reason="x", guardian={"workplace": "가상회사"})


class LivingFormTest(unittest.TestCase):
    def _win(self, c, name, url="U070207"):
        c.window = {"aplyBussNm": name, "aplyCtnt": name, "pgmSrcNm": "LifScalAply.html", "aplyScreenUrl": url,
                    "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}
        c.consented = True

    def test_support_apply_with_attachment(self):
        c = Fake()
        self._win(c, "생활지원장학")
        c.colg = 1
        r = _apply(c, "living", housing="자택", reason="생활비가 필요해", attachments=[PDF], allow_arbitrary_local=False)
        self.assertTrue(r["executed"], r)
        # PopFileMngt: a token per file, asked with the sub-screen's program, then the upload URL carries it
        self.assertEqual(c.bodies("issueFileToken.action"), [{"SNU": {"pgmCd": "U070207"}}])
        (upath, fields, files), = c.uploads
        self.assertEqual(upath, sf.UPLOAD_URL + "&fileToken=t%2Bk%2F1%3D")
        self.assertEqual(list(fields), ["attcFileNo", "masterId", "pgtFlag", "outSidDvs"])
        self.assertEqual(fields["attcFileNo"], fields["masterId"])
        self.assertEqual((fields["pgtFlag"], fields["outSidDvs"]), ("2nd", ""))
        mngt = c.bodies("findFileMngt.action")[0]["SNU"]
        self.assertEqual(mngt, {"rowStatus": "insert", "attcFileNo": fields["attcFileNo"], "masterId": fields["attcFileNo"]})
        (path, body, pgm), = [x for x in c.calls if x[0].endswith("saveLifScalAplyWeb.action")]
        self.assertEqual((path, pgm, list(body)), ("/uni/uni/scho/stdw/saveLifScalAplyWeb.action", "U070207", ["SNU"]))
        row = body["SNU"]
        self.assertEqual((row["saveMode"], row["progStFg"], row["scalBussFg"], row["scalAplyMthdFg"], row["scalCd"]),
                         ("update", "U002000002", "U070100005", "U071200001", "AB0031"))
        self.assertEqual((row["persInfoOfferConsntYn"], row["hacctDffcltyYn"]), ("N", "N"))
        self.assertEqual((row["guardPsnZipNo"], row["guardPsnAddr"]), ("", ""))
        self.assertEqual(row["attachNo"], fields["attcFileNo"])
        self.assertEqual(row["attachNm"], "proof.pdf 외 0건")  # what findFileCtnt says, as the screen shows it
        self.assertEqual((row["aplyDt"], row["aplyResn"]), (TODAY, "생활비가 필요해"))
        search = c.bodies("findLaborScalAplyWebCnt.action")[0]["SNU"]
        self.assertEqual(shine_screens.missing_keys("LifScalAply", "dFrmSreg101", search), [])
        self.assertEqual((search["searchDetaBussCd"], search["searchScalCd"], search["strScalAplyMthdFg"], search["rowStatus"]),
                         ("A0206", "AB0031", "U071200001", "insert"))

    def test_support_without_file_needs_input(self):
        c = Fake()
        self._win(c, "생활지원장학")
        c.colg = 1
        r = _apply(c, "living", housing="자택", reason="x")
        self.assertEqual(r["status"], "needs_input")
        self.assertFalse(c.uploads)

    def test_hope_second_round_dup_check_and_fixed_reason(self):
        c = Fake()
        self._win(c, "생활비월정2차")
        r = _apply(c, "living", housing="자택")
        self.assertTrue(r["executed"], r)
        dup = c.bodies("findLaborScalAplyWebCnt.action")[0]["SNU"]
        self.assertEqual(dup, {"searchSchyy": "2099", "searchShtmFg": "U000200001", "searchDetaShtmFg": "U000300001", "searchScalBussFg": "U070100005",
                               "strScalAplyMthdFg": "U071200001", "searchStdno": STUNO, "searchScalCd": "AB0009"})
        row = c.bodies("saveLifScalAplyWeb.action")[0]["SNU"]
        self.assertEqual((row["scalAplyMthdFg"], row["scalCd"]), ("U071200004", "AB0009"))
        self.assertEqual(row["aplyResn"], "선한인재장학금은 신청사유를 작성하지 않아도 신청됩니다.")
        c2 = Fake()
        self._win(c2, "생활비월정1차")
        with self.assertRaises(Exception):  # the screen locks the reason box for these windows
            _apply(c2, "living", housing="자택", reason="사유")

    def test_cancel_and_delete_modes(self):
        for action, state, mode in (("cancel", "U002000008", "normal"), ("delete", "U002000001", "delete")):
            c = Fake()
            self._win(c, "생활비월정1차")
            c.state = state
            r = _apply(c, "living", action=action)
            self.assertTrue(r["executed"], (action, r))
            row = c.bodies("saveLifScalAplyWeb.action")[0]["SNU"]
            self.assertEqual(row["saveMode"], mode)
            self.assertEqual((row["currAddrZipNo"], row["guardPsnAddr"]), ("00000", ""))


class EmergencyFormTest(unittest.TestCase):
    def _win(self, c):
        c.window = {"aplyBussNm": "긴급구호장학", "aplyCtnt": "긴급구호", "pgmSrcNm": "SOSScalApply.html", "aplyScreenUrl": "U070220",
                    "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}
        c.consented = True

    def test_apply(self):
        c = Fake()
        self._win(c)
        r = _apply(c, "emergency", housing="자택", reason="갑자기 어려워졌어")
        self.assertTrue(r["executed"], r)
        (path, body, pgm), = [x for x in c.calls if x[0].endswith("saveSOSScalApplyWeb.action")]
        self.assertEqual((path, pgm, list(body)), ("/uni/uni/scho/stdw/saveSOSScalApplyWeb.action", "U070220", ["SNU"]))
        row = body["SNU"]
        self.assertEqual((row["saveMode"], row["scalBussFg"], row["scalCd"], row["scalAplyMthdFg"], row["progStFg"]),
                         ("update", "U070100001", "AE0046", "U071200001", "U002000002"))
        self.assertNotIn("guardPsnZipNo", row)  # SOSScalApply only refreshes the residence address inputs
        search = c.bodies("findLaborScalAplyWebCnt.action")[0]["SNU"]
        self.assertEqual(shine_screens.missing_keys("SOSScalApply", "dFrmSreg101", search), [])
        self.assertEqual((search["strScalCd"], search["searchScalCd"], search["searchScalBussFg"]), ("AE0046", "AE0046", "U070100001"))

    def test_cancel_needs_received_state(self):
        c = Fake()
        self._win(c)
        c.state, c.accp = "U002000002", "U001600003"
        r = _apply(c, "emergency", action="cancel")
        self.assertEqual(r["status"], "blocked")
        c2 = Fake()
        self._win(c2)
        c2.state = "U002000002"
        r2 = _apply(c2, "emergency", action="cancel")
        self.assertTrue(r2["executed"], r2)
        self.assertEqual(c2.bodies("saveSOSScalApplyWeb.action")[0]["SNU"]["saveMode"], "normal")

    def test_guardian_rejected(self):
        c = Fake()
        self._win(c)
        with self.assertRaises(Exception):
            _apply(c, "emergency", housing="자택", reason="x", guardian={"name": "보호자"})


class OutsideFormTest(unittest.TestCase):
    def test_apply_new(self):
        c = Fake()
        r = _apply(c, "outside")
        self.assertTrue(r["executed"], r)
        (path, body, pgm), = [x for x in c.calls if x[0].endswith("saveOutcmpScalApplyWeb.action")]
        self.assertEqual((path, pgm), ("/uni/uni/scho/stdw/saveOutcmpScalApplyWeb.action", "S050203"))
        self.assertEqual(body["SNU"], {"attachNo": "", "rowStatus": "insert", "stuno": STUNO, "schyy": "2099", "shtmFg": "U000200001",
                                       "detaShtmFg": "U000300001", "scalBussFg": "U070100002", "scalAplyMthdFg": "U071200001", "scalFoundtnCd": "F01",
                                       "saveMode": "insert", "evntMode": "aply", "progStFg": "U002000002", "aplyDt": TODAY})
        found = c.bodies("findScalFoundtnReg.action")[0]["SNU"]
        self.assertEqual(shine_screens.missing_keys("OutcmpScalApply", "dFrmSreg101", found), [])
        self.assertEqual((found["strUnivCd"], found["strSustCd"], found["strSchregFg"], found["strType"], found["strUseYn"], found["rowStatus"]),
                         ("B0", "D0", "H1", "search", "Y", "insert"))

    def test_cancel_and_delete(self):
        c = Fake()
        c.state = "U002000002"
        r = _apply(c, "outside", action="cancel")
        self.assertTrue(r["executed"], r)
        row = c.bodies("saveOutcmpScalApplyWeb.action")[0]["SNU"]
        self.assertEqual((row["saveMode"], row["evntMode"], row["progStFg"], row["aplyDt"]), ("update", "cancel", "U002000001", ""))
        c2 = Fake()
        c2.state, c2.accp = "U002000002", "U001600001"
        self.assertEqual(_apply(c2, "outside", action="cancel")["status"], "blocked")
        c3 = Fake()
        c3.state = "U002000001"
        self.assertTrue(_apply(c3, "outside", action="delete")["executed"])
        row = c3.bodies("saveOutcmpScalApplyWeb.action")[0]["SNU"]
        self.assertEqual((row["saveMode"], row["evntMode"], row["progStFg"]), ("update", "delete", "U002000001"))


class ConsentTest(unittest.TestCase):
    def test_html_conversion_follows_first_row(self):
        form = {
            "_orig_no": "9",
            "_rows": {"utilz": [{"colectItemList": "a b\nc", "concBussList": "", "lawordAndBasiCtnt": "x y"}, {"colectItemList": "d e", "concBussList": "p q"}],
                      "offer1": [{"offerItemList": "o p"}]},
        }
        url, body = sf.consent_save_request("U031014", form, {"consent_utilz"})
        self.assertTrue(url.endswith("/insertPersInfoAgreeCtntList.action"))
        utilz = body["MSV_BSNS111_UTILZ"]
        self.assertEqual(utilz[0]["colectItemList"], "a&nbsp;b<br>c")
        self.assertEqual(utilz[1]["concBussList"], "p q")  # first row's concBussList is empty -> the popup converts none
        self.assertEqual(utilz[0]["lawordAndBasiCtnt"], "x&nbsp;y")
        self.assertEqual(body["MSV_BSNS111_OFFER1"][0]["offerItemList"], "o&nbsp;p")
        self.assertEqual(body["MSV_BSNS111_UNIQ"], [])
        self.assertEqual(body["SNU"], {"persInfoConsntOrginlNo": "9", "pgmCd": "U031014", "utilzChk": "Y", "offerChk1": "N"})
        self.assertEqual(sorted(body), sorted(["MSV_BSNS111_" + x for x in ("UNIQ", "UTILZ", "OFFER1", "OFFER2", "OFFER3", "OFFER4", "OFFER5")] + ["SNU"]))
        self.assertTrue(sf.consent_save_request("S050202", form, set())[0].endswith("/insertPersInfoAgreeCtntListMsg.action"))


class UploadTokenTest(unittest.TestCase):
    def test_token_refused_stops_before_upload(self):
        c = Fake()
        c.token = {"fileToken": "", "errMsg": "업로드 한도를 넘었습니다."}
        with self.assertRaises(RuntimeError):
            sf.upload_attachments(c, [{"name": "x.pdf", "data": b"x"}], "U031014")
        self.assertFalse(c.uploads)

    def test_token_failure_uploads_with_empty_token(self):
        c = Fake()
        c.token = ValueError("boom")
        group, names = sf.upload_attachments(c, [{"name": "x.pdf", "data": b"x"}], "U031014", attc_no="G-1234567")
        self.assertEqual(group, "G-1234567")
        self.assertEqual(c.uploads[0][0], sf.UPLOAD_URL + "&fileToken=")
        self.assertEqual(c.pgms("issueFileToken.action"), ["U031014"])


class TuitionInstallmentTest(unittest.TestCase):
    def _go(self, c, action="apply", **kw):
        with mock.patch.object(mysnu, "ShineClient", return_value=c):
            return tuition.tuition_installment(action, client=c, execute=True, **kw)

    def test_apply_body(self):
        c = Fake()
        r = self._go(c, reason="가계 사정", guardian_consent=True)
        self.assertTrue(r["executed"], r)
        self.assertFalse(r["request_verified"])
        (path, body, pgm), = [x for x in c.calls if x[0].endswith("saveTuitPartAplyList.action")]
        self.assertEqual((path, pgm, sorted(body)), ("/uni/uni/enro/eweb/saveTuitPartAplyList.action", "S020201", ["MSV_ENRO200", "MSV_ENRO230"]))
        head = body["MSV_ENRO200"]
        self.assertEqual((head["rowStatus"], head["partAplyResn"], head["gvTtAmt"]), ("insert", "가계 사정", 2_500_500))
        parts = body["MSV_ENRO230"]
        self.assertEqual([p["partSeq"] for p in parts], [1, 2, 3, 4])
        self.assertEqual([p["partTtAmt"] for p in parts], [625000, 625000, 625000, 625500])
        self.assertEqual(set(parts[0]), {"schyy", "shtmFg", "detaShtmFg", "stuno", "partSeq", "partEntrAmt", "partLsnAmt", "partSsoAmt", "partTtAmt", "recivYn", "rowStatus"})
        self.assertEqual(c.bodies("findRegObjCtntInqList.action")[0]["GRD_ENRO200"]["strStuno"], STUNO)
        sched = c.bodies("findUniCommonSchaffScheList.action")[0]["SNU"]
        self.assertEqual(sched["strDetaBussCd"], "A0111")

    def test_cancel_body(self):
        c = Fake()
        c.part_applied = True
        r = self._go(c, "cancel")
        self.assertTrue(r["executed"], r)
        body = c.bodies("saveTuitPartAplyList.action")[0]
        self.assertEqual(body["MSV_ENRO200"]["rowStatus"], "delete")
        self.assertNotIn("partAplyResn", body["MSV_ENRO200"])
        self.assertEqual(body["MSV_ENRO230"][0], {"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "stuno": STUNO, "recivYn": "N", "rowStatus": "delete"})

    def test_closed_window_and_readmission_block(self):
        c = Fake()
        c.part_open = False
        r = self._go(c, reason="x", guardian_consent=True)
        self.assertEqual(r["status"], "not_allowed")
        self.assertIn("기간", r["message"])
        c2 = Fake()
        c2.bill["schregModFg"] = "U030300036"
        self.assertEqual(self._go(c2, reason="x", guardian_consent=True)["status"], "not_allowed")
        for cc in (c, c2):
            self.assertFalse(cc.bodies("saveTuitPartAplyList.action"))


if __name__ == "__main__":
    unittest.main()
