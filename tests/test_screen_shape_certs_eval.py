"""Request shapes of the certificate, course-evaluation and survey acts, checked against the school pages.

Each expectation below comes from reading the page's own code (no live send):
- 전자증명서 발급: /shine/uni/cer/icis/TsaStdStaffFgChoice.html (inline script)
- 인터넷 우편신청: /shine/uni/cer/icis/StdStaffFgChoicePst.html + StdStaffFgChoicePst.js
- 강의평가: /shine/uni/cour/appr/LtApprRunReg.html, 강의조교 평가: LtAssistAppr.html (inline scripts)
- 강좌설문: /shine/uni/comm/srvy/SrvyListInq.js -> SrvyRsch.html + SrvyRsch.js

All values are made up; nothing here talks to a network.
"""

from __future__ import annotations

import json
import unittest

from snu_core import certificates as cert
from snu_core import lecture_eval as le
from snu_core import security

SSFC = "/cer/icis/ssfc/"
CTIS = "/cer/ctis/ctis/"
ICAI = "/cer/icis/icai/"
FAKE_STUNO = "2099-12345"
WRITES = ("findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveTsaCerteStuInfo.action",
          "saveCerteStuPstInfo.action", "saveLtApprRunRegStd.action", "fixLtApprRunRegStd.action",
          "saveLtAssistApprStd.action", "saveSrvyRsch.action")


class Fake:
    """Answers from a path -> value map (callables get the client); records every call."""

    def __init__(self, data):
        self.data = data
        self.calls: list[tuple[str, dict, str]] = []

    def call(self, path, body, pgm, **kw):
        self.calls.append((path, json.loads(json.dumps(body)), pgm))
        v = self.data.get(path, {})
        if callable(v):
            v = v(self)
        return json.loads(json.dumps(v))

    def names(self):
        return [p.rsplit("/", 1)[-1] for p, _b, _g in self.calls]

    def body(self, name):
        return [b for p, b, _g in self.calls if p.endswith(name)][-1]

    def pgm(self, name):
        return [g for p, _b, g in self.calls if p.endswith(name)][-1]


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------

PROFILE = {
    "stuno": FAKE_STUNO, "rpstPersNo": "P0000000", "userFg": cert.STUDENT, "schregFg": "U030100001", "stdFg": "U030200001",
    "progCorsFg": "C013300001", "progCorsFgNm": "학사과정", "univsCd": "U0000", "departmentCd": "D0000", "mjCd": "M0000",
    "korName": "가상학생", "engNm": "GASANG HAKSAENG", "aplytTelno": "02-000-0000", "aplytHandpNo": "010-0000-0000",
    "aplytEmail": "nobody@example.invalid", "eStuno": "E0", "oldGubun": "N", "schregModFg": "U030300004", "shyr": "3",
    "grdtDt": "9999.99.99", "grdtRank": None, "dayngtFg": "C013200001", "prcorsYn": "N",
}


def _cert(code, name, eng="Y"):
    return {"certCd": code, "certKorNm": name, "engCertIssuObjYn": eng, "korIssuAmt": 0, "engIssuAmt": 0}


def cert_data(profile=None, certe_info=None, outsid=None, basket=None, saved=None, **over):
    data = {
        SSFC + "findStuInfoGubun.action": {"GRD_CERT004": [{"stunoDept": f"{FAKE_STUNO}|D0000|%"}]},
        SSFC + "findStuInfoGubunDsp.action": {"GRD_CERT004": [dict(PROFILE, **(profile or {}))]},
        SSFC + "findStuLmtInfo.action": {"GRD_CERT004": [{"issuYn": "Y"}]},
        SSFC + "findStuBookEai.action": {"EAI_INFO": [{"cnt": "0"}]},
        SSFC + "findStuLendTtAmtInfo.action": {"GRD_CERT004": [{"cnt": 0}]},
        SSFC + "findCerteCdRegList.action": {"GRD_CERT001": [_cert("03", "재적증명서"), _cert("19", "학적부사본", eng="N")]},
        "/cer/bsim/ctcr/findCertCondList.action": {"WSD_CERT015": []},
        CTIS + "findCerteInfo.action": {"WSD_CERTINFO": [certe_info if certe_info is not None else
                                                         {"avgMrks": 2.36, "ttPnt": 70, "stuTot": 0, "schyy": "20991"}]},
        CTIS + "findCerteStuInfo3.action": {"WSD_CERTINFO": [{"schyyShtmFg": "2099년 1학기"}]},
        CTIS + "findCerteStuInfo4.action": {"WSD_CERTINFO": [{"schregModDt": "(2099. 8. 14.)"}]},
        CTIS + "findOutsidSchaffFList.action": {"SREG601": outsid},
        ICAI + "findInetCertAplyIssuElList.action": {"GRD_CERT005": []},
        ICAI + "findInetCertAplyIssuPstList.action": {"GRD_CERT002": []},
        SSFC + "findCerteCdRegTmpList.action": {"GRD_CERT002": basket if basket is not None else [{"certCdTmp": "03", "korCntTmp": 1, "korIssuAmtTmp": 0}]},
        SSFC + "findCertePstKorAmt.action": {"GRD_CERT004": [{"amt": 4000}]},
        SSFC + "findCerteSealAmt.action": {"GRD_CERT004": [{"amt": 500}]},
        SSFC + "findCertePstOutList.action": {"GRD_CERT004": [
            {"frnZipAmtCd": "R1", "zipFgNm": "EMS", "zipZoneNm": "1지역", "zipZoneDesct": "가상국", "zipAmt": 20000, "useYn": "Y"}]},
        "/com/noflt/findWebNofltComMultiCd.action": {"WebCommCd": [{"grpCd": "C0102", "cmmnCd": "ZZ", "korNm": "가상국"}]},
    }
    if saved is not None:
        data[SSFC + "saveTsaCerteStuInfo.action"] = lambda _c: saved.update(done=True) or {}
        data[SSFC + "saveCerteStuPstInfo.action"] = lambda _c: saved.update(done=True) or {}
    data.update(over)
    return data


# Keys the electronic page's basket call sends for a student (dGridCert002.find).
E_TMP_KEYS = {
    "strStuno", "rpstPersNo", "schregFg", "corsFg", "progCorsFgNm", "rankNm", "prizeNm", "shyrCeteNm", "shyrCeastNm",
    "shyrCeastReshNm", "shyrCeastDay", "dayngtFgNm", *[f"optVal{i}" for i in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16)],
    "issuUseFg", "issuUseFgNm", "dayngtFgYn", "prcorsGubun", "basi40Mrks", "basi45Mrks", "specifyMrks",
    "originalMarkYn", "juMinMarkYn", "pctScor", "streStuno",
}
# Keys of the electronic application (saveTsaCerteStuInfo) for a student; the 대외학사 pair only with data.
E_SAVE_KEYS = {
    "strStuno", "rpstPersNo", "schregFg", "corsFg", "progCorsFgNm", "stdFg", "userFg", "univsCd", "departmentCd",
    "certeIssuMthdFg", "aplytTelno", "aplytHandpNo", "aplytEmail", "aplytNm", "dayngtFgYn", "prizeNm", "shyrCeteNm",
    "rankNm", "dayngtFgNm", "dayngtFg", "shyrCeastNm", "shyrCeastReshNm", "shyrCeastDay", "prcorsGubun", "strFileNm",
    "issuUseFg", "issuUseFgNm", "optVal15", "STUNO", "SCHYY_SHTM_FG", "strPgmCd", "streStuno",
}
# Keys of the postal basket call (StdStaffFgChoicePst.js dGridCert002.find, student branch).
P_TMP_KEYS = {
    "strStuno", "rpstPersNo", "schregFg", "corsFg", "progCorsFgNm", "rankNm", "prizeNm", "shyrCeteNm", "shyrCeastNm",
    "shyrCeastReshNm", "shyrCeastDay", "dayngtFgNm", *[f"optVal{i}" for i in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13)],
    "dayngtFgYn", "prcorsYn", "prcorsGubun", "basi40Mrks", "basi45Mrks", "specifyMrks", "originalMarkYn", "juMinMarkYn", "pctScor",
}
# Keys of the postal application (완료 button), domestic, without attachment.
P_SAVE_KEYS = {
    "strStuno", "rpstPersNo", "schregFg", "corsFg", "progCorsFgNm", "stdFg", "userFg", "univsCd", "departmentCd", "mjCd",
    "certeIssuMthdFg", "aplytTelno", "aplytHandpNo", "aplytEmail", "aplytNm", "dayngtFgYn", "prizeNm", "shyrCeteNm",
    "rankNm", "dayngtFgNm", "dayngtFg", "shyrCeastNm", "shyrCeastReshNm", "shyrCeastDay", "prcorsYn", "prcorsGubun",
    "zipGubun", "accptPsnNm", "remitPsnNm", "zipNo", "accptPsnAddr", "accptPsnTelno", "accptPsnHandpNo",
    "accptPsnEmail", "sealngShts", "sealngAmt", "aplytNmVw", "aplytEmailVw", "aplytTelnoVw", "aplytHandpNoVw",
    "cerAmtTot", "sealTotAmt", "pstAmt", "zipSendAmt", "zipRemk", "frnAddrCounFg",
}
RCP = {"name": "받는사람", "zip": "00000", "address": "가상시 가상로 1", "detail": "1호", "phone": "02-000-0000",
       "mobile": "010-0000-0000", "email": "nobody@example.invalid"}


class PrintedMarksTest(unittest.TestCase):
    """석차·포상·학년수료·휴학 표시, worked out the way each page's script does it."""

    def marks(self, variant, profile=None, certe_info=None, outsid=None):
        c = Fake(cert_data(profile=profile, certe_info=certe_info, outsid=outsid))
        info = dict(PROFILE, **(profile or {}))
        ds = cert._dataset(info, {"gubun": FAKE_STUNO, "departmentCd": "D0000", "prcorsGubun": "%"})
        return cert._printed_marks(c, info, ds, variant), c

    def test_student_on_leave(self):
        m, c = self.marks("electronic")
        self.assertEqual(m, {
            "rankNm": "null/0",  # grdtRank null + "/" + "0" (JavaScript string concatenation)
            "prizeNm": "없 음",  # "9999.99.99" >= "1994.04.07" and "2.36" < "3.6" (text comparison)
            "shyrCeteNm": "(2학년 수료)",  # bachelor's course, 70 points < 98
            "shyrCeastNm": "(3학년 휴학)",
            "shyrCeastReshNm": "2099년 1학기",
            "shyrCeastDay": "(2099. 8. 14.)",
            "dayngtFgNm": "",
        })
        # the reads go with persNo = the identity's gubun, findCerteInfo also with prcorsGubun
        self.assertEqual(c.body("findCerteInfo.action")["SNU"]["persNo"], FAKE_STUNO)
        self.assertEqual(c.body("findCerteInfo.action")["SNU"]["prcorsGubun"], "%")

    def test_pages_differ_where_their_scripts_differ(self):
        p = {"grdtDt": "1992.02.26", "schregModFg": "U030300037", "progCorsFg": "C013300009"}
        info = {"avgMrks": 3.5, "ttPnt": 50, "stuTot": 120.0, "schyy": 19921}
        e, _ = self.marks("electronic", profile=dict(p, grdtRank=7), certe_info=info)
        po, _ = self.marks("postal", profile=dict(p, grdtRank=7), certe_info=info)
        self.assertEqual((e["prizeNm"], po["prizeNm"]), ("우 등", "준 우 등"))  # 1990-1994 table
        self.assertEqual((e["shyrCeteNm"], po["shyrCeteNm"]), ("(졸업)", "(1학년 수료)"))  # graduation checked first only on the e-page
        self.assertEqual(e["rankNm"], "7/120")  # 120.0 prints as JavaScript's 120
        self.assertEqual(e["shyrCeastNm"], "")  # not on leave

    def test_bachelor_fifth_year_and_completed(self):
        e, _ = self.marks("electronic", profile={"mjCd": "4012", "schregModFg": "U030300002"}, certe_info={"ttPnt": 170, "schyy": 20991, "stuTot": 1, "avgMrks": 4.0})
        self.assertEqual(e["shyrCeteNm"], "(5학년 수료)")
        e, _ = self.marks("electronic", profile={"progCorsFg": "C013300002", "schregModFg": "U030300041"}, certe_info={"ttPnt": 10, "schyy": 20991, "stuTot": 1, "avgMrks": 4.0})
        self.assertEqual(e["shyrCeteNm"], "(수료)")

    def test_no_record_data_and_old_records(self):
        # findCerteInfo empty: the hidden fields stay "" and "" <= 19952 numerically, so the old-curriculum branch
        e, _ = self.marks("electronic", certe_info={})
        self.assertEqual((e["shyrCeteNm"], e["prizeNm"], e["rankNm"]), ("(수료내용없음)", "없 음", "null/"))
        old, c = self.marks("electronic", profile={"oldGubun": "2"})
        self.assertEqual((old["rankNm"], old["prizeNm"], old["shyrCeteNm"], old["shyrCeastNm"]), ("", "", "", ""))
        self.assertEqual(old["shyrCeastReshNm"], "2099년 1학기")  # read for every student

    def test_outside_affairs_only_on_the_electronic_page(self):
        e, _ = self.marks("electronic", outsid=[{"outsidSchaffFg": "X1", "outsidSchaffRecvNo": "R1"}])
        self.assertEqual((e["strOutsidSchaffFg"], e["strOutsidSchaffRecvNo"]), ("X1", "R1"))
        po, c = self.marks("postal", outsid=[{"outsidSchaffFg": "X1", "outsidSchaffRecvNo": "R1"}])
        self.assertNotIn("strOutsidSchaffFg", po)
        self.assertNotIn("findOutsidSchaffFList.action", c.names())


class ElectronicShapeTest(unittest.TestCase):
    def run_issue(self, certs, **kw):
        saved = {}
        c = Fake(cert_data(saved=saved, **kw.pop("data", {})))
        r = cert.cert_issue(certs, execute=True, client=c, **kw)
        return r, c, saved

    def test_basket_and_application_bodies(self):
        r, c, saved = self.run_issue([{"code": "03", "korean": 1, "english": 1}])
        self.assertTrue(saved)
        self.assertEqual(r["verified"], False)
        self.assertIn("실제 전송", r["verify_note"])
        self.assertEqual(c.body("findCerteCdRegTmpAllDel.action"), {})
        self.assertEqual({c.pgm(n) for n in ("findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveTsaCerteStuInfo.action")}, {"S160109"})
        tmp = c.body("findCerteCdRegTmpList.action")
        self.assertEqual(set(tmp), {"dGridCert002", "SNU"})
        self.assertEqual([(g["certCd"], g["korCnt"], g["engCnt"]) for g in tmp["dGridCert002"]], [("03", "1", "1"), ("19", "0", "0")])
        for g in tmp["dGridCert002"]:
            self.assertEqual((g["watmRemovYn"], g["watmRemovResnFg"], g["watmRemovEtcResnCtnt"], g["rowStatus"]), ("N", "", "", "update"))
        snu = tmp["SNU"]
        self.assertEqual(set(snu), E_TMP_KEYS)
        self.assertEqual((snu["optVal13"], snu["optVal1"], snu["issuUseFg"], snu["dayngtFgYn"], snu["pctScor"]), ("U120700004,", "", "", "N", "N"))
        self.assertEqual((snu["rankNm"], snu["shyrCeteNm"], snu["shyrCeastNm"]), ("null/0", "(2학년 수료)", "(3학년 휴학)"))
        save = c.body("saveTsaCerteStuInfo.action")
        self.assertEqual(save["dGridCert002"], [{"certCdTmp": "03", "korCntTmp": 1, "korIssuAmtTmp": 0}])  # the basket as returned
        self.assertEqual(set(save["SNU"]), E_SAVE_KEYS)  # no 대외학사 row -> those keys are left out
        self.assertEqual((save["SNU"]["strPgmCd"], save["SNU"]["certeIssuMthdFg"], save["SNU"]["strFileNm"]), ("S160109", cert.ELECTRONIC, ""))
        self.assertEqual(save["SNU"]["prizeNm"], "없 음")

    def test_outside_affairs_pair_is_sent_when_present(self):
        _r, c, _s = self.run_issue(["03"], data={"outsid": [{"outsidSchaffFg": "X1", "outsidSchaffRecvNo": "R1"}]})
        save = c.body("saveTsaCerteStuInfo.action")["SNU"]
        self.assertEqual((save["strOutsidSchaffFg"], save["strOutsidSchaffRecvNo"]), ("X1", "R1"))

    def test_purpose_is_not_sent_and_english_needs_an_english_name(self):
        r, c, _s = self.run_issue([{"code": "03", "english": 1}], purpose="A017800001")
        self.assertEqual(r["status"], "applied" if r["executed"] and r["ok"] else r["status"])
        snu = c.body("findCerteCdRegTmpList.action")["SNU"]
        self.assertEqual((snu["issuUseFg"], snu["issuUseFgNm"], snu["optVal6"]), ("", "", ""))
        self.assertIn("purpose_note", r)
        r, c, saved = self.run_issue([{"code": "03", "english": 1}], data={"profile": {"engNm": ""}})
        self.assertEqual(r["status"], "not_ready")
        self.assertTrue(any("영문 이름" in p for p in r["problems"]))
        self.assertFalse(set(WRITES) & set(c.names()))

    def test_staff_identities_and_staff_options_are_refused_before_any_write(self):
        c = Fake(cert_data(profile={"userFg": "C020100001"}))
        with self.assertRaises(security.InputValidationError):
            cert.cert_issue(["03"], execute=True, client=c)
        self.assertFalse(set(WRITES) & set(c.names()))
        with self.assertRaises(security.InputValidationError):
            cert.cert_issue(["03"], options={"optVal7": "A1"}, execute=True, client=Fake(cert_data()))

    def test_mismatching_basket_is_emptied_like_the_page(self):
        r, c, saved = self.run_issue(["03"], data={"basket": [{"certCdTmp": "19", "korCntTmp": 1}]})
        self.assertEqual(r["status"], "basket_mismatch")
        self.assertFalse(saved)
        self.assertEqual([b for p, b, _ in c.calls if p.endswith("findCerteCdRegTmpAllDel.action")], [{}, {}])

    def test_preview_reads_only(self):
        c = Fake(cert_data())
        r = cert.cert_issue(["03"], client=c)
        self.assertEqual(r["status"], "preview")
        self.assertFalse(set(WRITES) & set(c.names()))


class PostalShapeTest(unittest.TestCase):
    def apply(self, certs, data=None, **kw):
        saved = {}
        c = Fake(cert_data(saved=saved, **(data or {})))
        r = cert.cert_postal_apply(certs, recipient=kw.pop("recipient", RCP), execute=True, client=c, **kw)
        return r, c, saved

    def test_domestic_bodies(self):
        r, c, saved = self.apply(["03"], sealing=1, note="")
        self.assertTrue(saved, r)
        self.assertFalse(r["verified"])
        self.assertEqual(c.body("findCerteCdRegTmpAllDel.action"), {})
        tmp = c.body("findCerteCdRegTmpList.action")
        self.assertEqual([(g["certCd"], g["korCnt"], g["engCnt"], g["rowStatus"]) for g in tmp["dGridCert002"]],
                         [("03", "1", "0", "update"), ("19", "0", "0", "update")])
        self.assertNotIn("watmRemovYn", tmp["dGridCert002"][0])
        self.assertEqual(set(tmp["SNU"]), P_TMP_KEYS)
        self.assertEqual((tmp["SNU"]["optVal13"], tmp["SNU"]["prizeNm"], tmp["SNU"]["shyrCeteNm"]), ("U120700004,", "없 음", "(2학년 수료)"))
        save = c.body("saveCerteStuPstInfo.action")
        self.assertEqual(set(save), {"dGridCert004", "SNU"})
        snu = save["SNU"]
        self.assertEqual(set(snu), P_SAVE_KEYS)
        self.assertEqual((snu["sealngShts"], snu["sealngAmt"], snu["sealTotAmt"], snu["pstAmt"], snu["cerAmtTot"], snu["zipSendAmt"]),
                         ("1", 500, 500, "4000", 0, 4500))
        self.assertEqual((snu["zipNo"], snu["accptPsnAddr"], snu["zipRemk"], snu["frnAddrCounFg"]), ("00000", "가상시 가상로 1 1호", "", ""))
        self.assertEqual((snu["aplytTelnoVw"], snu["aplytNmVw"], snu["remitPsnNm"]), ("02-000-0000", "가상학생", "가상학생"))

    def test_no_sealing_sends_number_zero(self):
        _r, c, _s = self.apply(["03"])
        snu = c.body("saveCerteStuPstInfo.action")["SNU"]
        self.assertEqual((snu["sealngShts"], snu["sealTotAmt"]), (0, 0))

    def test_overseas(self):
        _r, c, saved = self.apply(["03"], overseas_rate="R1", country="ZZ")
        self.assertTrue(saved)
        snu = c.body("saveCerteStuPstInfo.action")["SNU"]
        self.assertEqual((snu["zipGubun"], snu["zipSendNm"], snu["pstAmt"], snu["zipNo"], snu["frnAddrCounFg"]),
                         (cert.OVERSEAS, "EMS 1지역", 20000, "", "ZZ"))
        self.assertEqual(snu["accptPsnAddr"], "가상시 가상로 1 1호 00000 ")
        self.assertEqual(snu["zipSendAmt"], 20000)

    def test_page_checks(self):
        data = {SSFC + "findCerteCdRegList.action": {"GRD_CERT001": [_cert("22", "등록금납부확인서"), _cert("24", "재직증명서")]},
                CTIS + "findCerteStuInfo.action": {"WSD_CERTINFO": []}}
        for code, word in (("22", "optVal4"), ("24", "optVal9")):
            with self.subTest(code=code):
                r, c, saved = self.apply([code], data={"basket": [], **data})
                self.assertEqual(r["status"], "not_ready")
                self.assertTrue(any(word in p for p in r["problems"]), r["problems"])
                self.assertFalse(set(WRITES) & set(c.names()))
        with self.assertRaises(security.InputValidationError):
            self.apply(["03"], options={"optVal10": "X"})


# ---------------------------------------------------------------------------
# Course evaluations and surveys
# ---------------------------------------------------------------------------

def _target(**kw):
    t = {"sbjtCd": "999.101", "ltNo": "001", "sbjtNm": "가상과목", "apprYn": "N", "ltApprFxdYn": "N", "ltApprFlag": "Y",
         "ltApprTypeFg": "U040200001", "bdegrSystemFg": "U000100001", "chrtznFldFg": "U049100000", "stuno": FAKE_STUNO}
    t.update(kw)
    return t


class EvalFake(Fake):
    def __init__(self, obj, free, ta_obj=None, ta_free=None, answered=False):
        self.state = {"answered": answered, "fixed": False}
        st = self.state
        appr = "/uni/uni/cour/appr/"
        super().__init__({
            "/uni/uni/common/base/findUniCommonDefaultSchaffSche.action": {"GRD_COMM000": {"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}},
            "/uni/uni/common/base/findUniCommonSchaffScheChasuList.action": {"GRD_COUR504": None},
            appr + "findLtApprRunRegStdTarSbjt.action": lambda c: {"GRD_COUR504": [_target(apprYn="Y" if st["answered"] else "N", ltApprFxdYn="Y" if st["fixed"] else "N")]
                                                                   if c.calls[-1][1]["SNU"].get("strLtApprTypeFg") == "U040200001" else None},
            appr + "findLtApprRunRegStdCommQuesSel.action": lambda c: {"GRD_COUR507_1": [r for r in obj if r["_g"] == c.calls[-1][1]["SNU"]["strGbn"]] or None},
            appr + "findLtApprRunRegStdFree.action": {"GRD_COUR507_2": free},
            appr + "saveLtApprRunRegStd.action": lambda c: st.update(answered=True) or {},
            appr + "fixLtApprRunRegStd.action": lambda c: st.update(fixed=True) or {},
            appr + "findLtAssistApprStdTarSbjt.action": lambda c: {"GRD_COUR623": [{"sbjtNo": "999.102", "ltNo": "002", "sbjtNm": "가상조교과목", "apprYn": "Y" if st["answered"] else "N", "ltApprFlag": "Y"}]},
            appr + "findLtAssistApprStdCommQuesSel.action": {"GRD_COUR631_1": ta_obj or []},
            appr + "findLtAssistApprStdFree.action": {"GRD_COUR631_2": ta_free or []},
            appr + "saveLtAssistApprStd.action": lambda c: st.update(answered=True) or {},
        })


def _q(no, g, rtype="U04A900001", score=None, text=None):
    r = {"_g": g, "ltApprPrblNo": no, "ltApprPrblCtnt": f"{no}. 가상 문항", "ltApprReplyTypeFg": rtype, "ltApprObjtPrblApprScor": score}
    if text is not None:
        r["ltApprSbjtvPrblReplyCtnt"] = text
    return r


class LectureEvalShapeTest(unittest.TestCase):
    def sheet(self):
        obj = [_q("1", "11", score="5"), _q("2", "12", score=None), _q("3", "15", "U04A900005", score="0"), _q("4", "15", "U04A900007", text="이미 쓴 글")]
        free = [{"ltApprPrblNo": "9", "ltApprPrblCtnt": "9. 좋았던 점", "ltApprSbjtvPrblReplyCtnt": "좋았어요"}]
        return obj, free

    def test_only_changed_rows_go_as_text(self):
        obj, free = self.sheet()
        c = EvalFake(obj, free)
        r = le.mysnu_lecture_eval_submit("가상", answers={"2": 4, "1": 5}, execute=True, client=c)
        self.assertEqual(r["status"], "saved", r)
        self.assertFalse(r["verified"])
        body = c.body("saveLtApprRunRegStd.action")
        self.assertEqual(c.pgm("saveLtApprRunRegStd.action"), "S030301")
        self.assertEqual(list(body), ["GRD_COUR507_1"])  # no free-text change -> that grid is left out
        self.assertEqual([(x["ltApprPrblNo"], x["ltApprObjtPrblApprScor"], x["rowStatus"]) for x in body["GRD_COUR507_1"]], [("2", "4", "update")])
        self.assertEqual(r["changed_questions"], ["q2"])

    def test_text_changes_and_nothing_changed(self):
        obj, free = self.sheet()
        c = EvalFake(obj, free)
        r = le.mysnu_lecture_eval_submit("가상", answers={"q2": 3, "q4": "새 글", "q5": "좋았어요"}, execute=True, client=c)
        body = c.body("saveLtApprRunRegStd.action")
        self.assertEqual([x["ltApprPrblNo"] for x in body["GRD_COUR507_1"]], ["2", "4"])
        self.assertEqual(body["GRD_COUR507_1"][1]["ltApprSbjtvPrblReplyCtnt"], "새 글")
        self.assertNotIn("GRD_COUR507_2", body)
        obj[1]["ltApprObjtPrblApprScor"] = "3"
        c = EvalFake(obj, free, answered=True)
        r = le.mysnu_lecture_eval_submit("가상", answers={"q1": 5}, execute=True, client=c)
        self.assertEqual(r["status"], "unchanged")
        self.assertNotIn("saveLtApprRunRegStd.action", c.names())
        r = le.mysnu_lecture_eval_submit("가상", confirm=True, execute=True, client=c)
        self.assertEqual(r["status"], "confirmed")
        self.assertNotIn("saveLtApprRunRegStd.action", c.names())
        fix = c.body("fixLtApprRunRegStd.action")
        self.assertEqual(list(fix), ["GRD_COUR504"])
        self.assertNotIn("rowStatus", fix["GRD_COUR504"][0])  # the selected list row as read

    def test_text_limit_counts_like_javascript(self):
        obj, free = self.sheet()
        r = le.mysnu_lecture_eval_submit("가상", answers={"q2": 3, "q5": "😀" * 651}, client=EvalFake(obj, free))
        self.assertTrue(any("1300" in p for p in r["problems"]), r["problems"])

    def test_ta_free_text_is_optional_and_changed_only(self):
        ta_obj = [{"ltAssistApprPrblSeq": 1, "ltAssistApprKorCtnt": "1. 조교 문항", "ltAssistApprObjtScor": "0"},
                  {"ltAssistApprPrblSeq": 2, "ltAssistApprKorCtnt": "2. 조교 문항", "ltAssistApprObjtScor": "4"}]
        ta_free = [{"ltAssistApprPrblSeq": 6, "ltAssistApprKorCtnt": "6. 하고 싶은 말"}]
        c = EvalFake([], [], ta_obj, ta_free)
        r = le.mysnu_lecture_eval_submit("가상조교", kind="ta", answers={"q1": 5}, execute=True, client=c)
        self.assertEqual(r["status"], "saved", r)
        body = c.body("saveLtAssistApprStd.action")
        self.assertEqual(c.pgm("saveLtAssistApprStd.action"), "S030321")
        self.assertEqual(body, {"GRD_COUR631_1": [dict(ta_obj[0], ltAssistApprObjtScor="5", rowStatus="update")]})


class SurveyShapeTest(unittest.TestCase):
    def fake(self):
        srvy = "/uni/uni/comm/srvy/"
        done = {"n": 0}
        return Fake({
            srvy + "findSrvyListInq.action": lambda c: {"GRD_COMM401": [{"surveySeq": 55, "surveyKorTtl": "가상 설문", "surveyDtYn": "Y", "surveyCnt": done["n"]}]},
            srvy + "findSrvyRsch.action": {
                # server order (not dispOrd) is the page order
                "GRD_COMM402": [
                    {"prblNo": "2", "prblTypeFg": "U001900003", "neceYn": "N", "dispOrd": 2, "prblCtnt": "복수"},
                    {"prblNo": "1", "prblTypeFg": "U001900001", "neceYn": "Y", "dispOrd": 1, "prblCtnt": "하나"},
                    {"prblNo": "3", "prblTypeFg": "U001900002", "neceYn": "N", "dispOrd": 3, "prblCtnt": "의견"},
                ],
                "GRD_COMM403": [
                    {"prblNo": "1", "replySectNo": "1", "replySectCtnt": "좋음"}, {"prblNo": "1", "replySectNo": "2", "replySectCtnt": "보통"},
                    {"prblNo": "2", "replySectNo": "1", "replySectCtnt": "강의"}, {"prblNo": "2", "replySectNo": "2", "replySectCtnt": "기타", "etcItemYn": "Y"},
                    {"prblNo": "3", "replySectNo": 1, "replySectCtnt": ""},
                ],
            },
            srvy + "saveSrvyRsch.action": lambda c: done.update(n=1) or {},
        })

    def test_rows_in_page_order_with_every_textarea(self):
        c = self.fake()
        r = le.mysnu_survey_submit("55", answers={"1": "2", "2": [{"choice": "2", "other": "실습"}, "1"]}, execute=True, client=c)
        self.assertEqual(r["status"], "submitted", r)
        self.assertFalse(r["verified"])
        body = c.body("saveSrvyRsch.action")
        self.assertEqual(c.pgm("saveSrvyRsch.action"), "S030401")
        self.assertEqual(list(body), ["MSV_COMM404"])
        self.assertEqual(body["MSV_COMM404"], [
            {"prblNo": "2", "replySectNo": "1", "stateReplyCtnt": "", "etcReplyCtnt": "", "rowStatus": "insert", "surveySeq": "55"},
            {"prblNo": "2", "replySectNo": "2", "stateReplyCtnt": "", "etcReplyCtnt": "실습", "rowStatus": "insert", "surveySeq": "55"},
            {"prblNo": "1", "replySectNo": "2", "stateReplyCtnt": "", "etcReplyCtnt": "", "rowStatus": "insert", "surveySeq": "55"},
            # the unanswered free-text question still goes, with its first choice number as given by the server
            {"prblNo": "3", "replySectNo": 1, "stateReplyCtnt": "", "etcReplyCtnt": "", "rowStatus": "insert", "surveySeq": "55"},
        ])

    def test_required_and_single_choice(self):
        r = le.mysnu_survey_submit("55", answers={"1": ["1", "2"]}, client=self.fake())
        self.assertTrue(any("하나만" in p for p in r["problems"]))
        r = le.mysnu_survey_submit("55", answers={}, client=self.fake())
        self.assertTrue(any("꼭 답해야" in p for p in r["problems"]))
        q = le.mysnu_surveys(survey="55", client=self.fake())
        self.assertNotIn("_reply", json.dumps(q, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
