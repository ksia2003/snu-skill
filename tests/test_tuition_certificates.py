"""Tuition bill / installment plan and electronic certificates (offline, fake SHINE answers with made-up values)."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from snu_core import auth, certificates, cli, mcp_server, mysnu, registry, security, tuition

E = "/uni/uni/enro/eweb/"
SSFC = "/cer/icis/ssfc/"
ICAI = "/cer/icis/icai/"
FAKE_ACCOUNT = "99900011112222"


def _bill_data(**over):
    data = {
        "/uni/uni/common/base/findUniCommonDefaultSchaffSche.action": {
            "GRD_COMM000": [{"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "bdegrSystemFg": ""}]
        },
        "/uni/uni/port/stup/findMyInfo.action": {"GRD_SREG101": [{"posiDeptCd": "D0001"}]},
        # 분납 신청 window (A0111) that TuitPartAply checks first
        "/uni/uni/common/base/findUniCommonSchaffScheList.action": {"L": [{"schaffScheYn": "Y", "schaffScheKorNm": "분납 신청", "frDt": "20990101", "toDt": "20990110"}]},
        E + "findTuitNotiDocPrn01.action": {"SNU": [{"cntrSustYn": "N"}]},
        E + "findTuitNotiDocPrn02.action": {"SNU": [{"stuno": "x"}]},
        E + "findRecherPnfeNotiDocPrn02.action": {"SNU": [{"usrDef2": "P1"}]},
        E + "findTuitNotiDocPrn03.action": {"SNU": None},
        E + "findRecherPnfeNotiDocPrn05.action": {"SNU": [{"paidDate": "2099.02.20 ~ 2099.02.26", "prnDate": "2099.02.01 ~ 2099.02.26"}]},
        E + "findTuitNotiDocPrn04.action": {
            "GRD_ERNO200": [{
                "regObjFgNm": "일반등록", "calClsYn": "Y",
                "entrTotAmt": 0, "scalEntrAmt": 0, "recivEntrTotAmt": 0, "gvEntrAmt": 0,
                "lsnTotAmt": 1000000, "scalLsnAmt": 400000, "recivLsnTotAmt": 0, "gvLsnAmt": 600000,
                "regTotAmt": 1000000, "scalTtAmt": 400000, "recivTotAmt": 0, "gvTotAmt": 600000,
                "stduniAmt": 9000, "recivStduniAmt": 0, "stduniTotAmt": 9000,
            }]
        },
        E + "findRecherPnfeNotiDocPrn04.action": {"GRD_ERNO240": [{"vracctNo": FAKE_ACCOUNT, "vracctNo2": "", "vracctNo3": "88800011112222"}]},
        E + "findRegCtntInqList.action": {
            "GRD_ENRO200": [
                {"gdSchyy": "2099", "gdShtmFg": "U000200001", "gdDetaShtmFg": "U000300001", "dtGvStFgNm": "미등록",
                 "gdRegTtAmt": 1000000, "gdScalTtAmt": 400000, "gdGvTtAmt": 600000, "gdRecivTtAmt": 0, "dtRecivDt": None},
                {"gdSchyy": "2098", "gdShtmFg": "U000200002", "gdDetaShtmFg": "U000300001", "dtGvStFgNm": "등록",
                 "gdRegTtAmt": 1000000, "gdScalTtAmt": 0, "gdGvTtAmt": 1000000, "gdRecivTtAmt": 1000000, "dtRecivDt": "20980820",
                 "dtPartCnt": 2, "dtPartSeq": 1},
            ]
        },
        E + "findRegObjCtntInqList.action": {
            "GRD_ENRO200": [{
                "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "stuno": "x", "partCnt": 3,
                "totScalYn": "N", "gvStYn": "N", "schregModFg": None,
                "gvEntrAmt": 0, "gvLsnAmt": 600500, "gvSsoAmt": 0, "gvTtAmt": 600500,
            }]
        },
        E + "findTuitPartAplyList.action": {"GRD_ENRO220": None},
    }
    data.update(over)
    return data


class FakeClient:
    def __init__(self, data, fail=(), pdf=b"%PDF-1.4 fake"):
        self.data = data
        self.fail = set(fail)
        self.calls: list[tuple[str, dict, str]] = []
        self.pdf = pdf
        self.fetched: list[tuple[str, dict]] = []

    def call(self, path, body, pgm, **kw):
        self.calls.append((path, body, pgm))
        if path in self.fail:
            raise RuntimeError("마이스누가 요청을 거절했어: 테스트")
        v = self.data.get(path, {})
        if callable(v):
            v = v(self)
        return json.loads(json.dumps(v))

    def fetch(self, path, query, **kw):
        self.fetched.append((path, query))
        return self.pdf, "application/pdf"

    def paths(self):
        return [c[0].rsplit("/", 1)[-1] for c in self.calls]


class TuitionBillTest(unittest.TestCase):
    def test_current_bill_amounts_accounts_site_and_history(self):
        r = tuition.tuition_bill(client=FakeClient(_bill_data()))
        self.assertTrue(r["ok"])
        self.assertEqual(r["term"], "2099년 1학기")
        self.assertTrue(r["has_bill"])
        self.assertEqual(r["to_pay"], 600000)
        self.assertEqual(r["amounts"]["tuition"], {"charged": 1000000, "scholarship": 400000, "already_received": 0, "to_pay": 600000})
        self.assertEqual(r["amounts"]["student_union_fee_optional"]["to_pay"], 9000)
        self.assertEqual(r["virtual_accounts"], [{"bank": "농협", "account": FAKE_ACCOUNT}, {"bank": "우리은행", "account": "88800011112222"}])
        self.assertEqual(r["site"]["payment_period"], "2099.02.20 ~ 2099.02.26")
        self.assertTrue(r["site"]["bill_print_open"])
        self.assertFalse(r["site"]["leave_applicant"])
        self.assertEqual(r["payment_status"]["status"], "미등록")
        self.assertEqual(r["history"][1]["paid_on"], "2098-08-20")
        self.assertEqual(r["history"][1]["installments"], 2)
        self.assertTrue(r["installment"]["can_apply"])
        self.assertEqual(r["installment"]["parts"], 3)
        self.assertNotIn("partial_errors", r)

    def test_print_period_usrdef2_and_normal_virtual_account_kind(self):
        c = FakeClient(_bill_data())
        tuition.tuition_bill(client=c)
        bill_body = next(b for p, b, _ in c.calls if p.endswith("findTuitNotiDocPrn04.action"))
        self.assertEqual(bill_body["GRD_ERNO200"]["strUsrDef2"], "P1")
        self.assertEqual(bill_body["GRD_ERNO200"]["strRegObjFg"], tuition.NORMAL_REG)
        va_body = next(b for p, b, _ in c.calls if p.endswith("findRecherPnfeNotiDocPrn04.action"))
        self.assertEqual(va_body["GRD_ERNO240"]["strDetaBussCd"], "C0001")

    def test_contract_department_uses_contract_codes(self):
        c = FakeClient(_bill_data(**{E + "findTuitNotiDocPrn01.action": {"SNU": [{"cntrSustYn": "Y"}]}}))
        r = tuition.tuition_bill(client=c, include_history=False)
        self.assertTrue(r["contract_department"])
        bill_body = next(b for p, b, _ in c.calls if p.endswith("findTuitNotiDocPrn04.action"))
        self.assertEqual(bill_body["GRD_ERNO200"]["strRegObjFg"], tuition.CONTRACT_REG)
        va_body = next(b for p, b, _ in c.calls if p.endswith("findRecherPnfeNotiDocPrn04.action"))
        self.assertEqual(va_body["GRD_ERNO240"]["strDetaBussCd"], "C0002")

    def test_no_bill_and_leave_applicant(self):
        r = tuition.tuition_bill(client=FakeClient(_bill_data(**{
            E + "findTuitNotiDocPrn04.action": {"GRD_ERNO200": None},
            E + "findTuitNotiDocPrn03.action": {"SNU": [{"stuno": "x"}]},
            E + "findRecherPnfeNotiDocPrn02.action": {"SNU": None},
        })))
        self.assertTrue(r["ok"])
        self.assertFalse(r["has_bill"])
        self.assertIn("고지서가 없어", r["message"])
        self.assertNotIn("virtual_accounts", r)
        self.assertTrue(r["site"]["leave_applicant"])
        self.assertFalse(r["site"]["bill_print_open"])
        self.assertTrue(any("휴학 신청자" in n for n in r["site"]["notes"]))
        self.assertFalse(r["installment"]["can_apply"])
        self.assertIn("휴학", r["installment"]["why_not"])

    def test_fully_paid_bill_lists_no_accounts(self):
        data = _bill_data()
        b = data[E + "findTuitNotiDocPrn04.action"]["GRD_ERNO200"][0]
        b.update(recivTotAmt=600000, gvTotAmt=0, recivLsnTotAmt=600000, gvLsnAmt=0)
        c = FakeClient(data)
        r = tuition.tuition_bill(client=c)
        self.assertEqual(r["to_pay"], 0)
        self.assertNotIn("virtual_accounts", r)
        self.assertNotIn("findRecherPnfeNotiDocPrn04.action", c.paths())

    def test_explicit_term_skips_default_and_installment(self):
        c = FakeClient(_bill_data())
        r = tuition.tuition_bill(year=2097, term="2", client=c)
        self.assertEqual(r["term"], "2097년 2학기")
        self.assertNotIn("findUniCommonDefaultSchaffSche.action", c.paths())
        self.assertNotIn("installment", r)

    def test_seasonal_term_without_courses(self):
        c = FakeClient(_bill_data(**{"/uni/uni/cour/sean/findShtmswNotiDocPrnStd.action": {"GRD_COUR307": None}}))
        r = tuition.tuition_bill(year=2099, term="여름", client=c, include_history=False)
        self.assertEqual(r["term"], "2099년 여름학기")
        self.assertFalse(r["has_bill"])
        self.assertFalse(r["fields_verified"])
        self.assertNotIn("findTuitNotiDocPrn04.action", c.paths())

    def test_partial_failure_is_reported_not_fatal(self):
        r = tuition.tuition_bill(client=FakeClient(_bill_data(), fail={E + "findRegCtntInqList.action"}))
        self.assertTrue(r["ok"])
        self.assertTrue(r["has_bill"])
        self.assertTrue(any(e.startswith("history:") for e in r["partial_errors"]))

    def test_auth_error_propagates(self):
        class Expired(FakeClient):
            def call(self, path, body, pgm, **kw):
                raise auth.AuthRequiredError("다시 로그인해 줘.")

        with self.assertRaises(auth.AuthRequiredError):
            tuition.tuition_bill(client=Expired({}))

    def test_bad_term_rejected(self):
        with self.assertRaises(security.InputValidationError):
            tuition.tuition_bill(year=2099, term="3", client=FakeClient(_bill_data()))


class InstallmentTest(unittest.TestCase):
    def test_split_floors_to_thousands_with_rest_on_last(self):
        self.assertEqual(tuition._split(600500, 3), [200000, 200000, 200500])
        self.assertEqual(tuition._split(0, 2), [0, 0])
        self.assertEqual(tuition._split(1000, 0), [])

    def test_preview_needs_reason_and_guardian_consent(self):
        r = tuition.tuition_installment("apply", client=FakeClient(_bill_data()))
        self.assertEqual(r["status"], "needs_reason")
        self.assertEqual([p["amount"] for p in r["plan"]], [200000, 200000, 200500])
        r = tuition.tuition_installment("apply", reason="생활비", client=FakeClient(_bill_data()))
        self.assertEqual(r["status"], "needs_guardian_consent")
        c = FakeClient(_bill_data())
        r = tuition.tuition_installment("apply", reason="생활비", guardian_consent=True, client=c)
        self.assertEqual(r["status"], "preview")
        self.assertFalse(r["executed"])
        self.assertFalse(r["request_verified"])
        self.assertNotIn("saveTuitPartAplyList.action", c.paths())

    def test_blockers(self):
        cases = {
            "휴학": {E + "findTuitNotiDocPrn03.action": {"SNU": [{"stuno": "x"}]}},
            "전액 장학": {E + "findRegObjCtntInqList.action": {"GRD_ENRO200": [{"partCnt": 3, "totScalYn": "Y"}]}},
            "재입학": {E + "findRegObjCtntInqList.action": {"GRD_ENRO200": [{"partCnt": 3, "schregModFg": "U030300035"}]}},
            "등록 대상자가 아니": {E + "findRegObjCtntInqList.action": {"GRD_ENRO200": None}},
            "이미 분납": {E + "findTuitPartAplyList.action": {"GRD_ENRO220": [{"partCnt": 3}]}},
        }
        for word, over in cases.items():
            with self.subTest(word=word):
                c = FakeClient(_bill_data(**over))
                r = tuition.tuition_installment("apply", reason="x", guardian_consent=True, execute=True, client=c)
                self.assertEqual(r["status"], "not_allowed")
                self.assertFalse(r["ok"])
                self.assertIn(word, r["message"])
                self.assertNotIn("saveTuitPartAplyList.action", c.paths())

    def test_cancel_without_application_is_refused(self):
        r = tuition.tuition_installment("cancel", client=FakeClient(_bill_data()))
        self.assertEqual(r["status"], "not_allowed")

    def test_execute_sends_page_payload_and_confirms(self):
        state = {"applied": False}

        def applied(_c):
            return {"GRD_ENRO220": [{"partCnt": 3}] if state["applied"] else None}

        data = _bill_data(**{E + "findTuitPartAplyList.action": applied, E + "saveTuitPartAplyList.action": lambda _c: state.update(applied=True) or {}})
        c = FakeClient(data)
        r = tuition.tuition_installment("apply", reason="생활비", guardian_consent=True, execute=True, client=c)
        self.assertEqual(r["status"], "done")
        self.assertTrue(r["executed"])
        body = next(b for p, b, _ in c.calls if p.endswith("saveTuitPartAplyList.action"))
        self.assertEqual(body["MSV_ENRO200"]["rowStatus"], "insert")
        self.assertEqual(body["MSV_ENRO200"]["partAplyResn"], "생활비")
        self.assertEqual([x["partTtAmt"] for x in body["MSV_ENRO230"]], [200000, 200000, 200500])
        self.assertEqual([x["partSeq"] for x in body["MSV_ENRO230"]], [1, 2, 3])

    def test_execute_unconfirmed_when_not_listed_after(self):
        c = FakeClient(_bill_data())
        r = tuition.tuition_installment("apply", reason="x", guardian_consent=True, execute=True, client=c)
        self.assertEqual(r["status"], "unconfirmed")
        self.assertFalse(r["ok"])

    def test_cancel_payload(self):
        state = {"applied": True}
        data = _bill_data(**{
            E + "findTuitPartAplyList.action": lambda _c: {"GRD_ENRO220": [{"partCnt": 3}] if state["applied"] else None},
            E + "saveTuitPartAplyList.action": lambda _c: state.update(applied=False) or {},
        })
        c = FakeClient(data)
        r = tuition.tuition_installment("cancel", execute=True, client=c)
        self.assertEqual(r["status"], "done")
        body = next(b for p, b, _ in c.calls if p.endswith("saveTuitPartAplyList.action"))
        self.assertEqual(body["MSV_ENRO200"]["rowStatus"], "delete")
        self.assertTrue(all(x["rowStatus"] == "delete" for x in body["MSV_ENRO230"]))

    def test_input_validation(self):
        with self.assertRaises(security.InputValidationError):
            tuition.tuition_installment("pay", client=FakeClient(_bill_data()))
        with self.assertRaises(security.InputValidationError):
            tuition.tuition_installment("apply", reason="x" * 201, client=FakeClient(_bill_data()))


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------

FAKE_RESIDENT_NO = "9901011234567"


def _cert(code, name, eng="Y", kor_fee=0, eng_fee=0):
    return {"certCd": code, "certKorNm": name, "engCertIssuObjYn": eng, "korIssuAmt": kor_fee, "engIssuAmt": eng_fee,
            "certMngtBreuCdNm": "학사과", "certeIssuMthdNm": "전자증명"}


def _hist(seq, name, valid="Y", st=certificates.ISSUED, file_no="F1", aply="20990301"):
    return {"certIssuSeq": seq, "certAplySeq": 1, "certKorNm": name, "issuLangFgNm": "국문", "aplyDt": aply, "issuDt": aply,
            "certeIssuTretStFg": st, "certeIssuTretStFgNm": "발급완료", "aplyShts": 1, "issuAmt": 0,
            "valdTermChk": valid, "valdTermFrDt": aply, "valdTermToDt": "20990331", "elCertFileNo": file_no,
            "logicFileNm": "가상이름_증명서.pdf", "persNo": "2099-00000"}


def _cert_data(**over):
    data = {
        SSFC + "findStuInfoGubun.action": {"GRD_CERT004": [{"stunoDept": "2099-00000|D0001|N"}]},
        SSFC + "findStuInfoGubunDsp.action": {"GRD_CERT004": [{
            "stuno": "2099-00000", "userFg": certificates.STUDENT, "univsKorNm": "가상대학", "departmentKorNm": "가상학과",
            "progCorsFgNm": "학사", "schregFgNm": "재학", "korName": "홍길동", "resNo": FAKE_RESIDENT_NO, "eStuno": "e1",
        }]},
        SSFC + "findStuLmtInfo.action": {"GRD_CERT004": [{"issuYn": "Y"}]},
        SSFC + "findStuBookEai.action": {"EAI_INFO": [{"cnt": "0"}]},
        SSFC + "findStuLendTtAmtInfo.action": {"GRD_CERT004": [{"cnt": 0}]},
        SSFC + "findCerteCdRegList.action": {"GRD_CERT004": [
            _cert("03", "재적증명서"), _cert("19", "학적부사본", eng="N"), _cert("22", "등록금납부확인서"),
            _cert("65", "교육비납입증명서", eng="N"), _cert("77", "유료증명서", kor_fee=1000),
        ]},
        "/cer/bsim/ctcr/findCertCondList.action": {"WSD_CERT015": [
            {"certCd": "03", "certCondFg": "U120700001", "certCondFgNm": "석차표시"},
            {"certCd": "03", "certCondFg": "U120700000", "certCondFgNm": "없음"},
        ]},
        "/cer/ctis/ctis/findCerteStuInfo.action": {"WSD_CERTINFO": [
            {"yearCd": "2098", "yearCdNm": "2098년 전체"}, {"yearCd": "2098U000200001U000300001", "yearCdNm": "2098년 1학기"},
        ]},
        ICAI + "findInetCertAplyIssuElList.action": {"GRD_CERT005": [
            _hist(1000001, "재적증명서", valid="N", aply="20980101"), _hist(1000002, "재적증명서", aply="20990301"),
            _hist(1000003, "성적증명서", st="U120500002", aply="20990302"),
        ]},
        "/com/com/sstm/attc/findFileMngt.action": {"GRD_SSTM040": [{"attcFileNo": "F1", "attcFileDetaNo": "1", "logicFileNm": "가상이름.pdf", "delYn": "N"}]},
    }
    data.update(over)
    return data


class CertListHistoryTest(unittest.TestCase):
    def test_list_with_fees_options_years_and_no_private_fields(self):
        r = certificates.cert_list(client=FakeClient(_cert_data()))
        self.assertTrue(r["can_issue"])
        self.assertEqual(r["identities"][0]["label"], "가상대학 가상학과 학사 재학")
        by = {c["code"]: c for c in r["certificates"]}
        self.assertTrue(by["03"]["english"])
        self.assertFalse(by["19"]["english"])
        self.assertEqual(by["03"]["print_options"], [{"code": "U120700001", "name": "석차표시"}])
        self.assertEqual(by["22"]["year_choices"][0], {"value": "2098", "name": "2098년 전체"})
        self.assertNotIn("issue_here", by["65"])  # driven now (year, period and notice handled)
        self.assertEqual(by["65"]["year_choices"], [])
        self.assertEqual(by["77"]["fee_korean"], 1000)
        dumped = json.dumps(r, ensure_ascii=False)
        for secret in (FAKE_RESIDENT_NO, "홍길동", "2099-00000"):
            self.assertNotIn(secret, dumped)

    def test_resident_number_never_sent_back_to_the_site(self):
        c = FakeClient(_cert_data())
        certificates.cert_issue(["03"], client=c)
        for path, body, _ in c.calls:
            self.assertNotIn(FAKE_RESIDENT_NO, json.dumps(body), path)

    def test_blockers_are_reported(self):
        r = certificates.cert_list(client=FakeClient(_cert_data(**{
            SSFC + "findStuBookEai.action": {"EAI_INFO": [{"cnt": "2"}]},
            SSFC + "findStuLendTtAmtInfo.action": {"GRD_CERT004": [{"cnt": 1}]},
        })))
        self.assertFalse(r["can_issue"])
        self.assertEqual(len(r["blocked_reasons"]), 2)

    def test_history_items_validity_and_ids(self):
        c = FakeClient(_cert_data())
        r = certificates.cert_history(since="2098-01-01", until="2099-12-31", client=c)
        self.assertEqual(r["count"], 3)
        self.assertEqual([i["id"] for i in r["items"]], ["1000003", "1000002", "1000001"])
        newest_valid = r["items"][1]
        self.assertTrue(newest_valid["valid"])
        self.assertTrue(newest_valid["downloadable"])
        self.assertFalse(r["items"][2]["downloadable"])
        body = c.calls[0][1]["SNU"]
        self.assertEqual((body["begDt"], body["endDt"], body["isuuGubun"]), ("20980101", "20991231", "E"))
        self.assertNotIn("가상이름", json.dumps(r, ensure_ascii=False))
        self.assertNotIn("2099-00000", json.dumps(r, ensure_ascii=False))

    def test_today_is_korean_date_even_on_a_utc_server(self):
        import datetime as dt

        utc_evening = dt.datetime(2099, 3, 1, 18, 0, tzinfo=dt.timezone.utc)  # already 3/2 in Korea

        class _Clock(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return utc_evening.astimezone(tz) if tz else utc_evening.replace(tzinfo=None)

        with mock.patch("datetime.datetime", _Clock):
            self.assertEqual(certificates._today(), dt.date(2099, 3, 2))
            self.assertEqual(certificates._today_minus(0), "20990302")
            c = FakeClient(_cert_data())
            certificates.cert_history(client=c)
        self.assertEqual(c.calls[0][1]["SNU"]["endDt"], "20990302")

    def test_password_only_certificate_is_not_driven(self):
        self.assertIn("64", certificates._NOT_DRIVEN)
        self.assertIn("비밀번호", certificates._NOT_DRIVEN["64"])

    def test_history_kinds_and_bad_input(self):
        c = FakeClient({ICAI + "findInetCertAplyIssuPstList.action": {"GRD_CERT002": [_hist(5, "졸업증명서")]}})
        r = certificates.cert_history(kind="postal", client=c)
        self.assertEqual(r["count"], 1)
        self.assertNotIn("valid", r["items"][0])
        with self.assertRaises(security.InputValidationError):
            certificates.cert_history(kind="fax", client=c)
        with self.assertRaises(security.InputValidationError):
            certificates.cert_history(since="2099-1-1", client=c)


class CertDownloadTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("SNU_DATA_DIR")
        os.environ["SNU_DATA_DIR"] = self._tmp.name

    def tearDown(self):
        if self._old is None:
            os.environ.pop("SNU_DATA_DIR", None)
        else:
            os.environ["SNU_DATA_DIR"] = self._old
        self._tmp.cleanup()

    def test_download_valid_pdf_to_private_file(self):
        c = FakeClient(_cert_data())
        r = certificates.cert_download("1000002", client=c)
        self.assertTrue(r["ok"])
        saved = os.path.normcase(os.path.realpath(r["path"]))
        self.assertTrue(saved.startswith(os.path.normcase(os.path.realpath(self._tmp.name))), saved)
        self.assertTrue(r["path"].endswith(".pdf"))
        self.assertIn("재적증명서", r["path"])
        with open(r["path"], "rb") as fh:
            self.assertTrue(fh.read().startswith(b"%PDF"))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(r["path"]).st_mode), 0o600)
        path, query = c.fetched[0]
        self.assertEqual(path, "/com/download/downloadWebFile.action")
        self.assertEqual((query["attcFileNo"], query["attcFileDetaNo"], query["pgmCd"]), ("F1", "1", certificates.PGM_HISTORY))

    def test_refuses_expired_unissued_unknown_and_non_pdf(self):
        c = FakeClient(_cert_data())
        for issue_id, word in (("1000001", "유효기간"), ("1000003", "발급이 끝나지"), ("4242", "찾지 못했어")):
            with self.subTest(issue_id=issue_id):
                with self.assertRaises(RuntimeError) as cm:
                    certificates.cert_download(issue_id, client=c)
                self.assertIn(word, str(cm.exception))
        self.assertEqual(c.fetched, [])
        with self.assertRaises(RuntimeError):
            certificates.cert_download("1000002", client=FakeClient(_cert_data(), pdf=b"<html>login</html>"))
        with self.assertRaises(security.InputValidationError):
            certificates.cert_download("../etc", client=c)


class CertIssueTest(unittest.TestCase):
    def test_preview_sends_nothing(self):
        c = FakeClient(_cert_data())
        r = certificates.cert_issue([{"code": "03"}], client=c)
        self.assertEqual(r["status"], "preview")
        self.assertTrue(r["ok"])
        self.assertFalse(r["executed"])
        self.assertEqual(r["certificates"][0]["korean"], 1)
        self.assertEqual(r["certificates"][0]["english"], 0)
        for name in ("findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveTsaCerteStuInfo.action"):
            self.assertNotIn(name, c.paths())

    def test_problems(self):
        c = FakeClient(_cert_data())
        cases = [
            ([{"code": "99"}], {}, "", "목록에 없어"),
            ([{"code": "65"}], {}, "", "발급 기간"),
            ([{"code": "19", "english": 1}], {}, "A017800001", "영문으로는 발급되지 않아"),
            ([{"code": "77"}], {}, "", "수수료"),
            ([{"code": "22"}], {}, "", "optVal4"),
            ([{"code": "03", "english": 1}], {}, "", "영문 이름"),  # no English name on record: the page disables English copies
        ]
        for certs, opts, purpose, word in cases:
            with self.subTest(word=word):
                r = certificates.cert_issue(certs, options=opts, purpose=purpose, execute=True, client=c)
                self.assertEqual(r["status"], "not_ready")
                self.assertFalse(r["ok"])
                self.assertTrue(any(word in p for p in r["problems"]), r["problems"])
        self.assertNotIn("saveTsaCerteStuInfo.action", c.paths())

    def test_blocked_identity_is_not_ready(self):
        r = certificates.cert_issue(["03"], client=FakeClient(_cert_data(**{SSFC + "findStuLmtInfo.action": {"GRD_CERT004": [{"issuYn": "N"}]}})))
        self.assertEqual(r["status"], "not_ready")

    def test_input_validation(self):
        c = FakeClient(_cert_data())
        bad = [
            ([], {}, ""),
            ([{"code": "03", "korean": 6}], {}, ""),
            ([{"code": "03", "korean": 0}], {}, ""),
            ([{"code": "0 3"}], {}, ""),
            ([{"code": "03"}, {"code": "03"}], {}, ""),
            ([{"code": "03"}], {"optVal99": "1"}, ""),
            ([{"code": "03"}], {"optVal4": "x=y"}, ""),
            ([{"code": "03"}], {}, "A0000"),
        ]
        for certs, opts, purpose in bad:
            with self.subTest(certs=certs, opts=opts, purpose=purpose):
                with self.assertRaises(security.InputValidationError):
                    certificates.cert_issue(certs, options=opts, purpose=purpose, client=c)

    def test_execute_follows_page_sequence_and_finds_new_item(self):
        state = {"saved": False}
        base = _cert_data()
        old_rows = base[ICAI + "findInetCertAplyIssuElList.action"]["GRD_CERT005"]

        def hist(_c):
            rows = list(old_rows) + ([_hist(1000009, "등록금납부확인서", aply="20990310")] if state["saved"] else [])
            return {"GRD_CERT005": rows}

        dsp = dict(base[SSFC + "findStuInfoGubunDsp.action"]["GRD_CERT004"][0], engNm="HONG GILDONG")
        data = _cert_data(**{
            SSFC + "findStuInfoGubunDsp.action": {"GRD_CERT004": [dsp]},
            ICAI + "findInetCertAplyIssuElList.action": hist,
            SSFC + "findCerteCdRegTmpList.action": {"dGridCert002": [{"certCd": "22", "korCnt": 1, "engCnt": 1}]},
            SSFC + "saveTsaCerteStuInfo.action": lambda _c: state.update(saved=True) or {},
        })
        c = FakeClient(data)
        r = certificates.cert_issue(
            [{"code": "22", "korean": 1, "english": 1}], purpose="A017800001", options={"optVal4": "2098"}, execute=True, client=c
        )
        self.assertEqual(r["status"], "applied")
        self.assertTrue(r["executed"])
        self.assertEqual(r["new_items"][0]["id"], "1000009")
        seq = [p for p in c.paths() if p in ("findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveTsaCerteStuInfo.action")]
        self.assertEqual(seq, ["findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveTsaCerteStuInfo.action"])
        del_body = next(b for p, b, _ in c.calls if p.endswith("findCerteCdRegTmpAllDel.action"))
        self.assertEqual(del_body, {})  # the page empties the basket with no parameters
        tmp_body = next(b for p, b, _ in c.calls if p.endswith("findCerteCdRegTmpList.action"))
        # every listed certificate goes (the page marks all rows changed), counts as text
        rows = {r["certCd"]: r for r in tmp_body["dGridCert002"]}
        self.assertEqual(set(rows), {"03", "19", "22", "65", "77"})
        self.assertEqual((rows["22"]["korCnt"], rows["22"]["engCnt"], rows["22"]["rowStatus"]), ("1", "1", "update"))
        self.assertEqual((rows["03"]["korCnt"], rows["03"]["engCnt"], rows["03"]["watmRemovYn"]), ("0", "0", "N"))
        self.assertEqual(tmp_body["SNU"]["optVal4"], "2098")
        self.assertEqual(tmp_body["SNU"]["optVal13"], "U120700004,")
        self.assertEqual((tmp_body["SNU"]["issuUseFg"], tmp_body["SNU"]["optVal6"]), ("", ""))  # the student page never asks
        self.assertIn("purpose_note", r)
        save_body = next(b for p, b, _ in c.calls if p.endswith("saveTsaCerteStuInfo.action"))
        self.assertEqual(save_body["SNU"]["certeIssuMthdFg"], certificates.ELECTRONIC)
        self.assertEqual(save_body["dGridCert002"], [{"certCd": "22", "korCnt": 1, "engCnt": 1}])

    def test_execute_stops_when_basket_is_empty(self):
        c = FakeClient(_cert_data(**{SSFC + "findCerteCdRegTmpList.action": {"dGridCert002": []}}))
        r = certificates.cert_issue(["03"], execute=True, client=c)
        self.assertEqual(r["status"], "basket_failed")
        self.assertNotIn("saveTsaCerteStuInfo.action", c.paths())


class TaxCertTest(unittest.TestCase):
    """교육비납입증명서: the year-end tax window, a year with payments, and the student's acknowledgement."""

    PERIOD_OPEN = {"WSD_CERTINFO": [{"recvDtYn": "Y", "sysDt": "20990120", "recvFrDt": "20990115", "recvToDt": "20990228"}]}
    YEARS = {"WSD_CERTINFO": [{"yearCd": "2098", "korNm": "2098년"}]}

    def _data(self, period=None, years=None, saved=None):
        over = {
            "/cer/ctis/ctis/findCerteStuInfo7.action": period if period is not None else self.PERIOD_OPEN,
            "/cer/ctis/ctis/findCerteStuInfo6.action": years if years is not None else self.YEARS,
            SSFC + "findCerteCdRegTmpList.action": {"dGridCert002": [{"certCd": "65", "korCnt": 1, "engCnt": 0}]},
        }
        if saved is not None:
            over[SSFC + "saveTsaCerteStuInfo.action"] = lambda _c: saved.update(done=True) or {}
        return _cert_data(**over)

    def test_preview_shows_the_notice_to_confirm(self):
        r = certificates.cert_issue(["65"], options={"optVal16": "2098"}, client=FakeClient(self._data()))
        self.assertEqual(r["status"], "preview")
        self.assertEqual([x["id"] for x in r["needs_confirmation"]], ["paid_doc_notice"])
        self.assertIn("학자금대출", r["needs_confirmation"][0]["text"])
        self.assertFalse(r["verified"])

    def test_not_sent_without_the_students_confirmation(self):
        saved = {}
        c = FakeClient(self._data(saved=saved))
        r = certificates.cert_issue(["65"], options={"optVal16": "2098"}, execute=True, client=c)
        self.assertEqual((r["status"], r["missing_confirmations"]), ("needs_confirmation", ["paid_doc_notice"]))
        self.assertNotIn("findCerteCdRegTmpAllDel.action", c.paths())
        self.assertFalse(saved)

    def test_sent_with_confirmation_and_year(self):
        saved = {}
        c = FakeClient(self._data(saved=saved))
        certificates.cert_issue(["65"], options={"optVal16": "2098"}, confirmations=["paid_doc_notice"], execute=True, client=c)
        self.assertTrue(saved.get("done"))
        tmp_body = next(b for p, b, _ in c.calls if p.endswith("findCerteCdRegTmpList.action"))
        self.assertEqual(tmp_body["SNU"]["optVal16"], "2098")

    def test_window_years_and_choice_are_checked(self):
        cases = [
            (self._data(period={"WSD_CERTINFO": [{"recvDtYn": "Y", "sysDt": "20990301", "recvFrDt": "20990115", "recvToDt": "20990228"}]}),
             {"optVal16": "2098"}, "2099-01-15 ~ 2099-02-28"),
            (self._data(period={"WSD_CERTINFO": None}), {"optVal16": "2098"}, "발급 기간이 아니야"),
            (self._data(years={"WSD_CERTINFO": None}), {}, "교육비납입 내역이 없어"),
            (self._data(), {}, "optVal16"),
            (self._data(), {"optVal16": "2090"}, "중 하나여야"),
        ]
        for data, opts, word in cases:
            with self.subTest(word=word):
                c = FakeClient(data)
                r = certificates.cert_issue(["65"], options=opts, confirmations=["paid_doc_notice"], execute=True, client=c)
                self.assertEqual(r["status"], "not_ready")
                self.assertTrue(any(word in p for p in r["problems"]), r["problems"])
                self.assertNotIn("saveTsaCerteStuInfo.action", c.paths())


class CertSafetyTest(unittest.TestCase):
    def test_basket_with_another_certificate_is_not_saved(self):
        saved = {}
        data = _cert_data(**{
            SSFC + "findCerteCdRegTmpList.action": {"dGridCert002": [{"certCdTmp": "65", "korCntTmp": 1}]},
            SSFC + "saveTsaCerteStuInfo.action": lambda _c: saved.update(done=True) or {},
        })
        c = FakeClient(data)
        r = certificates.cert_issue(["03"], execute=True, client=c)
        self.assertEqual(r["status"], "basket_mismatch")
        self.assertFalse(saved)

    def test_unanswered_checks_block(self):
        for over in ({SSFC + "findStuLmtInfo.action": {"GRD_CERT004": []}},
                     {SSFC + "findStuBookEai.action": {}}):
            with self.subTest(over=over):
                r = certificates.cert_issue(["03"], client=FakeClient(_cert_data(**over)))
                self.assertEqual(r["status"], "not_ready")
        r = certificates.cert_issue(["03"], client=FakeClient(_cert_data(), fail={SSFC + "findStuLendTtAmtInfo.action"}))
        self.assertTrue(any("확인하지 못해서" in x for x in r["problems"]))

    def test_other_new_history_rows_are_not_success(self):
        state = {"saved": False}
        old = _cert_data()[ICAI + "findInetCertAplyIssuElList.action"]["GRD_CERT005"]
        data = _cert_data(**{
            ICAI + "findInetCertAplyIssuElList.action": lambda _c: {"GRD_CERT005": list(old) + ([_hist(1000010, "졸업증명서")] if state["saved"] else [])},
            SSFC + "findCerteCdRegTmpList.action": {"dGridCert002": [{"certCdTmp": "03", "korCntTmp": 1}]},
            SSFC + "saveTsaCerteStuInfo.action": lambda _c: state.update(saved=True) or {},
        })
        r = certificates.cert_issue(["03"], execute=True, client=FakeClient(data))
        self.assertEqual(r["status"], "unconfirmed")

    def test_required_remark_options(self):
        data = _cert_data(**{SSFC + "findCerteCdRegList.action": {"GRD_CERT004": [_cert("21", "장학금비수혜확인서", eng="N")]}})
        r = certificates.cert_issue(["21"], client=FakeClient(data))
        self.assertTrue(any("optVal3" in x for x in r["problems"]))
        r = certificates.cert_issue(["22"], options={"optVal4": "1999"}, client=FakeClient(_cert_data()))
        self.assertTrue(any("중 하나여야" in x for x in r["problems"]))

    def test_tax_window_edges_and_closed_flag(self):
        def run(row):
            data = _cert_data(**{
                "/cer/ctis/ctis/findCerteStuInfo7.action": {"WSD_CERTINFO": [row]},
                "/cer/ctis/ctis/findCerteStuInfo6.action": {"WSD_CERTINFO": [{"yearCd": "2098", "korNm": "2098년"}]},
            })
            return certificates.cert_issue(["65"], options={"optVal16": "2098"}, client=FakeClient(data))
        base = {"recvDtYn": "Y", "recvFrDt": "20990115", "recvToDt": "20990228"}
        self.assertEqual(run(dict(base, sysDt="20990115"))["status"], "preview")
        self.assertEqual(run(dict(base, sysDt="20990228"))["status"], "preview")
        self.assertEqual(run(dict(base, sysDt="20990120", recvDtYn="N"))["status"], "not_ready")

    def test_school_error_text_is_scrubbed(self):
        from snu_core import mysnu
        msg = mysnu.scrub_school_message("오류: 홍길동 2099-12345 010-1234-5678 x@y.kr 990101-1234567")
        for secret in ("2099-12345", "010-1234-5678", "x@y.kr", "990101-1234567"):
            self.assertNotIn(secret, msg)


class PrintHandoffTest(unittest.TestCase):
    def test_checks_and_hands_off_without_sending(self):
        c = FakeClient(_cert_data())
        r = certificates.cert_print_handoff([{"code": "03", "korean": 2}], client=c)
        self.assertEqual((r["ok"], r["status"], r["sent"]), (True, "ready_for_student_pc", False))
        self.assertEqual(r["print_url"], certificates.PRINT_URL)
        self.assertIn("재적증명서 (03)", r["pdf_alternative"])
        self.assertIn("파이어폭스", r["limits"])
        for name in ("findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveTsaCerteStuInfo.action"):
            self.assertNotIn(name, c.paths())
        list_bodies = [b["SNU"] for p, b, _ in c.calls if p.endswith("findCerteCdRegList.action")]
        self.assertIn(certificates.INTERNET, [b.get("certeIssuMthdFg") for b in list_bodies])

    def test_problems_and_open_only_on_windows_firefox(self):
        r = certificates.cert_print_handoff(["99"], client=FakeClient(_cert_data()))
        self.assertEqual(r["status"], "not_ready")
        with mock.patch.object(certificates, "_firefox_path", return_value=""):
            r = certificates.cert_print_handoff(["03"], open_browser=True, client=FakeClient(_cert_data()))
        self.assertFalse(r["opened"])
        with mock.patch.object(certificates, "_firefox_path", return_value="C:/ff/firefox.exe"), \
                mock.patch("subprocess.Popen") as popen:
            r = certificates.cert_print_handoff(["03"], open_browser=True, client=FakeClient(_cert_data()))
        self.assertTrue(r["opened"])
        self.assertEqual(popen.call_args[0][0], ["C:/ff/firefox.exe", "-new-tab", certificates.PRINT_URL])

    def test_remote_tool_cannot_open_a_browser(self):
        spec = next(t for t in registry.TOOLS if t.name == "mysnu_cert_print_handoff")
        self.assertNotIn("open_browser", spec.schema["properties"])
        self.assertEqual((spec.access_tier, spec.read_only), ("personal-read", True))


class PostalTest(unittest.TestCase):
    """인터넷 우편신청: fees and the bank account in the preview, the page's call order on execute."""

    RCP = {"name": "받는사람", "zip": "08826", "address": "가상시 가상구 가상로 1", "detail": "101호",
           "phone": "02-000-0000", "mobile": "010-0000-0000", "email": "nobody@example.invalid"}
    PST_HIST = ICAI + "findInetCertAplyIssuPstList.action"

    APPLICANT = {"aplytTelno": "02-999-9999", "aplytHandpNo": "010-9999-9999", "aplytEmail": "applicant@example.invalid"}

    def _data(self, saved=None, basket=None, **extra):
        base = _cert_data()
        dsp = dict(base[SSFC + "findStuInfoGubunDsp.action"]["GRD_CERT004"][0], **self.APPLICANT)
        over = {
            SSFC + "findStuInfoGubunDsp.action": {"GRD_CERT004": [dsp]},
            SSFC + "findCertePstKorAmt.action": {"GRD_CERT004": [{"amt": 3990}]},
            SSFC + "findCerteSealAmt.action": {"GRD_CERT004": [{"amt": 50, "inptId": "STAFF01"}]},
            SSFC + "findCertePstOutList.action": {"GRD_CERT004": [
                {"frnZipAmtCd": "1000000005", "zipFgNm": "EMS", "zipZoneNm": "특정5지역", "zipZoneDesct": "미국", "zipAmt": 20600, "useYn": "Y", "inptId": "STAFF01"},
            ]},
            "/com/noflt/findWebNofltComMultiCd.action": {"WebCommCd": [{"grpCd": "C0102", "cmmnCd": "US", "korNm": "미국"}]},
            SSFC + "findCerteCdRegTmpList.action": {"dGridCert002": basket if basket is not None else [{"certCdTmp": "03", "korCntTmp": 2, "korIssuAmtTmp": 0}]},
            self.PST_HIST: (lambda _c: {"GRD_CERT002": [_hist(7, "재적증명서")] if saved and saved.get("done") else []}),
        }
        if saved is not None:
            over[SSFC + "saveCerteStuPstInfo.action"] = lambda _c: saved.update(done=True) or {}
        over.update(extra)
        return _cert_data(**over)

    def test_info_lists_fees_rates_and_account_without_private_fields(self):
        r = certificates.cert_postal_info(client=FakeClient(self._data()))
        self.assertEqual(r["domestic"], {"delivery": "익일특급", "postage": 3990})
        self.assertEqual(r["sealing_fee_per_sheet"], 50)
        self.assertEqual(r["overseas_rates"][0]["countries"], "미국")
        self.assertEqual(r["payment"]["account"], "301-0146-3422-41")
        dumped = json.dumps(r, ensure_ascii=False)
        for secret in (FAKE_RESIDENT_NO, "홍길동", "2099-00000", "STAFF01", "applicant@example.invalid", "010-9999-9999"):
            self.assertNotIn(secret, dumped)

    def test_preview_totals_and_sends_nothing(self):
        c = FakeClient(self._data())
        r = certificates.cert_postal_apply([{"code": "03", "korean": 2}], recipient=self.RCP, sealing=2, client=c)
        self.assertEqual(r["status"], "preview")
        self.assertEqual(r["fees"], {"certificates": 0, "sealing": 100, "postage": 3990, "total": 4090})
        self.assertIn("4,090원", r["message"])
        for name in ("findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveCerteStuPstInfo.action"):
            self.assertNotIn(name, c.paths())

    def test_execute_follows_the_postal_page(self):
        saved = {}
        c = FakeClient(self._data(saved))
        r = certificates.cert_postal_apply([{"code": "03", "korean": 2}], recipient=self.RCP, sealing=1, execute=True, client=c)
        self.assertEqual((r["status"], r["new_items"][0]["id"]), ("applied", "7"))
        seq = [p for p in c.paths() if p in ("findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveCerteStuPstInfo.action")]
        self.assertEqual(seq, ["findCerteCdRegTmpAllDel.action", "findCerteCdRegTmpList.action", "saveCerteStuPstInfo.action"])
        del_body = next(b for p, b, _ in c.calls if p.endswith("findCerteCdRegTmpAllDel.action"))
        self.assertEqual(del_body, {})
        save = next(b for p, b, _ in c.calls if p.endswith("saveCerteStuPstInfo.action"))
        self.assertEqual(save["dGridCert004"], [{"certCdTmp": "03", "korCntTmp": 2, "korIssuAmtTmp": 0}])
        tmp = next(b for p, b, _ in c.calls if p.endswith("findCerteCdRegTmpList.action"))["SNU"]
        self.assertEqual((tmp["juMinMarkYn"], tmp["basi40Mrks"]), ("N", "N"))
        snu = save["SNU"]
        self.assertEqual((snu["zipGubun"], snu["certeIssuMthdFg"]), (certificates.DOMESTIC, certificates.POSTAL))
        self.assertNotIn("zipSendNm", snu)  # the page never fills it for domestic mail
        self.assertEqual((snu["accptPsnNm"], snu["zipNo"], snu["accptPsnAddr"]), ("받는사람", "08826", "가상시 가상구 가상로 1 101호"))
        # values as the page holds them: sheet count and postage field as text, sums as numbers
        self.assertEqual((snu["sealngShts"], snu["sealngAmt"], snu["sealTotAmt"], snu["pstAmt"], snu["zipSendAmt"]), ("1", 50, 50, "3990", 4040))
        self.assertEqual((snu["zipRemk"], snu["frnAddrCounFg"]), ("", ""))
        self.assertNotIn("fileNm", snu)
        self.assertEqual(snu["remitPsnNm"], "홍길동")  # the page's default payer: the applicant
        self.assertNotIn("홍길동", json.dumps(r, ensure_ascii=False))
        self.assertIn("4,040원", r["message"])

    def test_overseas_needs_rate_and_country(self):
        c = FakeClient(self._data())
        r = certificates.cert_postal_apply(["03"], recipient=self.RCP, overseas_rate="1000000005", country="ZZ", client=c)
        self.assertEqual(r["status"], "not_ready")
        r = certificates.cert_postal_apply(["03"], recipient=self.RCP, overseas_rate="9", country="US", client=c)
        self.assertEqual(r["status"], "not_ready")
        saved = {}
        c = FakeClient(self._data(saved))
        c = FakeClient(self._data(saved, basket=[{"certCdTmp": "03", "korCntTmp": 1, "korIssuAmtTmp": 0}]))
        r = certificates.cert_postal_apply(["03"], recipient=dict(self.RCP, address="1 Test St\nNew York"),
                                           overseas_rate="1000000005", country="US", execute=True, client=c)
        snu = next(b for p, b, _ in c.calls if p.endswith("saveCerteStuPstInfo.action"))["SNU"]
        self.assertEqual((snu["zipGubun"], snu["frnAddrCounFg"], snu["pstAmt"], snu["zipSendNm"]), (certificates.OVERSEAS, "US", 20600, "EMS 특정5지역"))
        # line breaks folded; the page sends one address field (zip folded in) and no overseas zip field
        self.assertEqual((snu["accptPsnAddr"], snu["zipNo"]), ("1 Test St New York 101호 08826 ", ""))

    def test_basket_that_differs_is_cleared_not_saved(self):
        for basket in ([{"certCdTmp": "65", "korCntTmp": 2, "korIssuAmtTmp": 0}], [{"certCdTmp": "03", "korCntTmp": 5, "korIssuAmtTmp": 0}]):
            with self.subTest(basket=basket):
                saved = {}
                c = FakeClient(self._data(saved, basket=basket))
                r = certificates.cert_postal_apply([{"code": "03", "korean": 2}], recipient=self.RCP, execute=True, client=c)
                self.assertEqual(r["status"], "basket_mismatch")
                self.assertFalse(saved)
                self.assertEqual(c.paths().count("findCerteCdRegTmpAllDel.action"), 2)

    def test_fee_from_the_basket_must_match_the_preview(self):
        saved = {}
        c = FakeClient(self._data(saved, basket=[{"certCdTmp": "03", "korCntTmp": 2, "korIssuAmtTmp": 1000}]))
        r = certificates.cert_postal_apply([{"code": "03", "korean": 2}], recipient=self.RCP, execute=True, client=c)
        self.assertEqual(r["status"], "fees_changed")
        self.assertIn("5,990원", r["message"])
        self.assertFalse(saved)

    def test_missing_postage_or_rate_is_not_zero(self):
        c = FakeClient(self._data(**{SSFC + "findCertePstKorAmt.action": {"GRD_CERT004": []}}))
        r = certificates.cert_postal_apply(["03"], recipient=self.RCP, client=c)
        self.assertEqual(r["status"], "not_ready")

    def test_only_students_and_filled_applicant(self):
        base = self._data()
        dsp = dict(base[SSFC + "findStuInfoGubunDsp.action"]["GRD_CERT004"][0], userFg=certificates.OUTSIDER)
        with self.assertRaises(security.InputValidationError):
            certificates.cert_postal_apply(["03"], recipient=self.RCP, client=FakeClient(self._data(**{SSFC + "findStuInfoGubunDsp.action": {"GRD_CERT004": [dsp]}})))
        dsp = dict(base[SSFC + "findStuInfoGubunDsp.action"]["GRD_CERT004"][0], aplytTelno="")
        data = self._data(basket=[{"certCdTmp": "03", "korCntTmp": 1, "korIssuAmtTmp": 0}],
                          **{SSFC + "findStuInfoGubunDsp.action": {"GRD_CERT004": [dsp]}})
        r = certificates.cert_postal_apply(["03"], recipient=self.RCP, client=FakeClient(data))
        self.assertTrue(any("applicant" in x for x in r["problems"]))
        # the page lets the student type the missing field, but its 완료 button then reads $("#aplytTelno"),
        # the record's hidden input that comes first in the page, so the record value ("") is what goes
        saved = {}
        data[SSFC + "saveCerteStuPstInfo.action"] = lambda _c: saved.update(done=True) or {}
        c = FakeClient(data)
        r = certificates.cert_postal_apply(["03"], recipient=self.RCP, applicant={"phone": "02-111-1111"}, execute=True, client=c)
        snu = next(b for p, b, _ in c.calls if p.endswith("saveCerteStuPstInfo.action"))["SNU"]
        self.assertEqual((snu["aplytTelnoVw"], snu["aplytTelno"]), ("", ""))
        self.assertIn("applicant_note", r)

    def test_postal_options_and_page_defaults(self):
        with self.assertRaises(security.InputValidationError):
            certificates.cert_postal_apply(["03"], recipient=self.RCP, options={"optVal16": "2098"}, client=FakeClient(self._data()))
        with self.assertRaises(security.InputValidationError):
            certificates.cert_postal_apply([{"code": "03", "korean": 31}], recipient=self.RCP, client=FakeClient(self._data()))
        with self.assertRaises(security.InputValidationError):
            certificates.cert_postal_apply([str(i).zfill(2) for i in range(11)], recipient=self.RCP, client=FakeClient(self._data()))

    def test_mcp_tool_tiers(self):
        by = {t.name: t for t in registry.TOOLS}
        self.assertEqual((by["mysnu_cert_postal_info"].access_tier, by["mysnu_cert_postal_info"].read_only), ("personal-read", True))
        self.assertEqual((by["mysnu_cert_postal_apply"].access_tier, by["mysnu_cert_postal_apply"].read_only), ("full", False))

    def test_recipient_checked_like_the_page(self):
        c = FakeClient(self._data())
        for bad in ({"name": ""}, {"phone": "02)000"}, {"email": "x"}, {"zip": "12345678"}, {"mobile": " "}):
            with self.subTest(bad=bad):
                with self.assertRaises(security.InputValidationError):
                    certificates.cert_postal_apply(["03"], recipient=dict(self.RCP, **bad), client=c)
        self.assertEqual(c.calls, [])


class ToolsAndCliTest(unittest.TestCase):
    READS = ("mysnu_tuition", "mysnu_cert_list", "mysnu_cert_history", "mysnu_cert_download")
    ACTS = ("mysnu_tuition_installment", "mysnu_cert_issue")

    def test_access_tiers(self):
        for name in self.READS:
            spec = registry.TOOL_MAP[name]
            self.assertEqual(spec.access_tier, "personal-read")
            self.assertTrue(spec.read_only)
            self.assertFalse(registry.is_tool_allowed_in_mode(spec, "public"))
            self.assertTrue(registry.is_tool_allowed_in_mode(spec, "personal-read"))
        for name in self.ACTS:
            spec = registry.TOOL_MAP[name]
            self.assertEqual(spec.access_tier, "full")
            self.assertFalse(spec.read_only)
            self.assertFalse(registry.is_tool_allowed_in_mode(spec, "personal-read"))
            self.assertTrue(registry.is_tool_allowed_in_mode(spec, "full"))
        public = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="public")}
        self.assertFalse(public & set(self.READS + self.ACTS))
        read = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="personal-read")}
        self.assertTrue(set(self.READS) <= read)
        self.assertFalse(read & set(self.ACTS))

    def test_public_mode_call_never_runs(self):
        with mock.patch.object(tuition, "tuition_bill", side_effect=AssertionError("must not run")):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mysnu_tuition", "arguments": {}}},
                access_mode="public",
            )
        self.assertEqual(resp["error"]["code"], -32602)
        with mock.patch.object(certificates, "cert_issue", side_effect=AssertionError("must not run")):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "mysnu_cert_issue", "arguments": {"certs": [{"code": "03"}]}}},
                access_mode="personal-read",
            )
        self.assertEqual(resp["error"]["code"], -32602)

    def test_mcp_calls_in_full_mode(self):
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient(_bill_data())):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mysnu_tuition", "arguments": {"include_history": False}}},
                access_mode="full",
            )
        self.assertNotIn("error", resp)
        self.assertIn("600,000", json.dumps(resp, ensure_ascii=False).replace("600000", "600,000"))
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient(_cert_data())):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "mysnu_cert_issue", "arguments": {"certs": [{"code": "03"}]}}},
                access_mode="full",
            )
        self.assertNotIn("error", resp)
        self.assertIn("preview", json.dumps(resp))
        bad = mcp_server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "mysnu_cert_issue", "arguments": {"certs": [{"code": "03", "korean": 9}]}}},
            access_mode="full",
        )
        self.assertTrue(bad.get("error") or bad["result"].get("isError"))

    def test_cli_commands(self):
        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient(_bill_data())), redirect_stdout(out):
            code = cli.main(["mysnu", "tuition"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("600,000원", text)
        self.assertIn("분납: 신청할 수 있어 (3회)", text)
        self.assertIn("2098년 2학기", text)

        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient(_bill_data())), redirect_stdout(out):
            cli.main(["mysnu", "installment", "apply", "--reason", "생활비", "--guardian-consent"])
        self.assertIn("preview", out.getvalue())
        self.assertIn("3회차: 200,500원", out.getvalue())

        out = io.StringIO()
        base = _cert_data()
        dsp = dict(base[SSFC + "findStuInfoGubunDsp.action"]["GRD_CERT004"][0], engNm="HONG GILDONG")
        named = _cert_data(**{SSFC + "findStuInfoGubunDsp.action": {"GRD_CERT004": [dsp]}})
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient(named)), redirect_stdout(out):
            cli.main(["mysnu", "cert", "list"])
            cli.main(["mysnu", "cert", "history", "--since", "2098-01-01", "--until", "2099-12-31"])
            cli.main(["mysnu", "cert", "issue", "22:1:1", "--purpose", "A017800001", "--opt", "optVal4=2098"])
        text = out.getvalue()
        self.assertIn("03 재적증명서", text)
        self.assertIn("받기 가능", text)
        self.assertIn("상태: preview", text)
        self.assertIn("영문 1부", text)

        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient(_cert_data())), redirect_stdout(out):
            with redirect_stderr(io.StringIO()):
                cli.main(["mysnu", "cert", "issue", "03:x"])
        self.assertNotIn("상태:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
