"""mySNU student-status acts: each request body pinned to the SHINE screen it copies (offline, made-up values).

Every body here is built by the real act code at execute=True against a fake client, so nothing leaves the
machine (a socket guard makes sure of it). The expected shapes come from the school's screen code:
`BindFields.addRow` = every named, enabled field of the container (shine_screens snapshots) + `rowStatus:
"insert"`, then the screen's setValue() calls; a bound server row that the screen edits goes out with
`rowStatus: "update"`.
"""

from __future__ import annotations

import base64
import socket
import unittest
from unittest import mock

from snu_core import shine_screens
from snu_core import student_status as ss
try:  # `unittest discover -s tests` puts tests/ itself on the path
    from test_status_scholarship import FAKE_PHONE, FAKE_STUNO, FakeShine, _run
except ImportError:  # `python -m unittest tests.test_screen_shape_status`
    from tests.test_status_scholarship import FAKE_PHONE, FAKE_STUNO, FakeShine, _run

PDF = [{"name": "proof.pdf", "content_base64": base64.b64encode(b"%PDF-1.4").decode()}]
FILE_CTNT = "proof.pdf 외 0건"

# The 복학 request accepted by the school when sent live (2026-12): exactly these row keys.
LIVE_RETURN_KEYS = {
    "schyy", "shtmFg", "shtmFgNm", "schregModAplyDt", "posiDeptCd", "stuno", "thtmShyr", "regFg", "rowStatus", "schregModFg",
    "accpStFgNm", "schregModResnFg", "strSchregModResnFg", "enstDt", "dcmiDt", "hmcmDt", "attachNo", "attachNoNm",
    "cnclAplyDt", "schregModCnclAplyResnFg", "cnclResn",
}


class ShapeFake(FakeShine):
    def __init__(self) -> None:
        super().__init__()
        self.consented = True
        self.quit_state = ""
        self.leave_applied = False
        self.chg_rows: list[dict] | None = None
        self.transfer_row = {"accpStFg": ss.APPLIED, "posiAccpStFg": "", "aplySchyy": "2099", "aplyShtmFg": "U000200001",
                             "univNm": "가상대학", "departmentNm": "가상학과", "aplyDayngtFg": "C013200001", "stuno": FAKE_STUNO}
        self.mj_rows = [
            {"univNm": "가상대학", "departmentNm": "가상학부", "majorNm": "가상전공A", "accpStFg": None, "aplyDesireSeq": None},
            {"univNm": "가상대학", "departmentNm": "가상학부", "majorNm": "가상전공B", "accpStFg": None, "aplyDesireSeq": None},
        ]
        self.windows["uniMjAplyPosbList"] = [{"aplyBussNm": "전공배정", "aplyCtnt": "전공배정 신청", "pgmSrcNm": "MjAsgnAply.html", "aplyScreenUrl": "U031304"}]
        self.windows["uniSchregChgAplyPosbList"] = [{"aplyBussNm": "정정", "aplyCtnt": "학적부 정정", "pgmSrcNm": "SchregChgAply.html", "aplyScreenUrl": "U030308"}]
        self.history_rows["uniChgsubAply"] = [{"aplyFgNm": "전과", "aplyCtnt": "전과", "aplyDt": "20990102", "progStFgNm": "신청",
                                               "pgmSrcNm": "ChgsubAply.html", "aplySchyy": "2099", "aplyShtmFg": "U000200001", "aplyDeptCd": "D1"}]

    def sent(self, name: str) -> dict:
        hits = [b for p, b in self.calls if p.endswith("/" + name + ".action")]
        assert len(hits) == 1, (name, self.names())
        return hits[0]

    def call(self, path: str, body: dict, pgm: str, **kw) -> dict:  # noqa: C901 - a router
        n = path.rsplit("/", 1)[1].replace(".action", "")
        snu = body.get("SNU") if isinstance(body.get("SNU"), dict) else {}
        if n == "findFileCtnt":
            self.calls.append((path, body))
            return {"GRD_SSTM040": [{"fileCtnt": FILE_CTNT}]}
        if n == "findQuitAplyList":
            self.calls.append((path, body))
            return {"L": [{"accpStFg": self.quit_state, "schregModFg": "U030300026", "stuno": FAKE_STUNO}]} if self.quit_state else {"L": None}
        if n == "findPopUniCommonPopStdInfoList":
            self.calls.append((path, body))
            return {"L": [{"schregFg": "U030200001", "shyr": "3", "bankFg": "A061400001", "bacctNo": "000-0000-0000", "depotrNm": "가학생"}]}
        if n == "saveQuitAplyList":
            self.calls.append((path, body))
            self.quit_state = body["SNU"]["accpStFg"]
            return {"rData": ["ok"]}
        if n == "findCeastAply" and snu.get("strAddYn") == "N":
            self.calls.append((path, body))
            return {"DET_SREG404": [{"schyy": "2099", "shtmFg": "U000200001", "schregModFg": "U030300004", "schregModSeq": "1",
                                     "accpStFg": ss.APPLIED if self.leave_applied else ss.CANCELLED, "tuitRetAplyYn": "N", "stuno": FAKE_STUNO}]}
        if n == "saveCeastAply" and body["MSV_SREG404"].get("accpStFg") == ss.CANCELLED:
            self.leave_applied = False
        if n == "findSchregChgAplyChkList":
            self.calls.append((path, body))
            return {"L": self.chg_rows}
        if n in ("saveSchregChgAply", "deleteSchregChgAply"):
            self.calls.append((path, body))
            row = dict(body["DET_SREG111"])
            self.chg_rows = [dict(row, accpStFg=ss.APPLIED if n == "saveSchregChgAply" else ss.CANCELLED)]
            return {"rData": ["ok"]}
        if n == "findChgsubAplyBasiRegChkList":
            self.calls.append((path, body))
            return {"DET_SREG513": [dict(self.transfer_row)]}
        if n == "findMjAsgnStudInfo":
            self.calls.append((path, body))
            return {"L": [{"stuno": FAKE_STUNO}]}
        if n == "findMjAsgnAplyChoicePosbMjList":
            self.calls.append((path, body))
            return {"L": [dict(r) for r in self.mj_rows]}
        if n == "saveMjAsgnAplyList":
            self.calls.append((path, body))
            ins = [r for r in body["GRD_SREG522"] if r.get("rowStatus") == "insert"]
            for r in self.mj_rows:
                r["accpStFg"] = ss.APPLIED if ins else None
            return {"rData": ["ok"]}
        return super().call(path, body, pgm)


def _no_network(*_a, **_k):
    raise AssertionError("a test tried to open a network connection")


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        p = mock.patch.object(socket.socket, "connect", _no_network)
        p.start()
        self.addCleanup(p.stop)

    def apply(self, c: ShapeFake, form: str, **kw) -> dict:
        return _run(lambda: ss.mysnu_status_apply(form, execute=True, **kw), c)

    def assertUnverifiedRequest(self, r: dict) -> None:
        self.assertIs(r["request_verified"], False)
        self.assertEqual(r["request_note"], ss.REQUEST_UNVERIFIED_NOTE)


class ReturnShapeTest(_Base):
    def test_new_row_is_the_live_request(self):
        c = ShapeFake()
        r = self.apply(c, "return")
        self.assertTrue(r["executed"])
        self.assertIs(r["request_verified"], True)
        body = c.sent("saveReshAplyList")
        self.assertEqual(set(body), {"MSV_SREG404", "SNU"})
        self.assertEqual(body["SNU"], {"accpStFg": ss.APPLIED, "handTelno": FAKE_PHONE})
        row = body["MSV_SREG404"][0]
        self.assertEqual(set(row), LIVE_RETURN_KEYS)  # identical to what the school accepted live
        self.assertEqual(shine_screens.missing_keys("ReshAply", "dFrmSreg404", row), [])
        self.assertEqual(row["rowStatus"], "insert")
        self.assertEqual((row["schyy"], row["shtmFg"], row["schregModFg"], row["regFg"], row["thtmShyr"]), ("2099", "U000200001", "U030300015", "C017200001", "3"))
        for k in ("accpStFgNm", "schregModResnFg", "strSchregModResnFg", "enstDt", "dcmiDt", "hmcmDt", "attachNo", "attachNoNm",
                  "cnclAplyDt", "schregModCnclAplyResnFg", "cnclResn"):
            self.assertEqual(row[k], "", k)

    def test_military_return_sets_reason_dates_and_file_name(self):
        c = ShapeFake()
        orig = c.call

        def call(path, body, pgm, **kw):
            if path.endswith("findPopUniCommonPopStdInfoList2.action"):
                c.calls.append((path, body))
                return {"L": [{"schregModFg": "U030300014"}]}
            if path.endswith("findFileCtnt.action"):
                # the screen puts the file number in the URL
                self.assertEqual(kw.get("query", {}).get("attcFileNo"), body["SNU"]["attcFileNo"])
            return orig(path, body, pgm, **kw)

        c.call = call  # type: ignore[method-assign]
        r = self.apply(c, "return", reason="제대", enlist_date="2097-01-01", discharge_date="2098-10-01", attachments=PDF)
        self.assertTrue(r["executed"])
        self.assertUnverifiedRequest(r)
        row = c.sent("saveReshAplyList")["MSV_SREG404"][0]
        self.assertEqual(set(row), LIVE_RETURN_KEYS)
        self.assertEqual((row["schregModFg"], row["schregModResnFg"], row["strSchregModResnFg"]), ("U030300016", "U030400030", "U030400030"))
        self.assertEqual((row["enstDt"], row["dcmiDt"], row["hmcmDt"]), ("20970101", "20981001", ""))
        self.assertTrue(row["attachNo"])
        self.assertEqual(row["attachNoNm"], FILE_CTNT)  # the popup writes findFileCtnt's fileCtnt

    def test_cancel_sends_bound_row_as_update(self):
        c = ShapeFake()
        c.resh_state = ss.APPLIED
        r = self.apply(c, "return", action="cancel", cancel_reason="계획 변경")
        self.assertUnverifiedRequest(r)
        body = c.sent("saveReshAplyList")
        self.assertEqual(body["SNU"], {"accpStFg": ss.CANCELLED, "handTelno": FAKE_PHONE})
        row = body["MSV_SREG404"][0]
        self.assertEqual(row["rowStatus"], "update")
        self.assertEqual((row["cnclAplyDt"], row["schregModCnclAplyResnFg"], row["cnclResn"]), ("20990101", "U001000001", "계획 변경"))
        self.assertEqual(row["accpStFg"], ss.APPLIED)  # the screen leaves the row's own status; SNU.accpStFg carries the change


class WithdrawShapeTest(_Base):
    def test_new_row_matches_quit_screen(self):
        c = ShapeFake()
        r = self.apply(c, "withdraw", reason="진로 변경")
        self.assertTrue(r["executed"])
        self.assertUnverifiedRequest(r)
        body = c.sent("saveQuitAplyList")
        self.assertEqual(body["SNU"], {"accpStFg": ss.APPLIED, "handTelno": FAKE_PHONE})
        row = body["MSV_SREG404"][0]
        want = set(shine_screens.field_names("QuitAply", "dFrmSreg404")) | {
            "rowStatus", "shtmFg", "schregModFg", "posiDeptCd", "stuno", "bacctNoYn"}
        self.assertEqual(set(row), want)
        self.assertNotIn("attachNo", row)  # the screen only writes it when a file is attached
        self.assertEqual(row["rowStatus"], "insert")
        self.assertEqual((row["schregModFg"], row["bacctNoYn"], row["schregModResnFg"], row["schregModResn"]), ("U030300026", "N", "U030400036", ""))
        self.assertEqual((row["bankFg"], row["thtmShyr"]), ("A061400001", "3"))

    def test_cancel_sends_bound_row_as_update(self):
        c = ShapeFake()
        c.quit_state = ss.APPLIED
        r = self.apply(c, "withdraw", action="cancel", cancel_reason="계속 다님")
        self.assertUnverifiedRequest(r)
        body = c.sent("saveQuitAplyList")
        self.assertEqual(body["SNU"]["accpStFg"], ss.CANCELLED)
        row = body["MSV_SREG404"][0]
        self.assertEqual((row["rowStatus"], row["cnclYn"], row["schregModCnclAplyResnFg"], row["cnclResn"]), ("update", "Y", "U001000001", "계속 다님"))


class LeaveShapeTest(_Base):
    ARGS = dict(leave_type="질병", reason="부상", return_year=2099, return_term=2, tuition_refund="carry_over", attachments=PDF,
                confirmations=["tuition_refund_final"])

    def test_bound_row_gets_only_screen_keys(self):
        c = ShapeFake()
        r = self.apply(c, "leave", **self.ARGS)
        self.assertTrue(r["executed"], r)
        self.assertUnverifiedRequest(r)
        body = c.sent("saveCeastAply")
        self.assertEqual(set(body), {"MSV_SREG404"})
        row = body["MSV_SREG404"]
        self.assertIsInstance(row, dict)  # the screen sends the row itself, not a list
        self.assertEqual(row["rowStatus"], "update")
        for k in ("detaShtmFg", "basicHuhakCnt", "basicBokhakSchyy", "basicBokhakShtmFg", "schregModPosbCnt", "stdtrCounFg", "enstDt", "milsvKndFg"):
            self.assertNotIn(k, row)
        self.assertEqual(row["strMilsvKndFg"], "")
        self.assertEqual((row["schregModFg"], row["strSchregModFg"], row["schregModResnFg"], row["strSchregModResnFg"]),
                         ("U030300005", "U030300005", "U030400006", "U030400006"))
        self.assertEqual((row["accpStFg"], row["detaBussCd"], row["tuitRetAplyYn"], row["handTelno"]), (ss.APPLIED, "B0010", "N", FAKE_PHONE))
        self.assertEqual((row["regFg"], row["ceastToSchyy"], row["ceastToShtmFg"]), ("C017200003", "2099", "U000200002"))
        self.assertEqual(row["attachNoNm"], FILE_CTNT)
        # keys of the bound server row stay as they were
        self.assertEqual(row["enroRegFg"], "C017200003")

    def test_cancel_sends_bound_row_as_update(self):
        c = ShapeFake()
        c.leave_applied = True
        r = self.apply(c, "leave", action="cancel", cancel_reason="계획 변경")
        self.assertTrue(r["executed"], r)
        self.assertUnverifiedRequest(r)
        row = c.sent("saveCeastAply")["MSV_SREG404"]
        self.assertEqual(row["rowStatus"], "update")
        self.assertEqual((row["accpStFg"], row["cnclYn"], row["cnclResn"], row["schregModCnclAplyResnFg"], row["detaBussCd"], row["tuitRetAplyYn"]),
                         (ss.CANCELLED, "Y", "계획 변경", "U001000001", "B0010", "N"))


class RecordFixShapeTest(_Base):
    ARGS = dict(new_korean_name="가새이름", new_english_name="GA SAEIREUM", new_hanja_name="假", reason="개명")

    def test_new_row_matches_screen(self):
        c = ShapeFake()
        r = self.apply(c, "record_fix", **self.ARGS)
        self.assertTrue(r["executed"], r)
        self.assertUnverifiedRequest(r)
        body = c.sent("saveSchregChgAply")
        self.assertEqual(set(body), {"DET_SREG111", "SNU"})
        self.assertIn("strProgCorsFg", body["SNU"])
        params = body["DET_SREG111"]
        self.assertIsInstance(params, dict)
        self.assertNotIn("rpstpersNo", params)
        self.assertEqual(shine_screens.missing_keys("SchregChgAply", "dFrmSreg111", params), [])
        self.assertEqual(params["rowStatus"], "insert")
        self.assertEqual((params["befchgStdKorNm"], params["aftchgStdKorNm"], params["aftchgStdEngNm"], params["chgResn"]),
                         ("가학생", "가새이름", "GA SAEIREUM", "개명"))
        self.assertEqual((params["schregEntryChgAplySeq"], params["accpStFgNm"], params["aplyDt"]), (1, "", "20990101"))
        for k in ("befchgGenFg", "aftchgGenFg", "befchgNatiFg"):  # disabled in the HTML but setValue()d
            self.assertIn(k, params)
        # findSchregBaseListWeb's row sits under the form row ($.extend(hurt200Row, formRow))
        self.assertEqual(params["korNm"], "가학생")

    def test_draft_row_is_copied_into_a_new_row(self):
        c = ShapeFake()
        c.chg_rows = [{"aplyDt": "20981231", "stuno": FAKE_STUNO, "accpStFg": None, "chgResn": "예전 사유", "befchgStdKorNm": "가학생",
                       "aftchgStdKorNm": "가학생", "schregEntryChgAplySeq": 3, "serverOnlyKey": "x"}]
        r = self.apply(c, "record_fix", **self.ARGS)
        self.assertTrue(r["executed"], r)
        params = c.sent("saveSchregChgAply")["DET_SREG111"]
        self.assertEqual(params["rowStatus"], "insert")
        self.assertNotIn("serverOnlyKey", params)
        self.assertEqual((params["schregEntryChgAplySeq"], params["aplyDt"]), (3, "20981231"))

    def test_cancel_sends_copied_row_to_delete(self):
        c = ShapeFake()
        c.chg_rows = [{"aplyDt": "20981231", "stuno": FAKE_STUNO, "accpStFg": ss.APPLIED, "accpStFgNm": "신청", "chgResn": "개명",
                       "schregEntryChgAplySeq": 2, "schaffAccpDmndNo": "N1", "serverOnlyKey": "x"}]
        r = self.apply(c, "record_fix", action="cancel")
        self.assertTrue(r["executed"], r)
        self.assertUnverifiedRequest(r)
        params = c.sent("deleteSchregChgAply")["DET_SREG111"]
        self.assertEqual(params["rowStatus"], "insert")  # the screen addRow()s and copies, even to cancel
        self.assertEqual((params["accpStFg"], params["schaffAccpDmndNo"], params["schregEntryChgAplySeq"]), (ss.APPLIED, "N1", 2))
        self.assertNotIn("serverOnlyKey", params)
        self.assertNotIn("rpstpersNo", params)


class TransferShapeTest(_Base):
    def test_new_row_without_major(self):
        c = ShapeFake()
        r = self.apply(c, "transfer", target="가상학과", confirmations=["transfer_cancels_linked_programs"])
        self.assertTrue(r["executed"], r)
        self.assertUnverifiedRequest(r)
        body = c.sent("saveChgsubAplyList")
        self.assertEqual(body["SNU"], {"handTelno": FAKE_PHONE, "strPosiDeptCd": "D0", "strStuno": FAKE_STUNO, "strAplyDayngtFg": "C013200001"})
        row = body["DET_SREG513"][0]
        self.assertEqual(set(row), {"univCd", "departmentCd", "majorCd", "aplyDayngtFg", "rowStatus", "aplySchyy", "aplyShtmFgNm", "aplyShtmFg",
                                    "aplyDt", "strChgsCheck", "strStuno", "strSchyy", "strShtmFg", "strPosiDeptCd", "univNm", "departmentNm"})
        self.assertEqual((row["majorCd"], row["rowStatus"], row["strChgsCheck"]), ("", "insert", "true"))

    def test_new_row_with_major(self):
        c = ShapeFake()
        c.windows["uniChgsubAplyPosbList"][0].update({"strMajorCd": "M1", "strMajorKorNm": "가상전공"})
        self.apply(c, "transfer", target="가상학과", confirmations=["transfer_cancels_linked_programs"])
        row = c.sent("saveChgsubAplyList")["DET_SREG513"][0]
        self.assertEqual((row["majorCd"], row["majorNm"]), ("M1", "가상전공"))

    def test_cancel_marks_server_row_delete(self):
        c = ShapeFake()
        r = self.apply(c, "transfer", action="cancel")
        self.assertTrue(r["executed"], r)
        self.assertUnverifiedRequest(r)
        body = c.sent("saveChgsubAplyList")
        self.assertEqual(body["DET_SREG513"][0]["rowStatus"], "delete")
        self.assertEqual(body["SNU"]["strAplyDayngtFg"], "C013200001")

    def test_cancel_button_rule(self):
        cases = [
            ({"accpStFg": ss.IN_PROGRESS}, False),
            ({"accpStFg": "U001600002", "posiAccpStFg": "U001600002"}, False),
            ({"accpStFg": "U001600002", "posiAccpStFg": ""}, True),
            ({"accpStFg": "U001600001", "posiAccpStFg": ""}, False),
            ({"accpStFg": "U001600001", "posiAccpStFg": "", "accpStRoleLvlFg": "U001500002"}, True),
        ]
        for patch, ok in cases:
            c = ShapeFake()
            c.transfer_row.update(patch)
            r = _run(lambda: ss.mysnu_status_apply("transfer", action="cancel"), c)
            self.assertEqual(r["status"] == "preview", ok, patch)


class MajorAssignShapeTest(_Base):
    def test_apply_sends_picked_rows_as_insert(self):
        c = ShapeFake()
        r = self.apply(c, "major_assign", choices=["가상전공B", "가상전공A"])
        self.assertTrue(r["executed"], r)
        self.assertUnverifiedRequest(r)
        body = c.sent("saveMjAsgnAplyList")
        self.assertEqual(body["SNU"], {"handTelno": FAKE_PHONE})
        rows = body["GRD_SREG522"]
        self.assertEqual([(x["majorNm"], x["aplyDesireSeq"], x["rowStatus"]) for x in rows], [("가상전공B", "1", "insert"), ("가상전공A", "2", "insert")])
        for x in rows:
            self.assertEqual((x["aplyDt"], x["stuno"]), ("20990101", FAKE_STUNO))
            self.assertEqual(shine_screens.missing_keys("MjAsgnAply", "dGridSreg522", x), [])

    def test_cancel_sends_every_row_as_delete(self):
        c = ShapeFake()
        for x in c.mj_rows:
            x["accpStFg"] = ss.APPLIED
        r = self.apply(c, "major_assign", action="cancel")
        self.assertTrue(r["executed"], r)
        rows = c.sent("saveMjAsgnAplyList")["GRD_SREG522"]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(x["rowStatus"] == "delete" and x["strAddYn"] == "Y" for x in rows))


class PreviewMarkerTest(_Base):
    def test_preview_says_whether_request_was_seen_live(self):
        c = ShapeFake()
        r = _run(lambda: ss.mysnu_status_apply("return"), c)
        self.assertIs(r["request_verified"], True)
        self.assertNotIn("note", r)
        r = _run(lambda: ss.mysnu_status_apply("withdraw", reason="진로 변경"), ShapeFake())
        self.assertUnverifiedRequest(r)
        self.assertEqual(r["note"], ss.UNVERIFIED_NOTE)
        self.assertFalse(any(n.startswith("save") or n.startswith("delete") for n in c.names()))


if __name__ == "__main__":
    unittest.main()
