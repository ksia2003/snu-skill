"""관악학생생활관 acts: each request body pinned to the SHINE screen script it copies (offline, made-up values).

Every body here is built by the real act code at execute=True against a fake client, so nothing leaves the
machine (a socket guard makes sure of it). The expected shapes come from the school's own screen code
(GwsaLivinAply.js, GwsaLivinAplyLnL.js, GwsaRoomSelctAply.js, GwsaLivinAbanAply.js, GwsaChkoutAply.js,
GwsaTmpChkoutAply.js): `BindFields.addRow` = every named, enabled field of the container (shine_screens
snapshots) + `rowStatus: "insert"`; a bound server row goes out as the server sent it, with the screen's
setValue()/click/focusout changes on top. No dorm act has been sent live, so every result stays unverified.
"""

from __future__ import annotations

import socket
import unittest
from unittest import mock

from snu_core import dorm, shine_screens

try:  # `unittest discover -s tests` puts tests/ itself on the path
    from test_dorm import FAKE_ACCOUNT, FAKE_EMAIL, FAKE_HOLDER, FAKE_MATE, FAKE_PARENT, FAKE_PHONE, FAKE_STUNO, GUARDIANS, NEW_ACCOUNT, FakeDorm
except ImportError:  # `python -m unittest tests.test_screen_shape_dorm`
    from tests.test_dorm import FAKE_ACCOUNT, FAKE_EMAIL, FAKE_HOLDER, FAKE_MATE, FAKE_PARENT, FAKE_PHONE, FAKE_STUNO, GUARDIANS, NEW_ACCOUNT, FakeDorm

WRITE_WORDS = ("save", "insert", "update", "delete", "apply", "submit", "cancel", "book", "reserve")
FATHER, MOTHER = "A016900003", "A016900004"
TODAY = "20261215"  # FakeDorm.now


def _no_network(*_a, **_k):
    raise AssertionError("a test tried to open a network connection")


class ShapeFake(FakeDorm):
    """FakeDorm that also records the program id of every call."""

    def __init__(self) -> None:
        super().__init__()
        self.pgms: list[tuple[str, str]] = []

    def call(self, path: str, body: dict, pgm: str, **kw) -> dict:
        self.pgms.append((path, pgm))
        return super().call(path, body, pgm)

    def writes(self) -> list[tuple[str, dict]]:
        return [(p, b) for p, b in self.calls if p.rsplit("/", 1)[1].lower().startswith(WRITE_WORDS)]

    def one_write(self, case: unittest.TestCase) -> tuple[str, dict, str]:
        w = self.writes()
        case.assertEqual(len(w), 1, [p for p, _ in w])
        path, body = w[0]
        pgm = next(g for p, g in self.pgms if p == path)
        return path, body, pgm

    def stud(self) -> dict:
        return self.call(dorm.AFF + "gsam/findGwsaLivinAplyUser.action", {"SNU": {}}, "")["GRD_HURT200"][0]


DATE_CHECK = {"check5": "Y", "schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001"}


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        p = mock.patch.object(socket.socket, "connect", _no_network)
        p.start()
        self.addCleanup(p.stop)

    def assertUnverified(self, res: dict) -> None:
        # sent (to the fake); the request shape itself stays marked as never confirmed by a live send
        self.assertIn(res["status"], ("sent", "sent_unverified"), res)
        self.assertIs(res["request"]["shape_verified"], False)

    def assertCertified(self, f: ShapeFake, bank: str, acct: str) -> None:
        certs = [(p, b) for p, b in f.calls if p.endswith("certifyPsMoveoutAply.action")]
        self.assertEqual(certs, [(dorm.CERTIFY_URL, {"SNU": {"strBankFg": bank, "strBacctNo": acct}})])
        names = f.names()
        save = next(n for n in names if n.lower().startswith(WRITE_WORDS))
        self.assertLess(names.index("certifyPsMoveoutAply"), names.index(save))


# --- 입주신청 (GwsaLivinAply / GwsaLivinAplyLnL) ---------------------------------------------------------

APPLY_ARGS = dict(building="일반동", guardians=GUARDIANS, blood_type="A형", emergency_relation="부", emergency_name=FAKE_PARENT,
                  emergency_phone="010-3333-4444")
INSERT_EXTEND = {"dormJoinPsnNo", "genFg", "dormFg", "schyy", "shtmFg", "detaShtmFg", "aplySeq", "thtmColgCd", "thtmSustCd",
                 "thtmAvgMrks", "parentInsuAmtTtAmt", "foreignerYn"}
ALWAYS_EXTEND = {"dormAplyDongFg", "dorm1DesireAplyRoomRmmFg", "dormJoinStdFg", "thtmStdFg", "thtmCptnCorsFg", "thtmProgCorsFg"}
SNU_KEYS = {"dormFg", "dormAplyDongFg", "dorm1DesireAplyRoomRmmFg", "detaBussCd", "stuno", "examStdYn", *DATE_CHECK, "reDocYn"}
GUARD_EXTEND = {"rowStatus", "schyy", "shtmFg", "dormFg", "detaShtmFg", "dormJoinPsnNo"}


def _guardian_values(g: dict) -> dict:
    return {"fmNm": g["name"], "zipNo": g["zip_code"], "currAddr": g["address"], "detaAddr": g["address_detail"], "telno": g["phone"],
            "handpNo": g["mobile"]}


class ApplyShapeTest(_Base):
    def test_new_gwanak_application(self) -> None:
        f = ShapeFake()
        res = dorm.dorm_apply(client=f, execute=True, confirmations=["pledge_general_building"], **APPLY_ARGS)
        self.assertUnverified(res)
        path, body, pgm = f.one_write(self)
        self.assertEqual((path, pgm), (dorm.AFF + "gsam/saveGwsaLivinAplyUser.action", dorm.PGM_APPLY))
        self.assertEqual(set(body), {"MSV_STUD200", "MSG_DORM205", "MSG_DORM200", "SNU"})
        # the registered account is not in the new form: it goes through the 인증 check like a typed one
        self.assertCertified(f, "A061400001", FAKE_ACCOUNT)

        row = body["MSG_DORM200"][0]
        blank = shine_screens.blank_row("GwsaLivinAply", "dFrmDorm200")
        blank.pop("personInforYn")  # init disables #personInfoYn before addRow reads the form
        self.assertEqual(set(row), set(blank) | INSERT_EXTEND | ALWAYS_EXTEND | {"mediInsuAmt", "aplyDt", "dormAplyStFg"})
        stud = f.stud()
        want = dict(blank)
        want.update(
            bldtpFg="A019900001", mediInsuAmt=120000, emergCoctPsnRelNm=FATHER, emergCoctPsnNm=FAKE_PARENT, emergCoctPsnTelno="010-3333-4444",
            bankFg="A061400001", bacctNo=FAKE_ACCOUNT, depotrNm=FAKE_HOLDER, tempDormAplyDongFg="F010400001|F011200002|F010100001",
            chkRd02="Y", aplyDt=TODAY, dormAplyStFg="F010300001", rowStatus="insert",
            dormJoinPsnNo=FAKE_STUNO, genFg=stud["genFg"], dormFg=dorm.DORM_GWANAK, schyy="2099", shtmFg="U000200001", detaShtmFg="U000300001",
            aplySeq=stud["aplySeq"], thtmColgCd=stud["colgCd"], thtmSustCd=stud["sustCd"], thtmAvgMrks=stud["avgMrks"], parentInsuAmtTtAmt=0,
            foreignerYn="N", dormAplyDongFg="F010400001", dorm1DesireAplyRoomRmmFg="F011200002", dormJoinStdFg="F010100001",
            thtmStdFg=stud["stdFg"], thtmCptnCorsFg=stud["progCorsFg"], thtmProgCorsFg=stud["cptnCorsFg"],
        )
        self.assertEqual(row, want)

        # student row: GRD_HURT200 + DATE_CHECK + the two 학적 checkboxes; the blood-type focusout copied the new
        # value onto it, which marks it "update"
        st = body["MSV_STUD200"][0]
        self.assertEqual(st, {**stud, **DATE_CHECK, "thtmStdFg": "N", "thtmCptnCorsFg": "N", "bldtpFg": "A019900001", "rowStatus": "update"})

        # guardian grid: the DS_GUARD row ("parent" stripped from its keys) + one blank addRow row, 부 then 모
        g0, g1 = body["MSG_DORM205"]
        ds = {"fmNm": FAKE_PARENT, "fmRelFg": FATHER, "zipNo": "54321", "currAddr": "가상도 가상군", "detaAddr": "2호", "telno": "02-000-0000", "jobNm": ""}
        ext = {"rowStatus": "insert", "schyy": "2099", "shtmFg": "U000200001", "dormFg": dorm.DORM_GWANAK, "detaShtmFg": "U000300001",
               "dormJoinPsnNo": FAKE_STUNO}
        self.assertEqual(g0, {**ds, **_guardian_values(GUARDIANS[0]), **ext})
        blank_g = shine_screens.blank_row("GwsaLivinAply", "dGridDorm205")
        self.assertEqual(g1, {**blank_g, "fmRelFg": MOTHER, **_guardian_values(GUARDIANS[1]), **ext})

        snu = body["SNU"]
        self.assertEqual(set(snu), SNU_KEYS)
        self.assertEqual((snu["dormAplyDongFg"], snu["dorm1DesireAplyRoomRmmFg"], snu["detaBussCd"], snu["examStdYn"], snu["reDocYn"]),
                         ("F010400001", "F011200002", "F0118", "N", "N"))
        self.assertIn("findGwsaLivinAplyCheck3_1", f.names())

    def test_priority_click_resets_the_block(self) -> None:
        f = ShapeFake()
        res = dorm.dorm_apply(client=f, execute=True, confirmations=["pledge_general_building"], priority="handicap",
                              disability_type="지체장애", disability_grade="중증", disability_detail="휠체어 이동", wheelchair=True,
                              **APPLY_ARGS)
        self.assertUnverified(res)
        _, body, _ = f.one_write(self)
        row = body["MSG_DORM200"][0]
        self.assertEqual({k: row[k] for k in ("handicapYn", "hindTypeFg", "hindGrdFg", "hindDetaCtnt", "whlchrUseYn", "sangboYn",
                                                "scalWelfrStdYn", "personInforYn", "parentInsuAmtTtAmt")},
                         {"handicapYn": "Y", "hindTypeFg": "C017000002", "hindGrdFg": "C019200001", "hindDetaCtnt": "휠체어 이동",
                          "whlchrUseYn": "Y", "sangboYn": "N", "scalWelfrStdYn": "N", "personInforYn": "N", "parentInsuAmtTtAmt": 0})
        self.assertEqual(body["SNU"]["reDocYn"], "Y")  # "" -> "handicapYnwhlchrUseYn"
        # the screen skips the address and grade checks for 장애인
        self.assertNotIn("findGwsaLivinAplyCheck3_1", f.names())
        self.assertNotIn("findGwsaLivinAplyCheck3_2", f.names())
        with self.assertRaises(Exception):
            dorm.dorm_apply(client=ShapeFake(), priority="handicap", disability_detail="x" * 31, **APPLY_ARGS)

    def _saved(self, f: ShapeFake) -> dict:
        saved = shine_screens.blank_row("GwsaLivinAply", "dFrmDorm200", row_status=None)
        saved.pop("personInforYn")
        saved.update(
            dormAplyStFg="F010300001", aplyDt="20261201", dormJoinStdFg="F010100001", tempDormAplyDongFg="F010400003|F011200002|F010100001",
            dormAplyDongFg="F010400003", dorm1DesireAplyRoomRmmFg="F011200002", chkRd01="Y", bldtpFg="A019900002",
            bankFg="A061400001", bacctNo=FAKE_ACCOUNT, depotrNm=FAKE_HOLDER, emergCoctPsnRelNm=FATHER, emergCoctPsnNm=FAKE_PARENT,
            emergCoctPsnTelno="010-3333-4444", schyy="2099", shtmFg="U000200001", detaShtmFg="U000300001", dormFg=dorm.DORM_GWANAK,
            dormJoinPsnNo=FAKE_STUNO, mediInsuAmt=120000, parentInsuAmtTtAmt=0,
        )
        f.saved_app = saved
        f.guardians_saved = [{"fmRelFg": MOTHER, **_guardian_values(GUARDIANS[1]), "dormJoinPsnNo": FAKE_STUNO}]
        return dict(saved)

    def test_update_saved_application(self) -> None:
        f = ShapeFake()
        saved = self._saved(f)
        res = dorm.dorm_apply(client=f, execute=True, confirmations=["pledge_new_building"], guardians=GUARDIANS)
        self.assertUnverified(res)
        _, body, _ = f.one_write(self)
        self.assertNotIn("certifyPsMoveoutAply", f.names())  # the saved account is left as it is
        row = body["MSG_DORM200"][0]
        stud = f.stud()
        # the saved row, the load-time setValue (blood type from the student row), the apply click and the save extend
        want = {**saved, "bldtpFg": stud["bldtpFg"], "aplyDt": TODAY, "rowStatus": "update", "dormAplyDongFg": "F010400003",
                "dorm1DesireAplyRoomRmmFg": "F011200002", "dormJoinStdFg": "F010100001", "thtmStdFg": stud["stdFg"],
                "thtmCptnCorsFg": stud["progCorsFg"], "thtmProgCorsFg": stud["cptnCorsFg"]}
        self.assertEqual(row, want)
        self.assertNotIn("aplySeq", row)  # insert-only extend
        self.assertEqual(body["MSV_STUD200"][0], {**stud, **DATE_CHECK, "thtmStdFg": "N", "thtmCptnCorsFg": "N"})
        # one saved 모 row: the grid adds a blank 부 row and reverses, so 부 (insert) comes first
        g0, g1 = body["MSG_DORM205"]
        self.assertEqual((g0["fmRelFg"], g0["rowStatus"], g1["fmRelFg"], g1["rowStatus"]), (FATHER, "insert", MOTHER, "update"))
        self.assertEqual(body["SNU"]["reDocYn"], "N")

    def test_cancel_deletes_every_row(self) -> None:
        f = ShapeFake()
        saved = self._saved(f)
        res = dorm.dorm_apply(client=f, action="cancel", execute=True)
        self.assertUnverified(res)
        _, body, _ = f.one_write(self)
        row = body["MSG_DORM200"][0]
        stud = f.stud()
        self.assertEqual(row, {**saved, "bldtpFg": stud["bldtpFg"], "rowStatus": "delete", "dormAplyDongFg": "F010400003",
                               "dorm1DesireAplyRoomRmmFg": "F011200002", "dormJoinStdFg": "F010100001", "thtmStdFg": stud["stdFg"],
                               "thtmCptnCorsFg": stud["progCorsFg"], "thtmProgCorsFg": stud["cptnCorsFg"]})
        self.assertEqual([g["rowStatus"] for g in body["MSG_DORM205"]], ["delete", "delete"])
        self.assertEqual(set(body["SNU"]), SNU_KEYS)

    def test_new_lnl_application(self) -> None:
        f = ShapeFake()
        f.std = "F010100008"
        with mock.patch.object(dorm, "_now", return_value="20990301"):
            res = dorm.dorm_apply(client=f, program="lnl", execute=True, **{**APPLY_ARGS, "building": "906"})
        self.assertUnverified(res)
        path, body, pgm = f.one_write(self)
        self.assertEqual((path, pgm), (dorm.AFF + "gsam/saveGwsaLivinAplyUser.action", dorm.PGM_APPLY_LNL))
        row = body["MSG_DORM200"][0]
        blank = shine_screens.blank_row("GwsaLivinAplyLnL", "dFrmDorm200")
        blank.pop("personInforYn")
        self.assertEqual(set(row), set(blank) | INSERT_EXTEND | ALWAYS_EXTEND | {"mediInsuAmt", "aplyDt", "dormAplyStFg"})
        self.assertFalse([k for k in row if k.startswith("chkRd")])  # the LnL screen has no pledge boxes
        self.assertEqual((row["tempDormAplyDongFg"], row["dormAplyDongFg"], row["dorm1DesireAplyRoomRmmFg"], row["dormFg"], row["aplyDt"]),
                         ("F010400010|F011200007|F010100006", "F010400010", "F011200007", dorm.DORM_LNL, "20990301"))
        self.assertEqual((body["SNU"]["dormFg"], body["SNU"]["detaBussCd"]), (dorm.DORM_LNL, "F0163"))
        self.assertNotIn("findGwsaLivinAplyCheck3_1", f.names())  # LnL's checkZipNo returns true

    def test_welfare_is_not_offered(self) -> None:
        with self.assertRaises(Exception) as cm:
            dorm.dorm_apply(client=ShapeFake(), priority="welfare", **APPLY_ARGS)
        self.assertIn("숨겨져", str(cm.exception))


# --- 호실선택사항 (GwsaRoomSelctAply) --------------------------------------------------------------------


class RoomOptionShapeTest(_Base):
    def test_roommate_row(self) -> None:
        f = ShapeFake()
        room = dict(f.room_row)
        win = f.call(dorm.AFF + "gssm/checkGwsaRoomSelctAplyUser.action", {}, "")["GRD_DORM010"][0]
        f.calls.clear()
        f.pgms.clear()
        res = dorm.dorm_room_option(client=f, option="roommate", roommate_student_id=FAKE_MATE, execute=True)
        self.assertUnverified(res)
        path, body, pgm = f.one_write(self)
        self.assertEqual((path, pgm), (dorm.AFF + "gssm/saveGwsaRoomSelctAplyUser.action", dorm.PGM_ROOM))
        want = {**room, **win, "roomInfoNm": room["roomInfo"], "roomFixTrmnYn": "N", "rmmateStunoYn": "Y", "femaleDvrsDongYn": "N",
                "sleepTmMnightBfYn": "N", "rmmateStuno": FAKE_MATE, "rowStatus": "update"}
        self.assertEqual(body, {"MSV_DORM200": [want]})
        # the screen posts the same row to the roommate check first
        chk = [b for p, b in f.calls if p.endswith("findRmmateStunoYn.action")]
        self.assertEqual(chk, [body])

    def test_same_state_is_not_sent(self) -> None:
        f = ShapeFake()
        f.room_row["sleepTmMnightBfYn"] = "Y"
        res = dorm.dorm_room_option(client=f, option="early_sleeper", execute=True)
        self.assertEqual(res["status"], "blocked")
        self.assertFalse(f.writes())


# --- 입주포기 / 완전퇴거 / 임시퇴거 -------------------------------------------------------------------------


def _d300(f: ShapeFake) -> dict:
    return f.call(dorm.AFF + "gscm/findGwsaChkoutAplyUser.action", {}, "")["GRD_DORM300"][0]


class LeaveShapeTest(_Base):
    def test_abandon_row(self) -> None:
        f = ShapeFake()
        f.join_st = "F010200003"
        d300 = _d300(f)
        f.calls.clear()
        f.pgms.clear()
        res = dorm.dorm_abandon(client=f, reason="개인 사정", execute=True)
        self.assertUnverified(res)
        path, body, pgm = f.one_write(self)
        # SHINE's 입주포기 screen saves through the checkout action name (and the other way round)
        self.assertEqual((path, pgm), (dorm.AFF + "gscm/saveGwsaChkoutAplyUser.action", dorm.PGM_ABANDON))
        self.assertEqual(body, {"DORM400Model": [{**d300, "leavdormResn": "개인 사정", "joinGvupYn": "Y", "bacctChgYn": "Y",
                                                  "leavdormAplyTypeFg": "F012300002", "rowStatus": "insert"}]})
        self.assertNotIn("certifyPsMoveoutAply", f.names())

    def test_checkout_apply_with_new_account(self) -> None:
        f = ShapeFake()
        d300 = _d300(f)
        f.calls.clear()
        f.pgms.clear()
        res = dorm.dorm_checkout(client=f, date="2026-12-28", reason_detail="종강", refund_bank="나상은행", refund_account=NEW_ACCOUNT,
                                 refund_change_reason="새 계좌", execute=True)
        self.assertUnverified(res)
        path, body, pgm = f.one_write(self)
        self.assertEqual((path, pgm), (dorm.AFF + "glpm/saveGwsaLivinAbanAplyUser.action", dorm.PGM_CHECKOUT))
        self.assertCertified(f, "A061400002", NEW_ACCOUNT)
        want = {**d300, "retiLeavdormDt": "20261228", "leaveAplyFg": "F015000004", "leaveAplyDetaFg": "F015100009", "leaveAplyDetaResn": "",
                "bankFg": "A061400002", "bacctNo": NEW_ACCOUNT, "depotrNm": FAKE_HOLDER, "chgResn": "새 계좌", "joinGvupYn": "N",
                "bacctChgYn": "Y", "leavdormAplyTypeFg": "F012300001", "rowStatus": "insert", "locale": "ko",
                "dormLeavdormAplyStFg": "F012100001", "tretDt": ""}
        self.assertEqual(body, {"DORM400Model": [want]})
        self.assertNotIn("frnBacctYn", body["DORM400Model"][0])  # the checkbox was never clicked

    def test_checkout_overseas_keeps_domestic_fields(self) -> None:
        f = ShapeFake()
        f.foreigner = "Y"
        d300 = _d300(f)
        res = dorm.dorm_checkout(client=f, date="2026-12-28", reason_detail="종강", execute=True,
                                 overseas_account={"holder": "A B", "bank_name": "Bank", "swift": "ABCDEFGH", "account": "000111222",
                                                   "country": "Nowhere"})
        self.assertUnverified(res)
        _, body, _ = f.one_write(self)
        row = body["DORM400Model"][0]
        self.assertEqual((row["frnBacctYn"], row["bankFg"], row["bacctNo"], row["depotrNm"]), ("Y", d300["bankFg"], d300["bacctNo"], d300["depotrNm"]))
        self.assertEqual({k: row[k] for k in ("edepotrNm", "ebankNm", "swiftCd", "ebacctNo", "natiNm")},
                         {"edepotrNm": "A B", "ebankNm": "Bank", "swiftCd": "ABCDEFGH", "ebacctNo": "000111222", "natiNm": "Nowhere"})
        self.assertFalse({"chgResn", "bankCd", "branNm"} & set(row))  # untyped boxes never reach the row
        self.assertNotIn("certifyPsMoveoutAply", f.names())

    def test_checkout_cancel_row(self) -> None:
        f = ShapeFake()
        d400 = {"leavdormAplyTypeFg": "F012300001", "dormLeavdormAplyStFg": "F012100001", "retiLeavdormDt": "20261228"}
        f.d400 = dict(d400)
        d300 = _d300(f)
        res = dorm.dorm_checkout(client=f, action="cancel", execute=True)
        self.assertUnverified(res)
        _, body, _ = f.one_write(self)
        self.assertEqual(body, {"DORM400Model": [{**d300, **d400, "dormLeavdormAplyStFg": "F012100005", "tretDt": TODAY, "joinGvupYn": "N",
                                                  "bacctChgYn": "Y", "leavdormAplyTypeFg": "F012300001", "rowStatus": "update",
                                                  "locale": "ko"}]})

    def test_bacct_chg_yn_rule(self) -> None:
        # `orgData.bankFg` is always undefined (orgData is an array), so only null/undefined row values give "N"
        self.assertEqual(dorm._bacct_chg_yn({"bankFg": "", "bacctNo": ""}), "Y")
        self.assertEqual(dorm._bacct_chg_yn({"bankFg": None, "bacctNo": "1"}), "N")
        self.assertEqual(dorm._bacct_chg_yn({}), "N")

    def test_temp_checkout_apply_and_cancel(self) -> None:
        f = ShapeFake()
        r = f.call(dorm.AFF + "gscm/findGwsaTmpChkoutAplyUser.action", {}, "")["GRD_DORM400"][0]
        res = dorm.dorm_temp_checkout(client=f, date="2026-12-28", confirmations=["temp_checkout_no_cancel"], execute=True)
        self.assertUnverified(res)
        path, body, pgm = f.one_write(self)
        self.assertEqual((path, pgm), (dorm.AFF + "gscm/updateGwsaTmpChkoutAplyUser.action", dorm.PGM_TEMP))
        self.assertEqual(body, {"DORM300Model": {**r, "tmpLeavdormAplyDt": "20261228", "retiLeavdormDt": "20261228",
                                                 "leavdormAplyTypeFg": "F012300003", "dormLeavdormAplyStFg": "F012100001", "tretDt": "",
                                                 "rowStatus": "insert"}})
        f2 = ShapeFake()
        f2.d400 = {"leavdormAplyTypeFg": "F012300003", "dormLeavdormAplyStFg": "F012100001", "tmpLeavdormAplyDt": "20261228"}
        r2 = f2.call(dorm.AFF + "gscm/findGwsaTmpChkoutAplyUser.action", {}, "")["GRD_DORM400"][0]
        res = dorm.dorm_temp_checkout(client=f2, action="cancel", execute=True)
        self.assertUnverified(res)
        _, body, _ = f2.one_write(self)
        self.assertEqual(body, {"DORM300Model": {**r2, "dormLeavdormAplyStFg": "F012100005", "tretDt": TODAY, "rowStatus": "update"}})

    def test_temp_checkout_without_date_has_no_button(self) -> None:
        f = ShapeFake()
        f.d400 = {"leavdormAplyTypeFg": "F012300003", "dormLeavdormAplyStFg": "F012100005", "tmpLeavdormAplyDt": None}
        res = dorm.dorm_temp_checkout(client=f, date="2026-12-28", confirmations=["temp_checkout_no_cancel"], execute=True)
        self.assertEqual(res["status"], "blocked")
        self.assertFalse(f.writes())


class UnverifiedMarkTest(_Base):
    def test_previews_say_unverified(self) -> None:
        res = dorm.dorm_apply(client=ShapeFake(), confirmations=["pledge_general_building"], **APPLY_ARGS)
        self.assertEqual(res["status"], "preview", res)
        self.assertIs(res["verified"], False)
        self.assertIs(res["request"]["shape_verified"], False)
        self.assertEqual(res["note"], dorm.UNVERIFIED_NOTE)
        for v in (FAKE_ACCOUNT, FAKE_PHONE, FAKE_EMAIL, FAKE_HOLDER):
            self.assertNotIn(v, str(res))


if __name__ == "__main__":
    unittest.main()
