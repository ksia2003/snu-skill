"""수강신청 prep (majors, plan, history) and acts (preview / execute) — offline, made-up courses and answers."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402
from snu_core import auth, cli, mcp_server, paths, registry, security, sso, sugang, sugang_account, sugang_plan

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 40


def _row(code, section, title, credits, schedule, *, enrolled=10, quota=40, prof="가상교수", cls="전선"):
    return {
        "year": 2099, "semester_code": "U000200001U000300001", "semester_label": "1학기",
        "course_code": code, "section": section, "sub_code": "000", "title": title, "degree": "학사",
        "classification": cls, "professor": prof, "department": "가상학과", "credits": credits,
        "schedule": schedule, "enrolled": enrolled, "quota": quota, "current_student_quota": None,
        "remaining_seats": max(0, quota - enrolled), "total_enrolled": None, "cart_count": 3,
        "competition_ratio": 0.1, "is_full": enrolled >= quota, "flags": [],
    }


CATALOG = [
    _row("X100.001", "001", "가상수학", 3, "월(09:00~10:15) 수(09:00~10:15)"),
    _row("X100.002", "001", "가상물리", 3, "수(10:00~11:15) 금(10:00~11:15)"),
    _row("X100.003", "001", "가상실험", 1, "목(13:00~15:50)", enrolled=40, quota=40),
    _row("X100.004", "001", "가상글쓰기", 3, "화(11:00~12:15)"),
    _row("X100.004", "002", "가상글쓰기", 3, "목(11:00~12:15)"),
    _row("X100.005", "001", "가상특강", 2, ""),
]


def fake_search(query="", **kw):
    parsed, section, is_code = sugang._parse_course_spec(query)
    rows = [r for r in CATALOG if (r["course_code"] == parsed if is_code else parsed in r["title"])]
    return {"ok": True, "year": 2099, "semester_label": "1학기", "courses": [dict(r) for r in rows], "total": len(rows)}


def fake_syllabus(code, **kw):
    pre = {"X100.002": "가상수학", "X100.004": "Intro Writing (가상작문기초)"}.get(code, "")
    return {"ok": True, "overview": {"prerequisite": pre}}


class ScheduleTest(unittest.TestCase):
    def test_parse_and_clash(self):
        slots = sugang_plan.parse_schedule("월(09:30~10:45) 수(9:30~10:45) 잘못(1:00~2:00) 금(12:00~11:00)")
        self.assertEqual([(s["day"], s["start"], s["end"]) for s in slots], [("월", "09:30", "10:45"), ("수", "09:30", "10:45")])
        a = {"label": "A", "slots": sugang_plan.parse_schedule("수(09:00~10:15)")}
        b = {"label": "B", "slots": sugang_plan.parse_schedule("수(10:00~11:15)")}
        c = {"label": "C", "slots": sugang_plan.parse_schedule("수(10:15~11:00)")}
        clashes = sugang_plan.find_clashes([a, b, c])
        self.assertEqual(len(clashes), 2)
        self.assertEqual(clashes[0], {"a": "A", "b": "B", "day": "수", "overlap": "10:00~10:15", "minutes": 15})
        self.assertEqual((clashes[1]["a"], clashes[1]["b"], clashes[1]["overlap"]), ("B", "C", "10:15~11:00"))


class PlanTest(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(sugang, "sugang_search", side_effect=fake_search)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(sugang_account, "_fetch_search_result", side_effect=fake_search_page)
        p.start()
        self.addCleanup(p.stop)
        guard = _sso_fakes.no_network_probe()
        guard.start()
        self.addCleanup(guard.stop)

    def test_plan_credits_clash_full_and_unresolved(self):
        r = sugang_plan.sugang_plan(
            ["X100.001(001)", "X100.002", "X100.003(001)", "X100.004", "X100.005", "X999.999", "X100.001(001)"],
            credit_cap=8, _syllabus=fake_syllabus,
        )
        self.assertEqual([c["spec"] for c in r["courses"]], ["X100.001(001)", "X100.002(001)", "X100.003(001)", "X100.005(001)"])
        self.assertEqual(r["total_credits"], 9)
        self.assertTrue(r["over_cap"])
        self.assertEqual([(x["a"], x["b"], x["day"], x["overlap"]) for x in r["clashes"]],
                         [("X100.001(001)", "X100.002(001)", "수", "10:00~10:15")])
        self.assertTrue(any("정원" in w and "X100.003" in w for w in r["warnings"]))
        self.assertTrue(any("수업 시간이 아직 없어" in w and "X100.005" in w for w in r["warnings"]))
        self.assertTrue(any("상한" in w for w in r["warnings"]))
        unresolved = {u["spec"]: u for u in r["unresolved"]}
        self.assertEqual([c["spec"] for c in unresolved["X100.004"]["candidates"]], ["X100.004(001)", "X100.004(002)"])
        self.assertIn("못 찾았어", unresolved["X999.999"]["reason"])
        self.assertEqual(r["courses"][1]["prerequisite"], "가상수학")

    def test_plan_validation(self):
        for bad in ([], [""], [1], "x" * 200, [f"A{i}" for i in range(16)]):
            with self.assertRaises(security.InputValidationError):
                sugang_plan.sugang_plan(bad, _syllabus=fake_syllabus)
        with self.assertRaises(security.InputValidationError):
            sugang_plan.sugang_plan(["X100.001"], credit_cap=0, _syllabus=fake_syllabus)
        r = sugang_plan.sugang_plan("X100.001(001), X100.004(002)", _syllabus=fake_syllabus)
        self.assertEqual(r["course_count"], 2)
        self.assertFalse(r["has_clash"])

    def test_syllabus_failure_is_not_fatal(self):
        r = sugang_plan.sugang_plan(["X100.001(001)"], _syllabus=mock.Mock(side_effect=RuntimeError("down")))
        self.assertTrue(r["courses"][0]["prerequisite_unknown"])


FAKE_GRADES = {
    "ok": True,
    "terms": [
        {"term": "2098학년도 1학기", "courses": [
            {"code": "X100.001", "name": "가상수학", "credits": 3, "grade": "C+", "earned": True},
            {"code": "Y200.001", "name": "가상작문기초", "credits": 3, "grade": "A-", "earned": True},
        ]},
        {"term": "2098학년도 2학기", "courses": [
            {"code": "X100.005", "name": "가상특강", "credits": 2, "grade": "B0", "earned": True},
            {"code": "OLD.123", "name": "가상실험", "credits": 1, "grade": "S", "earned": True},
        ]},
    ],
}


class HistoryTest(unittest.TestCase):
    def test_retake_rules_and_prerequisites(self):
        with mock.patch.object(sugang, "sugang_search", side_effect=fake_search):
            plan = lambda specs, **kw: sugang_plan.sugang_plan(specs, _syllabus=fake_syllabus, **kw)  # noqa: E731
            r = sugang_plan.sugang_history_check(
                ["X100.001(001)", "X100.002(001)", "X100.003(001)", "X100.004(001)", "X100.005(001)"],
                _grades=lambda **kw: FAKE_GRADES, _plan=plan,
            )
        by = {c["spec"]: c for c in r["courses"]}
        self.assertTrue(by["X100.001(001)"]["taken_before"])
        self.assertTrue(by["X100.001(001)"]["retake_allowed"])
        self.assertIn("A0", by["X100.001(001)"]["verdict"])
        self.assertFalse(by["X100.002(001)"]["taken_before"])
        self.assertNotIn("prerequisite_not_found", by["X100.002(001)"])  # 가상수학 was taken
        self.assertIs(by["X100.003(001)"]["retake_allowed"], False)  # same title, S grade
        self.assertNotIn("prerequisite_not_found", by["X100.004(001)"])  # bracket name matched
        self.assertIs(by["X100.005(001)"]["retake_allowed"], False)
        self.assertIn("B0", by["X100.005(001)"]["verdict"])
        self.assertIn("plan", r)

    def test_missing_prerequisite(self):
        grades = {"ok": True, "terms": []}
        with mock.patch.object(sugang, "sugang_search", side_effect=fake_search):
            plan = lambda specs, **kw: sugang_plan.sugang_plan(specs, _syllabus=fake_syllabus, **kw)  # noqa: E731
            r = sugang_plan.sugang_history_check(["X100.002(001)"], _grades=lambda **kw: grades, _plan=plan)
        self.assertEqual(r["courses"][0]["prerequisite_not_found"], ["가상수학"])


def fake_post_json(path, form):
    if path.endswith("cc100MjAjax.action"):
        if form["openDeptCd"] == "D1":
            return {"MJ": [{"deptCd": "D1A", "deptKorNm": "융합전공 가상반도체", "deptEngNm": "Fake Chips"},
                           {"deptCd": "D1B", "deptKorNm": "가상전공 B", "deptEngNm": ""}]}
        return {"MJ": []}
    if path.endswith("cc100ajax.action"):
        return {"UNION_DEPT": [{"deptCd": "900|900A", "deptKorNm": "연합전공 가상과학", "deptEngNm": ""},
                               {"deptCd": "bad", "deptKorNm": "x"}]}
    raise AssertionError(path)


class MajorTest(unittest.TestCase):
    DEPT = {"kind": "department", "college_code": "C1", "dept_code": "D1", "name": "가상학부", "college": "가상대학"}

    def setUp(self):
        p = mock.patch.object(sugang, "_sugang_post_json", side_effect=fake_post_json)
        p.start()
        self.addCleanup(p.stop)
        p2 = mock.patch.object(sugang, "_resolve_year_and_semester",
                               return_value=(2099, "U000200001", "U000300001", "1학기", True))
        p2.start()
        self.addCleanup(p2.stop)

    def test_resolve_detail_and_union_major(self):
        row, form = sugang.resolve_major("가상반도체", dept_row=self.DEPT, open_year=2099, shtm="x")
        self.assertEqual(form, {"srchOpenMjCd": "D1A"})
        row, form = sugang.resolve_major("d1b", dept_row=self.DEPT, open_year=2099, shtm="x")
        self.assertEqual(row["name"], "가상전공 B")
        row, form = sugang.resolve_major("가상과학", dept_row=None, open_year=2099, shtm="x")
        self.assertEqual(form, {"srchOpenUpDeptCd": "900", "srchOpenDeptCd": "900A"})
        with self.assertRaises(security.InputValidationError) as cm:
            sugang.resolve_major("가상", dept_row=self.DEPT, open_year=2099, shtm="x")
        self.assertIn("여러 개", str(cm.exception))
        with self.assertRaises(security.InputValidationError):
            sugang.resolve_major("없는전공", dept_row=None, open_year=2099, shtm="x")

    def test_search_sends_major_fields(self):
        seen = {}

        def fake_once(**kw):
            seen.update(kw["extra_form"])
            return 0, 0, False, []

        with mock.patch.object(sugang, "_execute_sugang_search_once", side_effect=fake_once), \
                mock.patch.object(sugang, "resolve_department", return_value=dict(self.DEPT)):
            r = sugang.sugang_search("", department="가상학부", major="가상반도체")
            self.assertEqual(seen, {"srchOpenUpDeptCd": "C1", "srchOpenDeptCd": "D1", "srchOpenMjCd": "D1A"})
            self.assertEqual(r["major"]["code"], "D1A")
            seen.clear()
            sugang.sugang_search("", department="가상학부", major="가상과학")
            self.assertEqual(seen, {"srchOpenUpDeptCd": "900", "srchOpenDeptCd": "900A"})

    def test_majors_listing(self):
        with mock.patch.object(sugang, "resolve_department", return_value=dict(self.DEPT)):
            r = sugang.sugang_majors("가상학부")
        self.assertEqual([m["code"] for m in r["majors"]], ["D1A", "D1B"])
        self.assertEqual([m["code"] for m in r["union_majors"]], ["900|900A"])
        r = sugang.sugang_majors("")
        self.assertNotIn("majors", r)


def fake_search_page(form):
    """A 강좌검색 result page (made-up courses) with the site's CC100 form shape."""
    rows = [r for r in CATALOG if r["course_code"] == form.get("srchSbjtCd")]
    items = "".join(
        f'''<div class="course-info-item"><div class="left"><label class="cc-check-item round full">
        <input type="radio" name="check" value="{i}" /><em></em>
        <input type="hidden" name="openSchyy" value="{r['year']}" />
        <input type="hidden" name="openShtmFg" value="{r['semester_code'][:10]}" />
        <input type="hidden" name="openDetaShtmFg" value="{r['semester_code'][10:]}" />
        <input type="hidden" name="sbjtNm" value="{r['title']}" />
        <input type="hidden" name="sbjtCd" value="{r['course_code']}" />
        <input type="hidden" name="ltNo" value="{r['section']}" />
        <input type="hidden" name="ltTimeForTT" value="" />
        <input type="hidden" name="sbjtSubhCd" value="000" />
        <input type="hidden" name="lsnTmtablFormaSmryCtnt_hidden" /></label></div></div>'''
        for i, r in enumerate(rows)
    )
    return (
        '<form id="CC100" name="CC100" method="post" action="cc100.action">'
        f'<input type="hidden" name="pageNo" value="{form.get("pageNo")}" /><input type="hidden" name="workType" />'
        f'<input type="hidden" name="srchOpenSchyy" value="{form.get("srchOpenSchyy")}" />'
        f'<input type="hidden" name="srchSbjtCd" value="{form.get("srchSbjtCd")}" />'
        '<input type="text" id="hTotalSearch" name="hTotalSearch">'
        f'<div class="course-info-list">{items}</div>'
        '<input type="text" name="inputTextView" id="inputTextView" /><input type="hidden" name="inputText" id="inputText" />'
        '</form>'
    )


def list_page(form_name, codes):
    """A logged-in list page (장바구니, 수강신청내역, ...) with made-up rows."""
    items = "".join(
        f'<div class="course-info-item"><label><input type="checkbox" name="check" value="{i}" />'
        f'<input type="hidden" name="sbjtCd" value="{c}" /><input type="hidden" name="ltNo" value="{s}" /></label></div>'
        for i, (c, s) in enumerate(codes)
    )
    return (f'<form method="post" name="{form_name}" id="{form_name}"><input type="hidden" name="workType" />'
            f'<div class="course-info-list">{items}</div></form>')


class FakeClient:
    """Stands in for the logged-in site; records what would be sent."""

    def __init__(self, answers=None, image=PNG, retry=True):
        self.answers = list(answers or [])
        self.retry = retry
        self.sent = []
        self.raw = []
        self.image_bytes = image
        self.opened_new_session = True
        self.dropped = 0

    def ensure(self, *, fresh=False):
        pass

    def drop(self):
        self.dropped += 1

    def call(self, fn):
        if not self.retry:
            return fn()
        try:
            return fn()
        except sugang_account.SessionExpired:
            self.drop()
        try:
            return fn()
        except sugang_account.SessionExpired:
            self.drop()
            sso.lost(sso.SUGANG.name, "새로 들어가도 세션이 바로 끊겼어")

    def image(self, *, referer=""):
        return self.image_bytes

    def _answer(self):
        ans = self.answers.pop(0)
        if isinstance(ans, Exception):
            raise ans
        return ans

    def json(self, path, form, *, referer=""):
        self.sent.append((path, dict(form)))
        self.raw.append((path, list(form.items()) if isinstance(form, dict) else list(form), referer))
        return self._answer()

    def page(self, path, form=None, *, referer=""):
        self.sent.append((path, None if form is None else dict(form)))
        self.raw.append((path, None if form is None else list(form), referer))
        return self._answer()


class _TmpData(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("SNU_DATA_DIR")
        os.environ["SNU_DATA_DIR"] = self._tmp.name
        p = mock.patch.object(sugang, "sugang_search", side_effect=fake_search)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(sugang_account, "_fetch_search_result", side_effect=fake_search_page)
        p.start()
        self.addCleanup(p.stop)
        guard = _sso_fakes.no_network_probe()
        guard.start()
        self.addCleanup(guard.stop)

    def tearDown(self):
        if self._old is None:
            os.environ.pop("SNU_DATA_DIR", None)
        else:
            os.environ["SNU_DATA_DIR"] = self._old
        self._tmp.cleanup()


class ActTest(_TmpData):
    def test_preview_sends_nothing(self):
        boom = mock.Mock(side_effect=AssertionError("must not touch the account"))
        for act, spec in sugang_account.ACTIONS.items():
            r = sugang_account.sugang_act(act, "X100.001(001)", client=boom)
            self.assertEqual(r["status"], "preview")
            self.assertFalse(r["sent"])
            self.assertFalse(r["request_verified"])
            self.assertEqual(r["verified_note"], sugang_account.UNVERIFIED_NOTE)
            form = r["would_send"]["form"]
            if spec["kind"] in ("add", "register"):
                self.assertEqual((form["sbjtCd"], form["ltNo"]), ("X100.001", "001"))
            else:
                self.assertEqual(form["workType"], "D")
                self.assertIn(spec["form"], r["would_send"]["built_from"])
        boom.assert_not_called()
        r = sugang_account.sugang_act("register", "X100.001(001)")
        self.assertEqual(r["would_send"]["form"]["inputText"], "<보안숫자>")
        self.assertTrue(r["would_send"]["url"].endswith("/sugang/ca/ca101InDelajax.action"))
        r = sugang_account.sugang_act("cart_add", "X100.001(001)")
        self.assertEqual((r["would_send"]["form"]["check"], r["would_send"]["form"]["workType"]), ("0", "I"))
        r = sugang_account.sugang_act("cancel", "X100.001(001)")
        self.assertTrue(r["would_send"]["url"].endswith("/sugang/ca/ca110.action"))
        r = sugang_account.sugang_act("cart_add", "X100.003(001)")
        self.assertTrue(any("정원" in w for w in r["warnings"]))

    def test_input_validation(self):
        with self.assertRaises(security.InputValidationError):
            sugang_account.sugang_act("hack", "X100.001(001)")
        with self.assertRaises(security.InputValidationError):
            sugang_account.sugang_act("register", "가상수학")
        with self.assertRaises(security.InputValidationError):
            sugang_account.sugang_act("register", "X100.004")  # two sections
        with self.assertRaises(security.InputValidationError):
            sugang_account.sugang_act("register", "X100.001(001)", execute=True, security_code="1 2;x")

    def test_register_hands_security_image_then_sends_code(self):
        c = FakeClient(answers=[{"RST": {"code": "ca101", "msg": "신청됐어", "success": "Y"}}])
        r = sugang_account.sugang_act("register", "X100.001(001)", execute=True, client=c)
        self.assertEqual(r["status"], "needs_security_code")
        self.assertFalse(r["sent"])
        img = r["security_code_image"]
        self.assertTrue(img.startswith(str(paths.downloads_dir())))
        self.assertEqual(r["images"], [img])
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(os.stat(img).st_mode), 0o600)
        self.assertTrue(paths.is_safe_media_file(__import__("pathlib").Path(img)))
        self.assertEqual(c.sent, [])
        r = sugang_account.sugang_act("register", "X100.001(001)", execute=True, security_code="42", client=c)
        self.assertEqual(r["status"], "done")
        self.assertTrue(r["ok"])
        self.assertEqual(c.sent, [("/sugang/ca/ca101InDelajax.action",
                                   {"sbjtCd": "X100.001", "ltNo": "001", "workType": "I", "check": "0",
                                    "repeat": " ", "inputText": "42"})])

    def test_retake_confirmation_and_refusal_and_takeover(self):
        retake = {"RST": {"code": "cc007", "msg": "재이수 과목이야. 신청할래?", "success": "N"}}
        c = FakeClient(answers=[retake])
        r = sugang_account.sugang_act("preregister", "X100.001(001)", execute=True, security_code="7", client=c)
        self.assertEqual(r["status"], "needs_retake_confirmation")
        self.assertEqual(len(c.sent), 1)
        c = FakeClient(answers=[retake, {"RST": {"code": "", "msg": "됐어", "success": "Y"}}])
        r = sugang_account.sugang_act("preregister", "X100.001(001)", execute=True, security_code="7",
                                      confirm_retake=True, client=c)
        self.assertEqual(r["status"], "done")
        self.assertEqual(c.sent[1][1]["repeat"], "C")
        self.assertTrue(c.sent[1][0].endswith("ca201InDelajax.action"))
        listed = list_page("CA110", [("X100.001", "001")])
        refused = listed + '<script>MessageBox.Alert("신청 기간이 아니야");</script>'
        c = FakeClient(answers=[listed, refused])
        r = sugang_account.sugang_act("cancel", "X100.001(001)", execute=True, client=c)
        self.assertEqual((r["status"], r["ok"], r["message"]), ("refused", False, "신청 기간이 아니야"))
        self.assertEqual(c.sent[1], ("/sugang/ca/ca110.action", {"workType": "D", "check": "0", "sbjtCd": "X100.001", "ltNo": "001"}))
        c = FakeClient(answers=[list_page("CA510", [("X100.001", "001")]), {"status": "dup"}])
        r = sugang_account.sugang_act("cart_remove", "X100.001(001)", execute=True, client=c)
        self.assertEqual(r["status"], "taken_over")
        self.assertEqual(c.dropped, 1)

    def test_cart_and_interest_answers(self):
        c = FakeClient(answers=[{"code": "cc007", "message": "재이수?", "sbjtCd": "X100.001", "ltNo": "001"},
                                {"RST": {"msg": "담았어", "success": "Y"}}])
        r = sugang_account.sugang_act("cart_add", "X100.001(001)", execute=True, confirm_retake=True, client=c)
        self.assertEqual(r["status"], "done")
        self.assertEqual(c.sent[0][1]["openShtmFg"], "U000200001")
        self.assertEqual(c.sent[1][1], {"workType": "I", "repeat": "C", "check": "0", "sbjtCd": "X100.001", "ltNo": "001"})
        c = FakeClient(answers=[{"DATA": {"code": "cc009", "message": ""}}])
        self.assertEqual(sugang_account.sugang_act("interest_add", "X100.001(001)", execute=True, client=c)["status"], "done")
        c = FakeClient(answers=[{"DATA": {"code": "cc010", "message": "30개까지야"}}])
        r = sugang_account.sugang_act("interest_add", "X100.001(001)", execute=True, client=c)
        self.assertEqual((r["status"], r["message"]), ("refused", "30개까지야"))

    def test_expired_session_with_code_returns_new_image(self):
        c = FakeClient(answers=[sugang_account.SessionExpired()])
        r = sugang_account.sugang_act("register", "X100.001(001)", execute=True, security_code="42", client=c)
        self.assertEqual(r["status"], "needs_security_code")
        self.assertIn("바뀌었어", r["message"])

    def test_expired_session_twice_needs_login(self):
        c = FakeClient(answers=[sugang_account.SessionExpired(), sugang_account.SessionExpired()])
        with _sso_fakes.signed_out(), self.assertRaises(auth.AuthRequiredError) as cm:
            sugang_account.sugang_act("cart_add", "X100.001(001)", execute=True, client=c)
        self.assertIn("통합 로그인이 끊겼어", str(cm.exception))


class MyListTest(_TmpData):
    def test_cart_read_from_its_list_page(self):
        # The cart page calls no separate timetable endpoint (seen live). A cart with courses hasn't
        # been seen yet; it is assumed to use the catalog search markup its empty page carries.
        html = """<div class="course-info-list"><div class="course-info-item"><div class="left">
          <input type="hidden" name="sbjtNm" value="가상수학" /><input type="hidden" name="sbjtCd" value="X100.001" />
          <input type="hidden" name="ltNo" value="001" /></div>
          <div><div class="course-name">[학사] [전필] <strong>가상수학</strong></div>
          <ul class="course-info"><li class="txt"><span>교수A</span><span>가상학과</span><span>X100.001(001)</span></li>
          <li class="txt"><span>수강신청인원/정원(재학생) <em>0/70 (70)</em></span><span>학점 <em>3</em></span></li></ul></div>
        </div></div>"""
        c = FakeClient(answers=[html])
        r = sugang_account.sugang_my("cart", client=c)
        self.assertEqual(r["count"], 1)
        self.assertEqual((r["courses"][0]["course_code"], r["courses"][0]["title"]), ("X100.001", "가상수학"))
        self.assertEqual(c.sent, [("/sugang/ca/ca510.action", None)])
        self.assertIn("session_note", r)

    def test_empty_list_page_is_empty_not_unrecognized(self):
        # the three empty shapes seen live, each with the detail pane's "000.000 000" placeholder
        pane = '<ul class="cd-info"><li id="sbjtCd-ltNo">000.000 000</li></ul>'
        pages = {
            "cart": '<form name="CA510"><div class="course-info-list"> </div></form>',
            "interest": '<div class="course-info-list"><div class="no-con">아직 저장된 관심강좌가 없습니다.</div>'
                        '<div class="course-fab"><button>장바구니 담기</button></div></div>',
            "registered": '<div class="course-info-list"><!-- <div class="no-con">수강신청 내역이 없습니다.</div> --></div>',
        }
        labels = {"cart": "장바구니", "interest": "관심강좌", "registered": "수강신청내역"}
        for kind, html in pages.items():
            r = sugang_account.sugang_my(kind, client=FakeClient(answers=[html + pane]))
            self.assertEqual((r["count"], r["courses"]), (0, []), kind)
            self.assertNotIn("page_lines", r)
            self.assertEqual(r["note"], f"{labels[kind]} 목록이 비어 있어.")

    def test_codes_only_in_form_fields_are_not_called_empty(self):
        html = ('<div class="course-info-list"><li><input type="hidden" name="sbjtCd" value="X100.001">가상수학</li></div>'
                '<input type="hidden" name="sbjtCd" id="layer_sbjtCd"/>')
        r = sugang_account.sugang_my("cart", client=FakeClient(answers=[html]))
        self.assertEqual(r["page_lines"], ["X100.001"])
        self.assertNotIn("비어", r["note"])

    def test_page_without_a_list_is_not_an_empty_list(self):
        c = FakeClient(answers=["<html><body>로그인이 필요합니다</body></html>"], retry=False)
        with self.assertRaises(sugang_account.SessionExpired):
            sugang_account.sugang_my("cart", client=c)

    def test_registered_page_fallback_lines(self):
        html = "<html><script>var a='X999.999';</script><table><tr><td>X100.001</td><td>001</td><td>가상수학</td></tr></table></html>"
        c = FakeClient(answers=[html])
        r = sugang_account.sugang_my("registered", client=c)
        self.assertEqual(r["courses"], [])
        self.assertEqual(r["page_lines"], ["X100.001"])
        with self.assertRaises(security.InputValidationError):
            sugang_account.sugang_my("grades", client=c)


class ClientTest(_TmpData):
    def setUp(self):
        super().setUp()
        paths.write_private_json(
            paths.browser_state_file(),
            {"cookies": [{"domain": "nsso.snu.ac.kr", "name": "JSESSIONID", "value": "sso1", "path": "/"}]},
        )

    def _transport(self, answers, seen):
        def t(method, url, data, headers, jar):
            seen.append((method, url, {c.name: c.value for c in jar}))
            return answers.pop(0)
        return t

    def test_session_cache_redirect_and_reopen(self):
        seen, established = [], []

        def establish():
            established.append(1)
            return [{"domain": "sugang.snu.ac.kr", "name": "JSESSIONID", "value": f"s{len(established)}", "path": "/"},
                    {"domain": "other.example", "name": "x", "value": "y"}]

        ok = (200, "application/json", b'{"LIST": []}', "https://sugang.snu.ac.kr/sugang/ca/ca501ajax.action")
        to_main = (200, "text/html", b"<html></html>", "https://sugang.snu.ac.kr/sugang/co/co010.action")
        answers = [to_main, ok]
        c = sugang_account.SugangClient(establish=establish, transport=self._transport(answers, seen))
        data = c.call(lambda: c.json("/sugang/ca/ca501ajax.action", {"workType": "V"}))
        self.assertEqual(data, {"LIST": []})
        self.assertEqual(len(established), 2)  # first session ended -> reopened once
        self.assertEqual(seen[-1][2], {"JSESSIONID": "s2", "enter": "Y"})
        cache = json.loads(sugang_account.state_file().read_text())
        self.assertEqual({x["name"] for x in cache["cookies"]}, {"JSESSIONID", "enter"})
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(sugang_account.state_file().stat().st_mode), 0o600)
        # A new client reuses the cached session without a browser.
        c2 = sugang_account.SugangClient(establish=establish, transport=self._transport([ok], seen))
        c2.call(lambda: c2.json("/sugang/ca/ca501ajax.action", {"workType": "V"}))
        self.assertEqual(len(established), 2)
        self.assertFalse(c2.opened_new_session)
        # A new SSO login makes the cache stale.
        paths.write_private_json(
            paths.browser_state_file(),
            {"cookies": [{"domain": "nsso.snu.ac.kr", "name": "JSESSIONID", "value": "sso2", "path": "/"}]},
        )
        c3 = sugang_account.SugangClient(establish=establish, transport=self._transport([ok], seen))
        c3.call(lambda: c3.json("/sugang/ca/ca501ajax.action", {"workType": "V"}))
        self.assertEqual(len(established), 3)

    def test_logged_out_twice_is_judged_by_the_sso_and_image_check(self):
        redirect = (302, "", b"", "")
        for fake, err in ((_sso_fakes.signed_out, sso.SignedOut), (_sso_fakes.alive, sso.SiteRefused)):
            c = sugang_account.SugangClient(establish=lambda: [{"domain": "sugang.snu.ac.kr", "name": "J", "value": "1"}],
                                            transport=self._transport([redirect, redirect], []))
            with self.subTest(err=err.__name__), fake(), self.assertRaises(err):
                c.call(lambda: c.page("/sugang/cc/cc210.action"))
        html_not_image = (200, "text/html", b"<html>login</html>", "https://sugang.snu.ac.kr/sugang/ca/number.action")
        c = sugang_account.SugangClient(establish=lambda: [{"domain": "sugang.snu.ac.kr", "name": "J", "value": "1"}],
                                        transport=self._transport([html_not_image, html_not_image], []))
        with _sso_fakes.signed_out(), self.assertRaises(sso.SignedOut):
            c.call(c.image)

    def test_missing_sso_state(self):
        paths.browser_state_file().unlink()
        with self.assertRaises(auth.AuthRequiredError):
            sugang_account._establish_cookies()



class ToolsTest(unittest.TestCase):
    def test_access_tiers(self):
        tiers = {n: registry.TOOL_MAP[n].access_tier for n in
                 ("sugang_majors", "sugang_plan", "sugang_history_check", "sugang_my", "sugang_act")}
        self.assertEqual(tiers, {"sugang_majors": "public", "sugang_plan": "public",
                                 "sugang_history_check": "personal-read", "sugang_my": "personal-read",
                                 "sugang_act": "full"})
        act = registry.TOOL_MAP["sugang_act"]
        self.assertTrue(act.destructive)
        self.assertFalse(act.read_only)
        self.assertTrue(act.returns_images)
        public = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="public")}
        personal = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="personal-read")}
        self.assertTrue({"sugang_majors", "sugang_plan"} <= public)
        self.assertFalse({"sugang_history_check", "sugang_my", "sugang_act"} & public)
        self.assertIn("sugang_my", personal)
        self.assertNotIn("sugang_act", personal)

    def test_act_blocked_outside_full_mode(self):
        with mock.patch.object(sugang_account, "sugang_act", side_effect=AssertionError("must not run")):
            for mode in ("public", "personal-read"):
                resp = mcp_server.handle_jsonrpc_message(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "sugang_act", "arguments": {"action": "register", "course": "X100.001(001)"}}},
                    access_mode=mode,
                )
                self.assertIn("error", resp)
        with mock.patch.object(sugang_plan, "sugang_history_check", side_effect=AssertionError("must not run")):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "sugang_history_check", "arguments": {"courses": ["X100.001"]}}},
                access_mode="public",
            )
            self.assertIn("error", resp)

    def test_mcp_preview_and_array_validation(self):
        with mock.patch.object(sugang, "sugang_search", side_effect=fake_search), \
                mock.patch.object(sugang_account, "_fetch_search_result", side_effect=fake_search_page):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "sugang_act", "arguments": {"action": "cart_add", "course": "X100.001(001)"}}},
                access_mode="full",
            )
            data = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(data["status"], "preview")
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "sugang_plan", "arguments": {"courses": "X100.001"}}},
                access_mode="public",
            )
            self.assertEqual(resp["error"]["code"], -32602)
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                 "params": {"name": "sugang_plan", "arguments": {"courses": [f"X{i}" for i in range(16)]}}},
                access_mode="public",
            )
            self.assertEqual(resp["error"]["code"], -32602)

    def test_image_mime(self):
        with tempfile.TemporaryDirectory() as d:
            for raw, mime in ((PNG, "image/png"), (b"\xff\xd8\xff\xe0" + b"0" * 8, "image/jpeg"),
                              (b"GIF89a" + b"0" * 8, "image/gif"), (b"<html>", None)):
                fp = __import__("pathlib").Path(d) / "x"
                fp.write_bytes(raw)
                self.assertEqual(mcp_server._image_mime(fp), mime)

    def test_cli(self):
        with mock.patch.object(sugang, "sugang_search", side_effect=fake_search), \
                mock.patch.object(sugang, "sugang_syllabus", side_effect=fake_syllabus):
            buf = io.StringIO()
            with redirect_stdout(buf):
                cli.main(["sugang", "plan", "X100.001(001)", "X100.002(001)"])
            out = buf.getvalue()
            self.assertIn("시간 겹침", out)
            self.assertIn("수 10:00~10:15", out)
            buf = io.StringIO()
            with redirect_stdout(buf):
                cli.main(["sugang", "act", "register", "X100.001(001)"])
            self.assertIn("미리 보기", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
