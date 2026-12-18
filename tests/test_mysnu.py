"""mySNU grades, graduation check and student record (offline, fake SHINE answers with made-up values)."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from snu_core import auth, cli, mcp_server, mysnu, paths, registry, security, sso

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402

G = "/uni/uni/scor/mrtr/"
GS = "/uni/uni/grdt/gsim/"

FAKE_RESIDENT_NO = "9901011234567"


def _course(year, shtm, deta, code, name, credits, grade, cat, retake="N"):
    return {
        "schyy": year, "shtmFg": shtm, "detaShtmFg": deta, "shtmDetaShtm": "", "sbjtCd": code, "ltNo": "001",
        "sbjtNm": name, "acqPnt": credits, "mrksGrdCd": grade, "cptnSubmattFgCd": "A", "cptnSubmattFgCdNm": cat,
        "cptnMjFgNm": "주전공" if cat != "교양" else None, "repeatSbjtYn": retake, "sbjtSubSubhNm": name,
        "pntDetmFg": "U050900001", "pntDetmFgNm": "일반",
    }


FAKE = {
    G + "findTabCumlMrksYyShtmClsfTtInq01.action": {"GRD_SCOR401": [{"avgMrks": 3.51, "pctScor": 88.2, "ttPnt": 13, "stuno": "2099-12345"}]},
    G + "findTabCumlMrksYyShtmClsfTtInq01List1.action": {
        "GRD_SCOR401": [
            {"schyy": "2098", "shtmFg": "U000200002", "detaShtmFg": "U000300002", "shtmFgNm": "W", "shtmDetaShtm": "겨울학기",
             "cptnPnt": 3, "avgMrks": 4.3, "avgMrks40": 4.0, "avgMrks45": 4.5, "pctScor": 98, "mjTtPnt": 0, "mjAvgMrks": 0, "remk": "", "bigo": None},
            {"schyy": "2098", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "shtmFgNm": "1", "shtmDetaShtm": "1학기",
             "cptnPnt": 10, "avgMrks": 3.2, "avgMrks40": 3.0, "avgMrks45": 3.3, "pctScor": 86, "mjTtPnt": 3, "mjAvgMrks": 2.3, "remk": "학사경고", "bigo": None},
        ],
        "DEV_GRDT720": [{"grdtExpcYn": 0, "corsFg": "x"}],
    },
    G + "findTabCumlMrksYyShtmClsfTtInq01List2.action": {"GRD_SCOR402": [{"deptNm": "가상학과", "cptnMjFgNm": "주전공", "mjTtPnt": 3, "mjAvgMrks": 2.3}]},
    G + "findTabCumlMrksYyShtmClsfTtInq02.action": {
        "GRD_SCOR401": [
            _course("2098", "U000200001", "U000300001", "A100.001", "가상글쓰기", 3, "A+", "교양"),
            _course("2098", "U000200001", "U000300001", "A200.002", "가상수학", 4, "F", "교양"),
            _course("2098", "U000200001", "U000300001", "M300.003", "가상전공기초", 3, "C+", "전필", retake="Y"),
            _course("2098", "U000200001", "U000300001", "A400.004", "가상세미나", 0, "S", "교양"),
            _course("2098", "U000200002", "U000300002", "A500.005", "가상겨울특강", 3, "A+", "교양"),
        ]
    },
    G + "findCumlMrksOtschCptnInqList.action": {"GRD_SCOR401": None},
    G + "findCumlMrksPntDetmInqList.action": {"GRD_SCOR401": None},
    "/uni/uni/common/base/findUniCommonDefaultSchaffSche.action": {
        "GRD_COMM000": [{"schyy": "2099", "shtmFg": "U000200002", "detaShtmFg": "U000300001", "shtmFgNm": "2학기"}]
    },
    "/uni/uni/port/stup/findMyInfo.action": {
        "GRD_SREG101": [{
            "korNm": "홍길동", "engNm": "HONG GILDONG", "name": "홍길동", "stuno": "2099-12345", "univsNm": "가상대학",
            "departmentNm": "가상학부", "majorNm": "가상전공", "colgGrscFgNm": "학부", "progCorsFgNm": "학사", "stdFgNm": "정규학생",
            "entrCorsFgNm": "학사", "dayngtFgNm": "주간", "schregFgNm": "휴학", "schregModFgNm": "일반휴학", "shyr": "3",
            "regCnt": 5, "ceastCnt": 1, "enrollLmtShtmCnt": 16, "lsnLmtShtmCnt": 8, "resNo": FAKE_RESIDENT_NO,
            "birthDt": "19990101", "genFgNm": "남", "natiFgNm": "대한민국", "rpstPersNo": "P0000001",
        }]
    },
    "/uni/uni/port/stup/findMyMjInfo.action": {"GRD_SREG524": [{"deptNm": "가상전공", "mjFgNm": "주전공", "cnclDt": None}]},
    "/uni/uni/port/stup/findTutorInfo.action": {"GRD_STUD900": [{"name": "김교수", "tutorPersNo": "T0000001", "mjFg": "x", "posiDeptCd": "y"}]},
    "/com/com/bsns/user/findUserRepRoleList.action": {"USER_REP_ROLE_LIST": [{"roleCd": "U00SS001", "roleNm": "학부생", "userNo": "2099-12345"}]},
    "/uni/uni/comm/comm/findGnrAplyMngt.action": {
        "GRD_COMM330": [
            {"schyy": "2098", "shtmFg": "U000200002", "aplyDt": "20980801", "pgmNm": "휴학신청", "aplyCtnt": "2098-2학기 일반휴학",
             "aplyFgNm": "신청", "progStFgNm": "승인완료", "cnclYn": "N", "stuno": "2099-12345"},
            {"schyy": "2099", "shtmFg": "U000200001", "aplyDt": "20990120", "pgmNm": "복학신청", "aplyCtnt": "2099-1학기 복학",
             "aplyFgNm": "신청", "progStFgNm": "승인대기", "cnclYn": "N", "stuno": "2099-12345"},
        ]
    },
    "/uni/uni/comm/comm/findGnrAplyPsbl.action": {
        "GRD_COMM450": [{"pgmNm": "휴학신청", "aplyBussNm": "2099-2학기 휴학", "notiCtnt": "<p>신청 기간&nbsp;안내</p><br>문의: 학과", "stuno": "2099-12345"}]
    },
    "/uni/uni/scor/sawn/findStdAcprobShafWarnCtntInqList.action": {
        "GRD_SCOR501": [{"schyy": "2098", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "cprobShtmNm": "1학기", "mrksPnshKndFgNm": "학사경고",
                         "avgMrks": 1.6, "FSbjtCnt": 1, "FTtPnt": 4, "USbjtCnt": 0, "UTtPnt": 0, "mjUTtPnt": 0}]
    },
    GS + "findGrdtSimulSlfDiagRunInfo.action": {"GRD_SREG101": [{"progCorsFg": "C013300001", "majorKorNm": "가상전공", "departmentKorNm": "가상학부", "tutorPersNo": "T0000001"}]},
    GS + "findGrdtSimulSlfDiagRsltInqList01.action": {
        "GRD_GRDT720": [{"cptnBasiPnt": 130, "cptnPnt": 10, "tlsnAplyPnt": 0, "ttAcqPnt": 10, "cultPnt": 7, "mjBTtPnt": 3, "mjCTtPnt": 0,
                         "gnesPnt": 0, "teachPnt": 0, "othersPnt": 0, "comptrGrdtJudtFgNm": "불합격", "thssScrnJudtFgNm": "해당없음",
                         "grdtSchyy": "2098", "inptDttm": "2098-03-02", "stuno": "2099-12345"}]
    },
    GS + "findGrdtSimulSlfDiagRsltInqList03.action": {
        "GRD_GRDT710": [{"mjFgNm": "주전공", "deptKorNm": "가상전공", "grdtBasiYy": "2098", "mjrsBasiPnt": 30, "mjrsCptnPnt": 3,
                         "mjesBasiPnt": 30, "mjesCptnPnt": 0, "mjesTotPnt1": 3, "mjAvgMrks": 2.3, "judtFg": "불합격"}]
    },
    GS + "findGrdtSimulSlfDiagRsltInqList02.action": {
        "GRD_GRDT770": [
            {"seq": 2, "grdtCptnCondKorNm": "전공 필수", "submattFgNm": "전필", "unCptnCtnt": " 이수학점 부족"},
            {"seq": 1, "grdtCptnCondKorNm": "졸업최저학점", "submattFgNm": "공통", "unCptnCtnt": " 이수학점 부족"},
        ]
    },
}


class FakeClient:
    def __init__(self, data=None, fail=()):
        self.data = data if data is not None else FAKE
        self.fail = set(fail)
        self.calls: list[tuple[str, dict, str]] = []

    def call(self, path, body, pgm, **kw):
        self.calls.append((path, body, pgm))
        if path in self.fail:
            raise RuntimeError("마이스누가 요청을 거절했어: 테스트")
        return json.loads(json.dumps(self.data.get(path, {})))


class GradesTest(unittest.TestCase):
    def test_overall_terms_courses_and_category_sums(self):
        g = mysnu.mysnu_grades(client=FakeClient())
        self.assertEqual(g["overall"], {"credits": 13, "gpa": 3.51, "percent": 88.2, "scale": 4.3})
        self.assertEqual([t["term"] for t in g["terms"]], ["2098년 1학기", "2098년 겨울학기"])
        first = g["terms"][0]
        self.assertEqual(first["credits"], 10)
        self.assertEqual(first["remark"], "학사경고")
        self.assertEqual(first["course_count"], 4)
        f_course = next(c for c in first["courses"] if c["grade"] == "F")
        self.assertFalse(f_course["earned"])
        self.assertTrue(next(c for c in first["courses"] if c["code"] == "M300.003")["retake"])
        # F (4 credits) is left out; the 0-credit S course adds nothing.
        self.assertEqual(g["credits_by_category"], {"교양": 6, "전필": 3})
        self.assertEqual(g["not_passed_count"], 1)
        self.assertEqual(g["retake_count"], 1)
        self.assertEqual(g["by_major"][0]["department"], "가상학과")
        self.assertNotIn("partial_errors", g)

    def test_filters_and_summary_only(self):
        c = FakeClient()
        g = mysnu.mysnu_grades(term="겨울", client=c)
        self.assertEqual([t["season"] for t in g["terms"]], ["겨울학기"])
        self.assertEqual(g["filters"], {"term": "겨울학기"})
        g = mysnu.mysnu_grades(year=2098, term="1", include_courses=False, client=c)
        self.assertNotIn("courses", g["terms"][0])
        self.assertEqual(g["terms"][0]["course_count"], 4)
        g = mysnu.mysnu_grades(course="전공기초", client=c)
        self.assertEqual(len(g["terms"]), 1)
        self.assertEqual([x["name"] for x in g["terms"][0]["courses"]], ["가상전공기초"])
        g = mysnu.mysnu_grades(year=2097, client=c)
        self.assertEqual(g["terms"], [])
        self.assertIn("note", g)
        with self.assertRaises(security.InputValidationError):
            mysnu.mysnu_grades(term="봄여름", client=c)
        with self.assertRaises(security.InputValidationError):
            mysnu.mysnu_grades(year=98, client=c)

    def test_extras_failing_keeps_main_answer(self):
        g = mysnu.mysnu_grades(client=FakeClient(fail={G + "findCumlMrksPntDetmInqList.action"}))
        self.assertTrue(g["ok"])
        self.assertEqual(len(g["partial_errors"]), 1)

    def test_auth_error_propagates(self):
        class Expired:
            def call(self, *a):
                raise auth.AuthRequiredError("다시 로그인")

        with self.assertRaises(auth.AuthRequiredError):
            mysnu.mysnu_grades(client=Expired())


class RecordTest(unittest.TestCase):
    def test_record_fields_and_no_sensitive_identifiers(self):
        r = mysnu.mysnu_record(client=FakeClient())
        self.assertEqual(r["as_of_term"], "2099년 2학기")
        self.assertEqual(r["status"]["status"], "휴학")
        self.assertEqual(r["status"]["detail"], "일반휴학")
        self.assertEqual(r["status"]["year_level"], 3)
        self.assertEqual(r["student"]["department"], "가상학부")
        self.assertEqual(r["advisors"], ["김교수"])
        self.assertEqual(r["status_change_history"][0]["kind"], "복학신청")  # newest first
        self.assertEqual(r["status_change_history"][1]["applied_on"], "2098-08-01")
        self.assertEqual(r["open_applications"][0]["notice"], "신청 기간 안내\n문의: 학과")
        self.assertEqual(r["academic_warnings"][0]["kind"], "학사경고")
        dumped = json.dumps(r, ensure_ascii=False)
        for secret in (FAKE_RESIDENT_NO, "19990101", "P0000001", "T0000001", "대한민국", '"남"'):
            self.assertNotIn(secret, dumped)

    def test_record_uses_current_term_and_survives_partial_failure(self):
        c = FakeClient(fail={"/uni/uni/port/stup/findTutorInfo.action"})
        r = mysnu.mysnu_record(client=c)
        body = next(b for p, b, _ in c.calls if p.endswith("findMyInfo.action"))
        self.assertEqual(body, {"SNU": {"strSchyy": "2099", "strShtmFg": "U000200002"}})
        self.assertNotIn("advisors", r)
        self.assertEqual(len(r["partial_errors"]), 1)


class GraduationTest(unittest.TestCase):
    def test_graduation_summary_unmet_and_stale(self):
        d = mysnu.mysnu_graduation(client=FakeClient())
        sim = d["simulation"]
        self.assertEqual(sim["required_credits"], 130)
        self.assertEqual(sim["credits_short"], 120)
        self.assertEqual(sim["verdict"], "불합격")
        self.assertNotIn("thesis_verdict", sim)  # undergraduate
        self.assertEqual(sim["by_area"]["교양"], 7)
        self.assertEqual([u["condition"] for u in d["unmet"]], ["졸업최저학점", "전공 필수"])
        self.assertEqual(d["unmet"][0]["detail"], "이수학점 부족")
        self.assertEqual(d["majors"][0]["required_courses"], {"needed": 30, "done": 3})
        self.assertEqual(d["live_credits"]["total"], 13)
        self.assertTrue(d["stale"])  # 10 in the simulation vs 13 on the transcript, and an old run date
        self.assertIn("13", d["stale_reason"])
        self.assertNotIn("T0000001", json.dumps(d, ensure_ascii=False))

    def test_graduation_without_simulation(self):
        data = dict(FAKE)
        data[GS + "findGrdtSimulSlfDiagRsltInqList01.action"] = {"GRD_GRDT720": None}
        data[GS + "findGrdtSimulSlfDiagRsltInqList03.action"] = {"GRD_GRDT710": None}
        data[GS + "findGrdtSimulSlfDiagRsltInqList02.action"] = {"GRD_GRDT770": None}
        d = mysnu.mysnu_graduation(client=FakeClient(data))
        self.assertIsNone(d["simulation"])
        self.assertEqual(d["unmet"], [])
        self.assertIn("실행한 기록이 없어", d["notes"][0])


class _Resp:
    def __init__(self, body: str, url: str = "https://shine.snu.ac.kr/x.action"):
        self._b = body.encode("utf-8")
        self._url = url

    def read(self, n=-1):
        return self._b

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Opener:
    def __init__(self, bodies):
        self.bodies = list(bodies)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        return _Resp(self.bodies.pop(0))


SESSION_COOKIES = [
    {"domain": "shine.snu.ac.kr", "name": "JSESSIONID", "value": "s1", "path": "/", "secure": True},
    {"domain": "my.snu.ac.kr", "name": "PJSESSIONID", "value": "m1", "path": "/", "secure": True},
    {"domain": "nsso.snu.ac.kr", "name": "JSESSIONID", "value": "sso", "path": "/", "secure": True},
]


class SessionTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("SNU_DATA_DIR")
        os.environ["SNU_DATA_DIR"] = self._tmp.name
        self._write_sso("first")
        guard = _sso_fakes.no_network_probe()
        guard.start()
        self.addCleanup(guard.stop)

    def tearDown(self):
        if self._old is None:
            os.environ.pop("SNU_DATA_DIR", None)
        else:
            os.environ["SNU_DATA_DIR"] = self._old
        self._tmp.cleanup()

    def _write_sso(self, value):
        paths.write_private_json(
            paths.browser_state_file(),
            {"cookies": [{"domain": "nsso.snu.ac.kr", "name": "JSESSIONID", "value": value, "path": "/"}]},
        )

    def _client(self, openers, established):
        def establish():
            established.append(1)
            return list(SESSION_COOKIES)

        return mysnu.ShineClient(establish=establish, opener_factory=lambda cookies: openers.pop(0))

    def test_session_cached_reused_and_tied_to_sso(self):
        established: list[int] = []
        c = self._client([_Opener(['{"A": [1]}'])], established)
        self.assertEqual(c.call("/p.action", {"SNU": {}}, "S030302"), {"A": [1]})
        self.assertEqual(len(established), 1)
        cache_fp = paths.mysnu_state_file()
        cache = json.loads(cache_fp.read_text())
        self.assertEqual({x["domain"] for x in cache["cookies"]}, {"shine.snu.ac.kr", "my.snu.ac.kr"})
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(cache_fp.stat().st_mode), 0o600)
        # A new client reuses the cache without opening a browser.
        c2 = self._client([_Opener(['{"B": 2}'])], established)
        self.assertEqual(c2.call("/p.action", {}, "S030302"), {"B": 2})
        self.assertEqual(len(established), 1)
        # A new SSO login (different cookies) makes the cache stale.
        self._write_sso("second")
        c3 = self._client([_Opener(['{"C": 3}'])], established)
        c3.call("/p.action", {}, "S030302")
        self.assertEqual(len(established), 2)

    def test_request_shape(self):
        op = _Opener(['{"ok": 1}'])
        c = self._client([op], [])
        c.call("/uni/x.action", {"SNU": {"strFlag": "all"}}, "S030302")
        req = op.requests[0]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.full_url, "https://shine.snu.ac.kr/uni/x.action?cscLocale=ko_KR&strPgmCd=S030302")
        self.assertEqual(json.loads(req.data), {"SNU": {"strFlag": "all"}})
        self.assertIn("extJs", req.get_header("Content-type"))

    def test_expired_session_reopens_once(self):
        established: list[int] = []
        expired = '{"exception": "MSG_R002 세션이 종료되었습니다."}'
        c = self._client([_Opener([expired]), _Opener(['{"ok": true}'])], established)
        self.assertEqual(c.call("/p.action", {}, "S"), {"ok": True})
        self.assertEqual(len(established), 2)

    def test_login_page_twice_is_judged_by_the_sso(self):
        for fake, err in ((_sso_fakes.signed_out, sso.SignedOut), (_sso_fakes.alive, sso.SiteRefused)):
            c = self._client([_Opener(["<html>login</html>"]), _Opener(["<html>login</html>"])], [])
            with self.subTest(err=err.__name__), fake(), self.assertRaises(err):
                c.call("/p.action", {}, "S")
            self.assertFalse(paths.mysnu_state_file().exists())

    def test_other_exception_is_an_error_not_relogin(self):
        c = self._client([_Opener(['{"exception": "파라미터 오류"}'])], [])
        with self.assertRaises(RuntimeError):
            c.call("/p.action", {}, "S")

    def test_error_page_is_a_school_error_not_a_lost_login(self):
        # SHINE's "page not found" page (an unknown action, or a save row missing a field) on shine itself.
        page = "<html><h1>페이지를 찾을 수 없습니다.</h1></html>"
        established: list[int] = []
        c = self._client([_Opener([page])], established)
        with self.assertRaises(RuntimeError) as cm:
            c.call("/p.action", {}, "S")
        self.assertNotIsInstance(cm.exception, sso.SESSION_ERRORS)
        self.assertIn("오류 페이지", str(cm.exception))
        self.assertEqual(len(established), 1)  # no second sign-in

    def test_redirect_off_shine_counts_as_expired(self):
        class Op(_Opener):
            def open(self, req, timeout=None):
                return _Resp('{"a": 1}', url="https://nsso.snu.ac.kr/sso/usr/login/view")

        c = self._client([Op([]), Op([])], [])
        with _sso_fakes.signed_out(), self.assertRaises(sso.SignedOut):
            c.call("/p.action", {}, "S")

    def test_missing_sso_state_asks_for_login(self):
        paths.browser_state_file().unlink()
        with self.assertRaises(auth.AuthRequiredError):
            mysnu._establish_cookies()


class ToolsAndCliTest(unittest.TestCase):
    NAMES = ("mysnu_grades", "mysnu_graduation", "mysnu_record")

    def test_tools_are_personal_read_only_and_blocked_in_public(self):
        for name in self.NAMES:
            spec = registry.TOOL_MAP[name]
            self.assertEqual(spec.access_tier, "personal-read")
            self.assertTrue(spec.read_only)
            self.assertFalse(spec.destructive)
            self.assertFalse(registry.is_tool_allowed_in_mode(spec, "public"))
            self.assertTrue(registry.is_tool_allowed_in_mode(spec, "personal-read"))
        public_names = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="public")}
        self.assertFalse(public_names & set(self.NAMES))
        with mock.patch.object(mysnu, "mysnu_grades", side_effect=AssertionError("must not run")):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mysnu_grades", "arguments": {}}},
                access_mode="public",
            )
        self.assertEqual(resp["error"]["code"], -32602)

    def test_mcp_call_in_personal_mode_and_argument_validation(self):
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient()):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "mysnu_grades", "arguments": {"term": "겨울", "include_courses": False}}},
                access_mode="personal-read",
            )
            data = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(data["terms"][0]["season"], "겨울학기")
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "mysnu_grades", "arguments": {"term": "봄"}}},
                access_mode="personal-read",
            )
            self.assertIn("error", resp)
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "mysnu_record", "arguments": {}}},
                access_mode="personal-read",
            )
            self.assertNotIn(FAKE_RESIDENT_NO, resp["result"]["content"][0]["text"])

    def test_relogin_message_through_mcp(self):
        class Expired:
            def call(self, *a):
                raise sso.SignedOut("다시 로그인해 줘")

        signed_out = {"state": "signed_out", "reason": "", "checked_at": 0}
        with mock.patch.object(mysnu, "ShineClient", return_value=Expired()), \
                mock.patch("snu_core.sso.check", return_value=signed_out):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "mysnu_graduation", "arguments": {}}},
                access_mode="full",
            )
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("재로그인 필요", resp["result"]["content"][0]["text"])

    def test_cli_formatters(self):
        parser = cli.build_parser()
        buf = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=FakeClient()), redirect_stdout(buf):
            for argv in (["mysnu", "grades"], ["mysnu", "grades", "--term", "겨울", "--summary"], ["mysnu", "graduation"], ["mysnu", "record"]):
                a = parser.parse_args(argv)
                self.assertEqual(a.func(a), 0)
            a = parser.parse_args(["mysnu", "record", "--json"])
            a.func(a)
        out = buf.getvalue()
        self.assertIn("전체 평점 3.51/4.3", out)
        self.assertIn("2098년 겨울학기: 3학점", out)
        self.assertIn("F   가상수학", out)
        self.assertIn("기준 130학점 중 10학점 취득, 120학점 부족", out)
        self.assertIn("졸업최저학점 [공통]: 이수학점 부족", out)
        self.assertIn("지금 성적표 기준: 총 13학점", out)
        self.assertIn("휴학 (일반휴학), 3학년", out)
        self.assertIn("지금 신청 가능: 휴학신청", out)
        self.assertNotIn(FAKE_RESIDENT_NO, out)
        data = json.loads(out[out.index('{\n  "ok"') :])
        self.assertEqual(data["status"]["status"], "휴학")



class ErrorPageTest(unittest.TestCase):
    """SHINE's "page not found" page comes in EUC-KR; it must not be read as a lost login."""

    def test_euc_kr_error_page_is_recognised(self):
        from snu_core import mysnu
        raw = ("<html><body><p>" + mysnu.ERROR_PAGE_MARK + "</p></body></html>").encode("euc-kr")
        self.assertTrue(mysnu.is_error_page(raw, raw.decode("utf-8", "replace")))

    def test_error_image_alone_is_enough(self):
        from snu_core import mysnu
        raw = b'<html><img src="/com/img/error.jpg"></html>'
        self.assertTrue(mysnu.is_error_page(raw, raw.decode()))

    def test_login_page_and_json_are_not_the_error_page(self):
        from snu_core import mysnu
        self.assertFalse(mysnu.is_error_page(b'{"L": []}', '{"L": []}'))
        login = ("<html>" + mysnu.SESSION_EXPIRED_MARK + "</html>")
        self.assertFalse(mysnu.is_error_page(login.encode(), login))


if __name__ == "__main__":
    unittest.main()
