"""mySNU lecture evaluations, TA evaluations and course surveys (offline, made-up values)."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from snu_core import cli, lecture_eval as le, mcp_server, mysnu, registry, security

FAKE_STUNO = "2099-00000"
FAKE_PERSNO = "P0000001"


def _target(code: str, *, appr="N", fixed="N", flag="Y", seq=1):
    return {
        "sbjtCd": "999.101", "ltNo": "001", "sbjtNm": "가상과목", "openSubmattFgNm": "전선", "persNm": "가교수",
        "apprYn": appr, "ltApprFxdYn": fixed, "ltApprFlag": flag, "ltApprTypeFg": code, "ltApprSeq": seq,
        "bdegrSystemFg": "U000100001", "openSchyy": "2099", "openShtmFg": "U000200002", "openDetaShtmFg": "U000300001",
        "chrtznFldFg": "U049100001", "stuno": FAKE_STUNO,
    }


def _q(no, text, rtype="U04A900001", score=None, group="총괄"):
    return {"ltApprPrblNo": no, "ltApprPrblCtnt": text, "ltApprReplyTypeFg": rtype, "ltApprObjtPrblApprScor": score,
            "cmmnPrblDetaFldFgNm": group, "persNo": FAKE_PERSNO, "persNoYn": "N", "stuno": FAKE_STUNO}


class FakeShine:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.answered = False
        self.fixed = False
        self.ta_answered = False
        self.surveys = [{"surveySeq": "55", "surveyKorTtl": "수업 만족도 설문", "frDt": "20990301", "toDt": "20990330",
                         "surveyDtYn": "Y", "surveyCnt": 0, "surveyTypeFgNm": "강좌"}]

    def call(self, path: str, body: dict, pgm: str, **kw) -> dict:
        self.calls.append((path, body))
        name = path.rsplit("/", 1)[1]
        if name == "findUniCommonDefaultSchaffSche.action":
            return {"GRD_COMM000": {"schyy": "2099", "shtmFg": "U000200002", "detaShtmFg": "U000300001", "bdegrSystemFg": "U000100001"}}
        if name == "findUniCommonSchaffScheChasuList.action":
            return {"GRD_COUR504": [{"ltApprTypeFg": "U040200001", "ltApprFrDt": "20991201", "ltApprToDt": "20991220", "ltApprSmryCtnt": "2099학년도 2학기 강의평가"}]}
        if name == "findLtApprRunRegStdTarSbjt.action":
            code = body["SNU"]["strLtApprTypeFg"]
            if code != "U040200001":
                return {"GRD_COUR504": None}
            return {"GRD_COUR504": [_target(code, appr="Y" if self.answered else "N", fixed="Y" if self.fixed else "N")]}
        if name == "findLtApprRunRegStdCommQuesSel.action":
            g = body["SNU"]["strGbn"]
            rows = {
                "11": [_q("1", "1. 전체적으로 만족스러웠다.")],
                "15": [_q("2", "5-1. 수업 난이도는?", "U04A900004", group="교과부담"), _q("3", "5-2. 과제 부담은?", "U04A900005", group="교과부담")],
                "50010": [_q("4", "2. (주관식) 외국어 강좌 개선점", "U04A900007", group=None)],
            }.get(g)
            return {"GRD_COUR507_1": rows}
        if name == "findLtApprRunRegStdFree.action":
            return {"GRD_COUR507_2": [{"ltApprPrblNo": "9", "ltApprPrblCtnt": "6. 좋았던 점", "stuno": FAKE_STUNO}]}
        if name == "saveLtApprRunRegStd.action":
            self.answered = True
            return {}
        if name == "fixLtApprRunRegStd.action":
            self.fixed = True
            return {}
        if name == "findLtAssistApprStdTarSbjt.action":
            return {"GRD_COUR623": [{"sbjtNo": "999.102", "ltNo": "002", "sbjtNm": "가상조교과목", "ltAssistInptSeq": 1,
                                     "apprYn": "Y" if self.ta_answered else "N", "ltApprFlag": "Y", "stunoNm": "나조교", "stuno": FAKE_STUNO}]}
        if name == "findLtAssistApprStdCommQuesSel.action":
            return {"GRD_COUR631_1": [{"ltAssistApprPrblSeq": i, "ltAssistApprKorCtnt": f"{i}. 조교 문항", "ltAssistApprObjtScor": "0",
                                       "ltAssistApprStdStuno": FAKE_STUNO} for i in (1, 2)]}
        if name == "findLtAssistApprStdFree.action":
            return {"GRD_COUR631_2": [{"ltAssistApprPrblSeq": 6, "ltAssistApprKorCtnt": "6. 하고 싶은 말"}]}
        if name == "saveLtAssistApprStd.action":
            self.ta_answered = True
            return {}
        if name == "findSrvyListInq.action":
            return {"GRD_COMM401": self.surveys}
        if name == "findSrvyRsch.action":
            return {
                "GRD_COMM402": [
                    {"prblNo": "1", "prblCtnt": "만족도", "prblTypeFg": "U001900001", "neceYn": "Y", "dispOrd": 1},
                    {"prblNo": "2", "prblCtnt": "좋았던 것 (복수)", "prblTypeFg": "U001900003", "neceYn": "N", "dispOrd": 2},
                    {"prblNo": "3", "prblCtnt": "의견", "prblTypeFg": "U001900002", "neceYn": "N", "dispOrd": 3},
                ],
                "GRD_COMM403": [
                    {"prblNo": "1", "replySectNo": "1", "replySectCtnt": "좋음"}, {"prblNo": "1", "replySectNo": "2", "replySectCtnt": "보통"},
                    {"prblNo": "2", "replySectNo": "1", "replySectCtnt": "강의"}, {"prblNo": "2", "replySectNo": "2", "replySectCtnt": "기타", "etcItemYn": "Y"},
                    {"prblNo": "3", "replySectNo": "1", "replySectCtnt": ""},
                ],
            }
        if name == "saveSrvyRsch.action":
            self.surveys[0]["surveyCnt"] = 1
            return {}
        raise AssertionError(f"unexpected call {path}")

    def names(self) -> list[str]:
        return [p.rsplit("/", 1)[1] for p, _ in self.calls]

    def body_of(self, name: str) -> dict:
        return [b for p, b in self.calls if p.endswith(name)][-1]


class LectureEvalTest(unittest.TestCase):
    def setUp(self) -> None:
        self.c = FakeShine()

    def test_overview(self):
        d = le.mysnu_lecture_eval(client=self.c)
        self.assertEqual(d["term"], "2099년 2학기")
        self.assertEqual(d["rounds"][0]["from"], "2099-12-01")
        self.assertEqual(d["targets"][0]["course_key"], "999.101-001")
        self.assertEqual(d["to_do"], 1)
        self.assertNotIn(FAKE_STUNO, json.dumps(d, ensure_ascii=False))

    def test_sheet(self):
        d = le.mysnu_lecture_eval(course="가상", client=self.c)
        keys = [(q["key"], q["label"], q["answer_type"]) for q in d["questions"]]
        self.assertEqual(keys, [("q1", "1", "scale"), ("q2", "5-1", "scale"), ("q3", "5-2", "scale"), ("q4", "2", "text"), ("q5", "6", "text")])
        self.assertEqual(d["questions"][1]["choices"]["5"], "매우 어려웠다")
        self.assertIn("0", d["questions"][2]["choices"])
        self.assertTrue(d["editable"])
        text = json.dumps(d, ensure_ascii=False)
        self.assertNotIn(FAKE_STUNO, text)
        self.assertNotIn(FAKE_PERSNO, text)
        gbns = [b["SNU"]["strGbn"] for p, b in self.c.calls if p.endswith("CommQuesSel.action")]
        self.assertEqual(gbns, ["11", "12", "13", "14", "15", "50010"])

    def test_submit_preview_missing_and_save(self):
        d = le.mysnu_lecture_eval_submit("가상", answers={"q1": 5}, client=self.c)
        self.assertEqual(d["status"], "not_allowed")
        self.assertTrue(any("q2" in p for p in d["problems"]))
        d = le.mysnu_lecture_eval_submit("가상", answers={"q4": "없어요", "6": "좋았어요"}, default_score=4, client=self.c)
        self.assertEqual(d["status"], "preview")
        self.assertNotIn("saveLtApprRunRegStd.action", self.c.names())
        d = le.mysnu_lecture_eval_submit("가상", answers={"q4": "없어요", "6": "좋았어요", "q3": 0}, default_score=4, execute=True, client=self.c)
        self.assertEqual(d["status"], "saved")
        body = self.c.body_of("saveLtApprRunRegStd.action")
        rows1 = body["GRD_COUR507_1"]
        self.assertEqual([r["ltApprObjtPrblApprScor"] for r in rows1[:3]], ["4", "4", "0"])
        self.assertEqual(rows1[3]["ltApprSbjtvPrblReplyCtnt"], "없어요")
        self.assertEqual(body["GRD_COUR507_2"][0]["ltApprSbjtvPrblReplyCtnt"], "좋았어요")
        self.assertTrue(all(r["rowStatus"] == "update" for r in rows1))
        self.assertNotIn("fixLtApprRunRegStd.action", self.c.names())

    def test_required_nonzero_and_limits(self):
        d = le.mysnu_lecture_eval_submit("가상", answers={"q1": 0, "q2": 9, "q4": "x" * 1301, "q5": "ok"}, default_score=3, client=self.c)
        txt = " ".join(d["problems"])
        self.assertIn("q1", txt)
        self.assertIn("q2", txt)
        self.assertIn("1300", txt)

    def test_confirm(self):
        d = le.mysnu_lecture_eval_submit("가상", answers={"q4": "a", "q5": "b"}, default_score=5, confirm=True, execute=True, client=self.c)
        self.assertEqual(d["status"], "confirmed")
        self.assertTrue(d["target"]["confirmed"])
        fix = self.c.body_of("fixLtApprRunRegStd.action")
        self.assertEqual(fix["GRD_COUR504"][0]["sbjtCd"], "999.101")
        d = le.mysnu_lecture_eval_submit("가상", answers={"q4": "a", "q5": "b"}, default_score=5, client=self.c)
        self.assertTrue(any("확정" in p for p in d["problems"]))

    def test_closed_period(self):
        orig = self.c.call

        def closed(path, body, pgm):
            r = orig(path, body, pgm)
            if path.endswith("findLtApprRunRegStdTarSbjt.action") and r.get("GRD_COUR504"):
                r["GRD_COUR504"][0]["ltApprFlag"] = "N"
            return r

        self.c.call = closed  # type: ignore[assignment]
        d = le.mysnu_lecture_eval_submit("가상", answers={"q4": "a", "q5": "b"}, default_score=5, execute=True, client=self.c)
        self.assertEqual(d["status"], "not_allowed")
        self.assertNotIn("saveLtApprRunRegStd.action", [p.rsplit("/", 1)[1] for p, _ in self.c.calls])

    def test_past_term_body(self):
        le.mysnu_lecture_eval(year=2098, term="1", client=self.c)
        body = self.c.body_of("findLtApprRunRegStdTarSbjt.action")["SNU"]
        self.assertEqual((body["strOpenSchyy"], body["strOpenShtmFg"], body["strOpenDetaShtmFg"]), ("2098", "U000200001", "U000300001"))
        with self.assertRaises(security.InputValidationError):
            le.mysnu_lecture_eval(year=2098, client=self.c)


class TaEvalTest(unittest.TestCase):
    def test_ta_flow(self):
        c = FakeShine()
        d = le.mysnu_lecture_eval(kind="ta", client=c)
        self.assertEqual(d["targets"][0]["ta_name"], "나조교")
        s = le.mysnu_lecture_eval(kind="ta", course="가상조교", client=c)
        self.assertEqual([q["answer"] for q in s["questions"]], [None, None, None])
        self.assertNotIn(FAKE_STUNO, json.dumps(s, ensure_ascii=False))
        p = le.mysnu_lecture_eval_submit("가상조교", kind="ta", answers={"q1": 5, "q2": 4, "q3": "감사합니다"}, client=c)
        self.assertEqual(p["status"], "preview")
        r = le.mysnu_lecture_eval_submit("가상조교", kind="ta", answers={"q1": 5, "q2": 4, "q3": "감사합니다"}, execute=True, client=c)
        self.assertEqual(r["status"], "saved")
        body = c.body_of("saveLtAssistApprStd.action")
        self.assertEqual([x["ltAssistApprObjtScor"] for x in body["GRD_COUR631_1"]], ["5", "4"])
        self.assertEqual(body["GRD_COUR631_2"][0]["ltAssistApprSbjtvCtnt"], "감사합니다")
        with self.assertRaises(security.InputValidationError):
            le.mysnu_lecture_eval_submit("가상조교", kind="ta", confirm=True, client=c)


class SurveyTest(unittest.TestCase):
    def test_survey_flow(self):
        c = FakeShine()
        d = le.mysnu_surveys(client=c)
        self.assertTrue(d["surveys"][0]["open_now"])
        q = le.mysnu_surveys(survey="만족도", client=c)
        self.assertEqual([x["type"] for x in q["questions"]], ["single", "multi", "text"])
        bad = le.mysnu_survey_submit("55", answers={"2": ["1"]}, client=c)
        self.assertTrue(any("1번은 꼭" in p for p in bad["problems"]))
        ok = le.mysnu_survey_submit("55", answers={"1": "1", "2": ["1", {"choice": "2", "other": "실습"}], "3": "좋았어요"}, client=c)
        self.assertEqual(ok["status"], "preview")
        done = le.mysnu_survey_submit("55", answers={"1": "1", "2": ["1", {"choice": "2", "other": "실습"}], "3": "좋았어요"}, execute=True, client=c)
        self.assertEqual(done["status"], "submitted")
        rows = c.body_of("saveSrvyRsch.action")["MSV_COMM404"]
        self.assertEqual(
            [(r["prblNo"], r["replySectNo"], r["stateReplyCtnt"], r["etcReplyCtnt"]) for r in rows],
            [("1", "1", "", ""), ("2", "1", "", ""), ("2", "2", "", "실습"), ("3", "1", "좋았어요", "")],
        )
        self.assertTrue(all(r["rowStatus"] == "insert" and r["surveySeq"] == "55" for r in rows))
        again = le.mysnu_survey_submit("55", answers={"1": "1"}, client=c)
        self.assertTrue(any("이미 응답" in p for p in again["problems"]))


class ToolsAndCliTest(unittest.TestCase):
    READS = ("mysnu_lecture_eval", "mysnu_surveys")
    ACTS = ("mysnu_lecture_eval_submit", "mysnu_survey_submit")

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
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "mysnu_lecture_eval_submit", "arguments": {"course": "x", "execute": True}}},
                access_mode=mode,
            )
            self.assertIn("error", resp)
        public = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="public")}
        self.assertFalse(public & set(self.READS))

    def test_cli(self):
        c = FakeShine()
        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=c), redirect_stdout(out):
            rc = cli.main(["mysnu", "eval-submit", "가상", "--answer", "q4=없어요", "--answer", "6=좋았어요", "--default-score", "4"])
        self.assertEqual(rc, 0)
        self.assertIn("미리 보기", out.getvalue())
        self.assertNotIn("saveLtApprRunRegStd.action", c.names())
        out = io.StringIO()
        with mock.patch.object(mysnu, "ShineClient", return_value=c), redirect_stdout(out):
            cli.main(["mysnu", "eval", "--json"])
        self.assertEqual(json.loads(out.getvalue())["targets"][0]["title"], "가상과목")


if __name__ == "__main__":
    unittest.main()
