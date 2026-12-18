"""eTL acts: assignment detail, submit, comments, discussions, quizzes, inbox (offline, made-up values)."""

from __future__ import annotations

import base64
import datetime as dt
import io
import json
import os
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402
from snu_core import cli, etl_acts as ea, mcp_server, registry, security  # noqa: E402

NOW = dt.datetime(2099, 3, 10, 12, 0, tzinfo=ea.etl.KST)
CID = 9001


def _http404(url: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b"{}"))


class FakeCanvas:
    """Answers the Canvas API paths that `etl_acts` uses, records every write."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str, Any]] = []  # type: ignore[name-defined]
        self.uploads: list[dict] = []
        self.assignments = {
            101: {
                "id": 101, "name": "1주차 보고서", "due_at": "2099-03-12T14:59:00Z", "lock_at": "2099-03-13T14:59:00Z",
                "submission_types": ["online_upload"], "allowed_extensions": ["pdf", "docx"], "allowed_attempts": 2,
                "points_possible": 10, "description": "<p>보고서를 내세요</p>", "html_url": "https://myetl.snu.ac.kr/courses/9001/assignments/101",
                "submission": {"attempt": 1, "submitted_at": "2099-03-09T01:00:00Z", "workflow_state": "submitted",
                               "turnitin_data": {"attachment_7": {"similarity_score": 3, "status": "scored"}}},
            },
            102: {
                "id": 102, "name": "독후감 (텍스트)", "due_at": "2099-03-01T14:59:00Z",
                "submission_types": ["online_text_entry", "online_url"], "allowed_attempts": -1,
                "submission": {"workflow_state": "unsubmitted"},
            },
            103: {
                "id": 103, "name": "지난 과제", "lock_at": "2099-01-01T00:00:00Z", "locked_for_user": True,
                "lock_explanation": "이 과제는 잠겨 있습니다.", "submission_types": ["online_upload"], "submission": {},
            },
            104: {"id": 104, "name": "1주차 보고서 수정본", "submission_types": ["online_upload"], "allowed_attempts": 1,
                  "submission": {"attempt": 1, "submitted_at": "2099-03-01T00:00:00Z"}},
        }
        self.topics = [
            {"id": 301, "title": "자유 토론", "permissions": {"reply": True}, "discussion_subentry_count": 2,
             "author": {"display_name": "교수가"}, "discussion_type": "threaded"},
            {"id": 302, "title": "잠긴 토론", "permissions": {"reply": True}, "locked_for_user": True, "lock_explanation": "잠겼습니다"},
        ]
        self.quiz_subs: list[dict] = []
        self.quizzes = [{"id": 501, "title": "중간 퀴즈", "time_limit": 20, "allowed_attempts": 1, "question_count": 2}]

    # -- course
    def resolve_course(self, course: str) -> dict:
        return {"course_id": CID, "name": "테스트과목"}

    # -- reads
    def get(self, path: str):
        if "/assignments/" in path and "/submissions/self" in path:
            return {"submission_history": [{"attempt": 1, "submitted_at": "2099-03-09T01:00:00Z"}],
                    "submission_comments": [{"id": 1, "author_name": "조교가", "created_at": "2099-03-09T02:00:00Z", "comment": "확인했어요"}]}
        if "/assignments/" in path:
            aid = int(path.split("/assignments/")[1].split("?")[0])
            if aid in self.assignments:
                return self.assignments[aid]
            raise _http404(path)
        if path.split("?")[0].endswith("/discussion_topics/301/view"):
            return {"participants": [{"id": 1, "display_name": "학생가"}],
                    "view": [{"id": 11, "user_id": 1, "message": "<p>첫 글</p>", "created_at": "2099-03-01T00:00:00Z",
                              "replies": [{"id": 12, "user_id": 1, "message": "답글", "created_at": "2099-03-01T01:00:00Z"}]}]}
        if "/discussion_topics/" in path:
            tid = int(path.rsplit("/", 1)[1])
            for t in self.topics:
                if t["id"] == tid:
                    return t
            raise _http404(path)
        if path.endswith("/quizzes/501/submissions"):
            return {"quiz_submissions": self.quiz_subs}
        if "quiz_submissions/" in path and path.endswith("/questions"):
            return {"quiz_submission_questions": [
                {"id": 1, "position": 1, "question_type": "multiple_choice_question", "question_text": "<p>1+1?</p>",
                 "answers": [{"id": 11, "text": "2"}, {"id": 12, "text": "3"}]},
            ]}
        if path.startswith("api/v1/conversations/"):
            return {"id": 77, "subject": "질문", "participants": [{"id": 1, "name": "학생가"}],
                    "messages": [{"author_id": 1, "body": "안녕하세요", "created_at": "2099-03-01T00:00:00Z"}]}
        raise _http404(path)

    def list(self, path: str, *, max_items: int = 100):
        if "/assignments?" in path:
            return list(self.assignments.values())
        if "/discussion_topics?" in path:
            return self.topics
        if "/quizzes?" in path:
            return self.quizzes
        if path.startswith("api/v1/conversations?"):
            return [{"id": 77, "subject": "질문", "context_name": "테스트과목", "participants": [{"name": "학생가"}],
                     "last_message": "안녕하세요", "workflow_state": "unread"}]
        if path.startswith("api/v1/search/recipients"):
            return [{"id": "4", "name": "가교수"}, {"id": "5", "name": "가교수님조교"}]
        return []

    # -- writes
    def send(self, method: str, path: str, *, fields=None, json_body=None):
        self.sent.append((method, path, fields if fields is not None else json_body))
        if path.endswith("/submissions/self/files"):
            return {"upload_url": "https://upload.example.invalid/up", "upload_params": {"key": "k"}, "file_param": "file"}
        if path.endswith("/submissions"):
            if "/quizzes/" in path:
                sub = {"id": 900, "attempt": 1, "workflow_state": "untaken", "validation_token": "vt"}
                self.quiz_subs.append(sub)
                return {"quiz_submissions": [sub]}
            return {"attempt": 2, "submitted_at": "2099-03-10T03:00:00Z", "workflow_state": "submitted", "attachments": [{"id": 70, "display_name": "a.pdf"}]}
        if path.endswith("/complete"):
            return {"quiz_submissions": [{"id": 900, "attempt": 1, "workflow_state": "complete", "score": 1}]}
        if path.endswith("/entries") or path.endswith("/replies"):
            return {"id": 99}
        if path == "api/v1/conversations":
            return [{"id": 88}]
        return {}

    def page(self, path: str):
        # eTL's screens: the quiz proctoring fragment is empty (no proctoring); others unread
        if "cheating-prevention/prep" in path:
            return 200, ""
        return None

    def upload(self, url, params, file_param, filename, data, ctype):
        self.uploads.append({"url": url, "name": filename, "size": len(data), "ctype": ctype})
        return {"id": 70 + len(self.uploads)}


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        p = mock.patch.object(ea, "_now", return_value=NOW)
        p.start()
        self.addCleanup(p.stop)
        self.fake = FakeCanvas()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        e = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self.tmp.name})
        e.start()
        self.addCleanup(e.stop)

    def file(self, name: str, data: bytes = b"%PDF-1.4 fake") -> str:
        fp = Path(self.tmp.name) / name
        fp.write_bytes(data)
        return str(fp)

    def writes(self) -> list:
        return [s for s in self.fake.sent]


class AssignmentTest(_Base):
    def test_detail(self):
        d = ea.etl_assignment("테스트", "101", client=self.fake)
        a = d["assignment"]
        self.assertEqual(a["submission_type_labels"], ["파일 업로드"])
        self.assertEqual(a["allowed_extensions"], ["pdf", "docx"])
        self.assertEqual(a["attempts_used"], 1)
        self.assertEqual(a["attempts_left"], 1)
        self.assertTrue(a["plagiarism_check"])
        self.assertTrue(d["can_submit_now"])
        self.assertEqual(d["comments"][0]["text"], "확인했어요")
        self.assertEqual(d["my_submission"]["plagiarism_reports"][0]["similarity"], 3)

    def test_ambiguous_name(self):
        with self.assertRaises(security.InputValidationError) as cm:
            ea.etl_assignment("테스트", "1주차", client=self.fake)
        self.assertIn("여러 개", str(cm.exception))


class SubmitTest(_Base):
    def test_preview_sends_nothing(self):
        d = ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], client=self.fake)
        self.assertEqual(d["status"], "preview")
        self.assertFalse(d["executed"])
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.fake.uploads, [])
        self.assertTrue(any("새 시도" in w for w in d["warnings"]))
        self.assertTrue(any("표절" in w for w in d["warnings"]))

    def test_execute_uploads_then_submits(self):
        d = ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], comment="잘 부탁해요", agree_eula=True, execute=True, client=self.fake)
        self.assertEqual(d["status"], "submitted")
        self.assertEqual(self.fake.uploads[0]["name"], "a.pdf")
        method, path, fields = self.fake.sent[-1]
        self.assertEqual((method, path), ("POST", f"api/v1/courses/{CID}/assignments/101/submissions"))
        fd = dict(fields)
        self.assertEqual(fd["submission[submission_type]"], "online_upload")
        self.assertEqual(fd["submission[file_ids][]"], "71")
        self.assertEqual(fd["comment[text_comment]"], "잘 부탁해요")
        self.assertIn("submission[eula_agreement_timestamp]", fd)

    def test_wrong_extension_blocked(self):
        d = ea.etl_submit("테스트", "101", files=[self.file("a.hwp")], execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        self.assertEqual(self.fake.sent, [])

    def test_wrong_type_and_locked_and_no_attempts(self):
        d = ea.etl_submit("테스트", "101", text="본문", client=self.fake)
        self.assertTrue(any("방식만 받아" in p for p in d["problems"]))
        d = ea.etl_submit("테스트", "103", files=[self.file("a.pdf")], execute=True, client=self.fake)
        self.assertTrue(any("잠겨" in p for p in d["problems"]))
        d = ea.etl_submit("테스트", "104", files=[self.file("a.pdf")], execute=True, client=self.fake)
        self.assertTrue(any("횟수" in p for p in d["problems"]))
        self.assertEqual(self.fake.sent, [])

    def test_text_entry_late(self):
        d = ea.etl_submit("테스트", "102", text="첫 문단\n\n둘째 <문단>", execute=True, client=self.fake)
        self.assertTrue(any("늦은 제출" in w for w in d["warnings"]))
        fd = dict(self.fake.sent[-1][2])
        self.assertEqual(fd["submission[submission_type]"], "online_text_entry")
        self.assertEqual(fd["submission[body]"], "<p>첫 문단</p><p>둘째 &lt;문단&gt;</p>")

    def test_one_kind_only(self):
        with self.assertRaises(security.InputValidationError):
            ea.etl_submit("테스트", "102", text="a", url="https://example.com", client=self.fake)
        with self.assertRaises(security.InputValidationError):
            ea.etl_submit("테스트", "102", client=self.fake)

    def test_remote_files_only_from_data_dir(self):
        outside = tempfile.NamedTemporaryFile(suffix=".pdf", delete=False)
        outside.write(b"x")
        outside.close()
        self.addCleanup(os.unlink, outside.name)
        with self.assertRaises(security.SecurityPolicyError):
            ea.etl_submit("테스트", "101", files=[outside.name], allow_arbitrary_local=False, client=self.fake)
        up = ea.uploads_dir() / "r.pdf"
        up.write_bytes(b"%PDF")
        d = ea.etl_submit("테스트", "101", files=["uploads/r.pdf"], allow_arbitrary_local=False, client=self.fake)
        self.assertEqual(d["files"][0]["name"], "r.pdf")
        with self.assertRaises(security.SecurityPolicyError):
            ea.etl_submit("테스트", "101", files=["uploads/../../x.pdf"], allow_arbitrary_local=False, client=self.fake)
        b64 = base64.b64encode(b"%PDF inline").decode()
        d = ea.etl_submit("테스트", "101", files=[{"name": "../in.pdf", "content_base64": b64}], allow_arbitrary_local=False, client=self.fake)
        self.assertEqual(d["files"][0]["name"], "in.pdf")

    def test_comment(self):
        d = ea.etl_submission_comment("테스트", "101", "늦어서 죄송합니다", client=self.fake)
        self.assertEqual(d["status"], "preview")
        self.assertEqual(self.fake.sent, [])
        ea.etl_submission_comment("테스트", "101", "늦어서 죄송합니다", execute=True, client=self.fake)
        self.assertEqual(self.fake.sent[-1][0], "PUT")
        self.assertEqual(dict(self.fake.sent[-1][2])["comment[text_comment]"], "늦어서 죄송합니다")


class DiscussionTest(_Base):
    def test_list_and_view(self):
        d = ea.etl_discussions("테스트", client=self.fake)
        self.assertEqual(d["count"], 2)
        self.assertTrue(d["topics"][0]["can_reply"])
        self.assertFalse(d["topics"][1]["can_reply"])
        v = ea.etl_discussions("테스트", topic="301", client=self.fake)
        self.assertEqual(v["entries"][0]["text"], "첫 글")
        self.assertEqual(v["entries"][0]["replies"][0]["entry_id"], 12)

    def test_post_reply_edit_delete(self):
        d = ea.etl_discussion_post("테스트", "자유", "의견입니다", client=self.fake)
        self.assertEqual(d["status"], "preview")
        self.assertEqual(self.fake.sent, [])
        ea.etl_discussion_post("테스트", "301", "의견입니다", execute=True, client=self.fake)
        ea.etl_discussion_post("테스트", "301", "동의해요", action="reply", entry_id=11, execute=True, client=self.fake)
        ea.etl_discussion_post("테스트", "301", "고침", action="edit", entry_id=11, execute=True, client=self.fake)
        ea.etl_discussion_post("테스트", "301", action="delete", entry_id=11, execute=True, client=self.fake)
        calls = [(m, p) for m, p, _ in self.fake.sent]
        base = f"api/v1/courses/{CID}/discussion_topics/301/entries"
        self.assertEqual(calls, [("POST", base), ("POST", base + "/11/replies"), ("PUT", base + "/11"), ("DELETE", base + "/11")])

    def test_locked_and_missing_entry(self):
        d = ea.etl_discussion_post("테스트", "302", "글", execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        with self.assertRaises(security.InputValidationError):
            ea.etl_discussion_post("테스트", "301", "글", action="reply", client=self.fake)
        self.assertEqual(self.fake.sent, [])


class QuizTest(_Base):
    def test_flow(self):
        d = ea.etl_quiz_act("테스트", "중간", action="start", client=self.fake)
        self.assertEqual(d["status"], "preview")
        self.assertIn("20분", d["message"])
        self.assertEqual(self.fake.sent, [])
        d = ea.etl_quiz_act("테스트", "중간", action="questions", client=self.fake)
        self.assertEqual(d["status"], "not_started")
        ea.etl_quiz_act("테스트", "중간", action="start", execute=True, client=self.fake)
        q = ea.etl_quiz_act("테스트", "중간", action="questions", client=self.fake)
        self.assertEqual(q["questions"][0]["choices"][0]["answer_id"], 11)
        p = ea.etl_quiz_act("테스트", "중간", action="answer", answers={"1": 11}, client=self.fake)
        self.assertEqual(p["status"], "preview")
        ea.etl_quiz_act("테스트", "중간", action="answer", answers={"1": 11}, execute=True, client=self.fake)
        body = self.fake.sent[-1][2]
        self.assertEqual(body["quiz_questions"], [{"id": 1, "answer": 11}])
        self.assertEqual(body["validation_token"], "vt")
        f = ea.etl_quiz_act("테스트", "중간", action="submit", execute=True, client=self.fake)
        self.assertEqual(f["status"], "submitted")
        self.assertTrue(self.fake.sent[-1][1].endswith("/complete"))

    def test_quiz_menu_off(self):
        self.fake.quizzes = []
        orig = self.fake.list

        def no_quiz(path, max_items=100):
            if "/quizzes?" in path:
                raise _http404(path)
            return orig(path, max_items=max_items)

        self.fake.list = no_quiz  # type: ignore[assignment]
        d = ea.etl_quizzes("테스트", client=self.fake)
        self.assertEqual(d["count"], 0)
        self.assertIn("퀴즈", d["message"])

    def test_bad_answers(self):
        self.fake.quiz_subs.append({"id": 900, "attempt": 1, "workflow_state": "untaken", "validation_token": "vt"})
        for bad in ([], {"x": 1}, [{"question_id": 1, "answer": True}]):
            with self.assertRaises(security.InputValidationError):
                ea.etl_quiz_act("테스트", "중간", action="answer", answers=bad, client=self.fake)


class InboxTest(_Base):
    def test_inbox_and_message(self):
        d = ea.etl_inbox(client=self.fake)
        self.assertTrue(d["conversations"][0]["unread"])
        c = ea.etl_inbox(conversation=77, client=self.fake)
        self.assertEqual(c["messages"][0]["text"], "안녕하세요")
        p = ea.etl_message(body="질문이 있습니다", course="테스트", to=["teachers", "가교수"], subject="질문", client=self.fake)
        self.assertEqual(p["status"], "preview")
        self.assertEqual(p["to"], ["이 과목 교수자 전체", "가교수"])
        self.assertEqual(self.fake.sent, [])
        ea.etl_message(body="질문이 있습니다", course="테스트", to=["tas"], subject="질문", execute=True, client=self.fake)
        fd = self.fake.sent[-1][2]
        self.assertIn(("recipients[]", f"course_{CID}_tas"), fd)
        self.assertIn(("group_conversation", "true"), fd)
        self.assertIn(("bulk_message", "1"), fd)
        ea.etl_message(body="감사합니다", conversation=77, execute=True, client=self.fake)
        self.assertEqual(self.fake.sent[-1][1], "api/v1/conversations/77/add_message")

    def test_needs_subject(self):
        d = ea.etl_message(body="b", course="테스트", to=["teachers"], client=self.fake)
        self.assertEqual(d["status"], "not_ready")


class TransportTest(unittest.TestCase):
    def test_upload_refuses_non_https(self):
        with _sso_fakes.public_dns(), self.assertRaises((security.SecurityPolicyError, security.InputValidationError, ValueError)):
            ea.CanvasClient().upload("http://upload.example.invalid/x", {}, "file", "a.pdf", b"x", "application/pdf")

    def test_text_to_html(self):
        self.assertEqual(ea._text_to_html("a\nb"), "<p>a<br>b</p>")
        self.assertEqual(ea._text_to_html("<p>x</p>"), "<p>x</p>")


class ToolsAndCliTest(_Base):
    READS = ("etl_assignment", "etl_discussions", "etl_quizzes", "etl_inbox")
    ACTS = ("etl_submit", "etl_submission_comment", "etl_discussion_post", "etl_quiz_act", "etl_message")

    def test_access_tiers(self):
        for name in self.READS:
            self.assertEqual(registry.TOOL_MAP[name].access_tier, "personal-read")
            self.assertTrue(registry.TOOL_MAP[name].read_only)
        for name in self.ACTS:
            self.assertEqual(registry.TOOL_MAP[name].access_tier, "full")
            self.assertFalse(registry.TOOL_MAP[name].read_only)
        public = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="public")}
        self.assertFalse(public & set(self.READS + self.ACTS))
        read = {t["name"] for t in mcp_server.build_mcp_tool_list(access_mode="personal-read")}
        self.assertTrue(set(self.READS) <= read)
        self.assertFalse(read & set(self.ACTS))

    def test_acts_blocked_outside_full(self):
        for mode in ("public", "personal-read"):
            for i, name in enumerate(self.ACTS):
                resp = mcp_server.handle_jsonrpc_message(
                    {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                     "params": {"name": name, "arguments": {"course": "x", "assignment": "y", "body": "b", "text": "t", "topic": "t", "quiz": "q", "action": "start"}}},
                    access_mode=mode,
                )
                self.assertIn("error", resp, name)

    def test_mcp_submit_preview_uses_data_dir_rule(self):
        with mock.patch.object(ea, "CanvasClient", return_value=self.fake):
            resp = mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "etl_submit", "arguments": {"course": "테스트", "assignment": "101", "files": [self.file("a.pdf")]}}},
                access_mode="full",
            )
        text = json.dumps(resp, ensure_ascii=False)
        self.assertIn("downloads/", text)  # outside the data folders: refused for remote callers
        self.assertEqual(self.fake.sent, [])

    def test_cli_preview(self):
        out = io.StringIO()
        with mock.patch.object(ea, "CanvasClient", return_value=self.fake), redirect_stdout(out):
            rc = cli.main(["etl", "submit", "테스트", "101", "--file", self.file("a.pdf")])
        self.assertEqual(rc, 0)
        self.assertIn("미리 보기", out.getvalue())
        self.assertEqual(self.fake.sent, [])
        out = io.StringIO()
        with mock.patch.object(ea, "CanvasClient", return_value=self.fake), redirect_stdout(out):
            rc = cli.main(["etl", "discussions", "테스트", "301", "--json"])
        self.assertEqual(json.loads(out.getvalue())["entries"][0]["entry_id"], 11)


if __name__ == "__main__":
    unittest.main()
