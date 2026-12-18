"""eTL acts: the exact request each act sends, pinned against what eTL's own screens send.

Every test runs offline with a fake client (made-up ids and names). The shapes come from eTL's
screen scripts (assignment submit form, upload script, submission comment box, discussion entry
model, quiz screen, inbox compose form) and the Canvas API they call."""

from __future__ import annotations

import io
import json
import os as _os
import sys as _sys
import unittest
import urllib.error
from contextlib import contextmanager
from unittest import mock

_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from test_etl_acts import CID, FakeCanvas, _Base  # noqa: E402

from snu_core import auth, etl, etl_acts as ea, security  # noqa: E402

FIXED_MS = "4102444800000"

ASSIGNMENT_SCREEN = '<form id="submit_assignment"><div class="submit_assignment">x</div></form>'
PLEDGE_SCREEN = (
    '<form id="submit_assignment"><input type="checkbox" class="turnitin_pledge" name="turnitin_pledge">'
    "<label>I agree</label></form>"
)


def _discussion_screen(*, can_manage_own: bool = True, moderate: bool = False, user_id: str = "1") -> str:
    tf = lambda b: "true" if b else "false"  # noqa: E731
    env = (
        '{"DISCUSSION": {"TOPIC": {"ID": "301"}, '
        f'"PERMISSIONS": {{"CAN_REPLY": true, "CAN_ATTACH": false, "CAN_MANAGE_OWN": {tf(can_manage_own)}, "MODERATE": {tf(moderate)}}}, '
        f'"CURRENT_USER": {{"id": "{user_id}", "display_name": "학생가"}}}}}}'
    )
    return f"<script>ENV = {env};</script>"


class ScreenFake(FakeCanvas):
    """FakeCanvas whose eTL screens (GET pages) can be set per test."""

    def __init__(self) -> None:
        super().__init__()
        self.pages: dict[str, tuple[int, str] | None] = {"cheating-prevention/prep": (200, "")}
        self.course_state = "available"
        self.extra_entries: list[dict] = []

    def resolve_course(self, course: str) -> dict:
        return {"course_id": CID, "name": "테스트과목", "workflow_state": self.course_state}

    def page(self, path: str):
        for k, v in self.pages.items():
            if k in path:
                return v
        return None

    def get(self, path: str):
        if path == f"api/v1/courses/{CID}":
            return {"id": CID, "workflow_state": self.course_state}
        if path.startswith("api/v1/conversations/"):
            d = super().get(path)
            d["context_code"] = f"course_{CID}"
            return d
        d = super().get(path)
        if path.split("?")[0].endswith("/discussion_topics/301/view") and self.extra_entries:
            d = {**d, "view": d["view"] + self.extra_entries}
        return d


class _ShapeBase(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.fake = ScreenFake()
        t = mock.patch.object(ea.time, "time", return_value=4102444800.0)
        t.start()
        self.addCleanup(t.stop)
        # no DNS in tests: the url checks resolve hosts
        r = mock.patch.object(security, "resolve_and_validate_public_host", return_value=None)
        r.start()
        self.addCleanup(r.stop)


# ---------------------------------------------------------------------------
# etl_submit
# ---------------------------------------------------------------------------


class SubmitShapeTest(_ShapeBase):
    def test_upload_three_steps_and_submit_fields(self):
        self.fake.pages["courses/9001/assignments/101"] = (200, ASSIGNMENT_SCREEN)
        d = ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], comment="잘 부탁해요", execute=True, client=self.fake)
        self.assertEqual(d["status"], "submitted")
        self.assertFalse(d["request_verified"])
        self.assertEqual(d["verify_note"], ea.UNVERIFIED_NOTE)
        pre, sub = self.fake.sent
        # step 1: preflight, as eTL's upload script asks it (no_redirect: finished via success_url)
        self.assertEqual(pre[0], "POST")
        self.assertEqual(pre[1], f"api/v1/courses/{CID}/assignments/101/submissions/self/files")
        self.assertEqual(
            pre[2],
            [("name", "a.pdf"), ("size", str(len(b"%PDF-1.4 fake"))), ("content_type", "application/pdf"),
             ("on_duplicate", "rename"), ("no_redirect", "true")],
        )
        # step 2+3: the bytes went to the upload address
        self.assertEqual(self.fake.uploads, [{"url": "https://upload.example.invalid/up", "name": "a.pdf", "size": 13, "ctype": "application/pdf"}])
        # submit: only what Canvas keeps for online_upload, plus the comment; no pledge box on the screen
        self.assertEqual(sub[0], "POST")
        self.assertEqual(sub[1], f"api/v1/courses/{CID}/assignments/101/submissions")
        self.assertEqual(
            sub[2],
            [("submission[submission_type]", "online_upload"), ("submission[file_ids][]", "71"), ("comment[text_comment]", "잘 부탁해요")],
        )

    def test_pledge_box_blocks_without_agreement(self):
        self.fake.pages["courses/9001/assignments/101"] = (200, PLEDGE_SCREEN)
        d = ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        self.assertTrue(any("서약" in p for p in d["problems"]))
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.fake.uploads, [])

    def test_pledge_agreed_sends_ms_timestamp(self):
        self.fake.pages["courses/9001/assignments/101"] = (200, PLEDGE_SCREEN)
        ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], agree_eula=True, execute=True, client=self.fake)
        self.assertEqual(
            self.fake.sent[-1][2],
            [("submission[submission_type]", "online_upload"), ("submission[file_ids][]", "71"),
             ("submission[eula_agreement_timestamp]", FIXED_MS)],
        )

    def test_unread_screen_falls_back_to_plagiarism_flag(self):
        # screen not read (None) and the API shows a plagiarism report: the timestamp goes with agreement
        ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], agree_eula=True, execute=True, client=self.fake)
        self.assertIn(("submission[eula_agreement_timestamp]", FIXED_MS), self.fake.sent[-1][2])

    def test_no_pledge_on_screen_sends_no_timestamp(self):
        self.fake.pages["courses/9001/assignments/101"] = (200, ASSIGNMENT_SCREEN)
        ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], agree_eula=True, execute=True, client=self.fake)
        self.assertNotIn("submission[eula_agreement_timestamp]", [k for k, _ in self.fake.sent[-1][2]])

    def test_group_assignment_comment_goes_to_group(self):
        self.fake.assignments[101]["group_category_id"] = 55
        self.fake.pages["courses/9001/assignments/101"] = (200, ASSIGNMENT_SCREEN)
        d = ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], comment="조 제출", execute=True, client=self.fake)
        self.assertTrue(any("조원" in w for w in d["warnings"]))
        self.assertEqual(self.fake.sent[-1][2][-2:], [("comment[text_comment]", "조 제출"), ("submission[group_comment]", "1")])

    def test_group_graded_individually_has_no_group_flag(self):
        self.fake.assignments[101].update(group_category_id=55, grade_group_students_individually=True)
        self.fake.pages["courses/9001/assignments/101"] = (200, ASSIGNMENT_SCREEN)
        ea.etl_submit("테스트", "101", files=[self.file("a.pdf")], comment="나만", execute=True, client=self.fake)
        self.assertNotIn(("submission[group_comment]", "1"), self.fake.sent[-1][2])

    def test_text_entry_fields(self):
        ea.etl_submit("테스트", "102", text="첫 줄\n\n둘째 <줄>", execute=True, client=self.fake)
        self.assertEqual(len(self.fake.sent), 1)
        m, p, f = self.fake.sent[0]
        self.assertEqual((m, p), ("POST", f"api/v1/courses/{CID}/assignments/102/submissions"))
        self.assertEqual(f, [("submission[submission_type]", "online_text_entry"), ("submission[body]", "<p>첫 줄</p><p>둘째 &lt;줄&gt;</p>")])

    def test_url_fields(self):
        ea.etl_submit("테스트", "102", url="https://example.com/report", execute=True, client=self.fake)
        self.assertEqual(
            self.fake.sent[0][2],
            [("submission[submission_type]", "online_url"), ("submission[url]", "https://example.com/report")],
        )


# ---------------------------------------------------------------------------
# CanvasClient._upload (S3-style storage: no_redirect + success_url)
# ---------------------------------------------------------------------------


class _Resp:
    def __init__(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Opener:
    def __init__(self, resp=None, exc=None) -> None:
        self.resp, self.exc, self.reqs = resp, exc, []

    def open(self, req, timeout=None):
        self.reqs.append(req)
        if self.exc:
            raise self.exc
        return self.resp


def _bare_client() -> ea.CanvasClient:
    c = ea.CanvasClient.__new__(ea.CanvasClient)
    c._login = mock.MagicMock()
    return c


class UploadShapeTest(unittest.TestCase):
    def setUp(self) -> None:
        r = mock.patch.object(security, "resolve_and_validate_public_host", return_value=None)
        r.start()
        self.addCleanup(r.stop)

    def _run(self, resp, params):
        op = _Opener(resp)
        got = []
        with mock.patch.object(ea.urllib.request, "build_opener", return_value=op), \
                mock.patch.object(etl, "_myetl_get_json", side_effect=lambda u: got.append(u) or {"id": 4242, "upload_status": "success"}):
            out = _bare_client()._upload("https://store.example.com/bucket", params, "file", "a.pdf", b"PDFDATA", "application/pdf")
        return out, op, got

    def test_success_url_is_fetched_after_201(self):
        params = {"key": "k/a.pdf", "acl": "private", "Policy": "p", "success_action_status": "201",
                  "success_url": "https://myetl.snu.ac.kr/api/v1/files/1/create_success?uuid=u"}
        out, op, got = self._run(_Resp(201, b"<PostResponse/>"), params)
        self.assertEqual(out["id"], 4242)
        self.assertEqual(got, ["https://myetl.snu.ac.kr/api/v1/files/1/create_success?uuid=u"])
        req = op.reqs[0]
        self.assertEqual(req.get_method(), "POST")
        body = req.data.decode("utf-8", "replace")
        for k in params:
            self.assertIn(f'name="{k}"', body)
        self.assertIn('name="file"; filename="a.pdf"', body)
        self.assertLess(body.index('name="success_url"'), body.index('name="file"'))  # file last, as S3 wants
        self.assertFalse(any(h.lower() in ("cookie", "authorization", "x-csrf-token") for h, _ in req.header_items()))

    def test_storage_refusal_stops_before_success_url(self):
        params = {"key": "k", "success_url": "https://myetl.snu.ac.kr/api/v1/files/1/create_success?uuid=u"}
        err = urllib.error.HTTPError("https://store.example.com/bucket", 403, "Forbidden", {}, io.BytesIO(b"<Error/>"))
        with mock.patch.object(ea.urllib.request, "build_opener", return_value=_Opener(exc=err)), \
                mock.patch.object(etl, "_myetl_get_json") as g:
            with self.assertRaises(ea.CanvasActError):
                _bare_client()._upload("https://store.example.com/bucket", params, "file", "a.pdf", b"x", "application/pdf")
        g.assert_not_called()

    def test_non_2xx_without_error_stops_before_success_url(self):
        params = {"key": "k", "success_url": "https://myetl.snu.ac.kr/api/v1/files/1/create_success?uuid=u"}
        with mock.patch.object(ea.urllib.request, "build_opener", return_value=_Opener(_Resp(303, b"", {"Location": "https://x.example.com/"}))), \
                mock.patch.object(etl, "_myetl_get_json") as g:
            with self.assertRaises(RuntimeError):
                _bare_client()._upload("https://store.example.com/bucket", params, "file", "a.pdf", b"x", "application/pdf")
        g.assert_not_called()

    def test_success_url_off_myetl_is_refused(self):
        params = {"success_url": "https://evil.example.com/steal"}
        with self.assertRaises(security.SecurityPolicyError):
            self._run(_Resp(201, b""), params)

    def test_location_redirect_still_supported(self):
        resp = _Resp(201, json.dumps({"location": "https://myetl.snu.ac.kr/api/v1/files/9/create_success"}).encode())
        out, _op, got = self._run(resp, {"key": "k"})
        self.assertEqual(out["id"], 4242)
        self.assertEqual(got, ["https://myetl.snu.ac.kr/api/v1/files/9/create_success"])


# ---------------------------------------------------------------------------
# etl_submission_comment
# ---------------------------------------------------------------------------


class CommentShapeTest(_ShapeBase):
    def test_comment_put_fields(self):
        d = ea.etl_submission_comment("테스트", "101", "확인 부탁드려요", execute=True, client=self.fake)
        self.assertEqual(d["status"], "done")
        self.assertFalse(d["request_verified"])
        self.assertEqual(
            self.fake.sent,
            [("PUT", f"api/v1/courses/{CID}/assignments/101/submissions/self", [("comment[text_comment]", "확인 부탁드려요")])],
        )

    def test_group_comment_flag(self):
        self.fake.assignments[101]["group_category_id"] = 55
        ea.etl_submission_comment("테스트", "101", "조 댓글", execute=True, client=self.fake)
        self.assertEqual(self.fake.sent[0][2], [("comment[text_comment]", "조 댓글"), ("comment[group_comment]", "1")])

    def test_preview_sends_nothing(self):
        d = ea.etl_submission_comment("테스트", "101", "미리", client=self.fake)
        self.assertEqual(d["status"], "preview")
        self.assertEqual(self.fake.sent, [])


# ---------------------------------------------------------------------------
# etl_discussion_post
# ---------------------------------------------------------------------------


class DiscussionShapeTest(_ShapeBase):
    BASE = f"api/v1/courses/{CID}/discussion_topics/301/entries"

    def setUp(self) -> None:
        super().setUp()
        self.fake.pages["courses/9001/discussion_topics/301"] = (200, _discussion_screen())

    def test_post(self):
        d = ea.etl_discussion_post("테스트", "301", "새 글", execute=True, client=self.fake)
        self.assertEqual(d["status"], "done")
        self.assertEqual(d["new_entry_id"], 99)
        self.assertFalse(d["request_verified"])
        self.assertEqual(self.fake.sent, [("POST", self.BASE, [("message", "<p>새 글</p>")])])

    def test_reply(self):
        ea.etl_discussion_post("테스트", "301", "답", action="reply", entry_id=11, execute=True, client=self.fake)
        self.assertEqual(self.fake.sent, [("POST", f"{self.BASE}/11/replies", [("message", "<p>답</p>")])])

    def test_edit_own(self):
        ea.etl_discussion_post("테스트", "301", "고침", action="edit", entry_id=12, execute=True, client=self.fake)
        self.assertEqual(self.fake.sent, [("PUT", f"{self.BASE}/12", [("message", "<p>고침</p>")])])

    def test_delete_own(self):
        ea.etl_discussion_post("테스트", "301", action="delete", entry_id=11, execute=True, client=self.fake)
        self.assertEqual(self.fake.sent, [("DELETE", f"{self.BASE}/11", None)])

    def test_edit_blocked_without_manage_own(self):
        self.fake.pages["courses/9001/discussion_topics/301"] = (200, _discussion_screen(can_manage_own=False))
        d = ea.etl_discussion_post("테스트", "301", "고침", action="edit", entry_id=11, execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        self.assertEqual(self.fake.sent, [])

    def test_delete_blocked_on_others_entry(self):
        self.fake.pages["courses/9001/discussion_topics/301"] = (200, _discussion_screen(user_id="2"))
        d = ea.etl_discussion_post("테스트", "301", action="delete", entry_id=11, execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        self.assertTrue(any("내가 쓴 글만" in p for p in d["problems"]))
        self.assertEqual(self.fake.sent, [])

    def test_moderator_may_edit_others(self):
        self.fake.pages["courses/9001/discussion_topics/301"] = (200, _discussion_screen(user_id="2", moderate=True, can_manage_own=False))
        ea.etl_discussion_post("테스트", "301", "정리", action="edit", entry_id=11, execute=True, client=self.fake)
        self.assertEqual(self.fake.sent[0][:2], ("PUT", f"{self.BASE}/11"))

    def test_missing_and_deleted_entries(self):
        d = ea.etl_discussion_post("테스트", "301", "답", action="reply", entry_id=404, execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        self.fake.extra_entries = [{"id": 13, "user_id": 1, "deleted": True}]
        d = ea.etl_discussion_post("테스트", "301", "답", action="reply", entry_id=13, execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        self.assertEqual(self.fake.sent, [])


# ---------------------------------------------------------------------------
# etl_quiz_act
# ---------------------------------------------------------------------------


class QuizShapeTest(_ShapeBase):
    def test_start_answer_submit(self):
        d = ea.etl_quiz_act("테스트", "501", action="start", execute=True, client=self.fake)
        self.assertEqual(d["status"], "started")
        self.assertFalse(d["request_verified"])
        self.assertEqual(self.fake.sent[-1], ("POST", f"api/v1/courses/{CID}/quizzes/501/submissions", []))
        ea.etl_quiz_act("테스트", "501", action="answer", answers={"1": 11}, execute=True, client=self.fake)
        self.assertEqual(
            self.fake.sent[-1],
            ("POST", "api/v1/quiz_submissions/900/questions",
             {"attempt": 1, "validation_token": "vt", "quiz_questions": [{"id": 1, "answer": 11}]}),
        )
        ea.etl_quiz_act("테스트", "501", action="submit", execute=True, client=self.fake)
        self.assertEqual(
            self.fake.sent[-1],
            ("POST", f"api/v1/courses/{CID}/quizzes/501/submissions/900/complete", [("attempt", "1"), ("validation_token", "vt")]),
        )

    def test_access_code_goes_with_every_step(self):
        self.fake.quizzes[0]["has_access_code"] = True
        ea.etl_quiz_act("테스트", "501", action="start", access_code="abc", execute=True, client=self.fake)
        self.assertEqual(self.fake.sent[-1][2], [("access_code", "abc")])
        ea.etl_quiz_act("테스트", "501", action="answer", answers=[{"question_id": 1, "answer": "x"}], access_code="abc", execute=True, client=self.fake)
        self.assertEqual(self.fake.sent[-1][2]["access_code"], "abc")
        ea.etl_quiz_act("테스트", "501", action="submit", access_code="abc", execute=True, client=self.fake)
        self.assertEqual(self.fake.sent[-1][2], [("attempt", "1"), ("validation_token", "vt"), ("access_code", "abc")])

    def _blocked(self, **kw):
        d = ea.etl_quiz_act("테스트", "501", action="start", execute=True, client=self.fake, **kw)
        self.assertEqual(d["status"], "not_allowed")
        self.assertEqual(self.fake.sent, [])
        return d

    def test_one_question_at_a_time_blocked(self):
        self.fake.quizzes[0]["one_question_at_a_time"] = True
        self._blocked()

    def test_lockdown_browser_blocked(self):
        self.fake.quizzes[0]["require_lockdown_browser"] = True
        self._blocked()

    def test_proctoring_screen_blocks(self):
        self.fake.pages["cheating-prevention/prep"] = (200, "<div class='cheating-prevention'>AI 감독</div>")
        d = self._blocked()
        self.assertTrue(any("감독" in p for p in d["problems"]))

    def test_unread_proctoring_screen_blocks(self):
        self.fake.pages["cheating-prevention/prep"] = None
        self._blocked()

    def test_proctoring_fragment_error_means_none(self):
        self.fake.pages["cheating-prevention/prep"] = (404, "not found")
        d = ea.etl_quiz_act("테스트", "501", action="start", execute=True, client=self.fake)
        self.assertEqual(d["status"], "started")

    def test_attempts_used_up(self):
        self.fake.quiz_subs.append({"id": 800, "attempt": 1, "workflow_state": "complete"})
        d = self._blocked()
        self.assertTrue(any("횟수" in p for p in d["problems"]))


# ---------------------------------------------------------------------------
# etl_message
# ---------------------------------------------------------------------------


class MessageShapeTest(_ShapeBase):
    def test_new_message_is_screen_individual_message(self):
        d = ea.etl_message(body="질문 있습니다", course="테스트", to=["teachers", "가교수"], subject="질문", execute=True, client=self.fake)
        self.assertEqual(d["status"], "sent")
        self.assertFalse(d["request_verified"])
        self.assertEqual(
            self.fake.sent,
            [("POST", "api/v1/conversations", [
                ("recipients[]", f"course_{CID}_teachers"), ("recipients[]", "4"),
                ("subject", "질문"), ("body", "질문 있습니다"), ("context_code", f"course_{CID}"),
                ("group_conversation", "true"), ("bulk_message", "1"), ("user_note", "0"),
            ])],
        )

    def test_reply_is_add_message_body_only(self):
        d = ea.etl_message(body="감사합니다", conversation=77, execute=True, client=self.fake)
        self.assertEqual(d["status"], "sent")
        self.assertEqual(self.fake.sent, [("POST", "api/v1/conversations/77/add_message", [("body", "감사합니다")])])

    def test_concluded_course_blocked(self):
        self.fake.course_state = "completed"
        d = ea.etl_message(body="x", course="테스트", to=["teachers"], subject="s", execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        d = ea.etl_message(body="x", conversation=77, execute=True, client=self.fake)
        self.assertEqual(d["status"], "not_allowed")
        self.assertEqual(self.fake.sent, [])


# ---------------------------------------------------------------------------
# CanvasClient._send: auth style and 401 kinds
# ---------------------------------------------------------------------------


def _http(code: int, body: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://myetl.snu.ac.kr/api/v1/x", code, "x", {}, io.BytesIO(body.encode()))


PERM_401 = '{"status":"unauthorized","errors":[{"message":"user not authorized to perform that action"}]}'
AUTH_401 = '{"errors":[{"message":"user authorization required"}],"status":"unauthenticated"}'


class SendAuthTest(unittest.TestCase):
    def setUp(self) -> None:
        r = mock.patch.object(security, "resolve_and_validate_public_host", return_value=None)
        r.start()
        self.addCleanup(r.stop)

    @contextmanager
    def _cookie(self, op):
        with mock.patch.object(auth, "get_configured_etl_token", return_value=("", "")), \
                mock.patch.object(auth, "etl_credential_id", return_value=""), \
                mock.patch.object(auth, "etl_cookie_opener", return_value=(op, "fp")), \
                mock.patch.object(ea, "_csrf_from_opener", return_value="csrf-fake"), \
                mock.patch.object(auth, "refresh_etl_session") as refresh:
            yield refresh

    def test_cookie_mode_headers_and_form_body(self):
        resp = _Resp(200, b'{"id": 1}', {"Content-Type": "application/json"})
        resp.geturl = lambda: "https://myetl.snu.ac.kr/api/v1/x"
        op = _Opener(resp)
        with self._cookie(op):
            out = _bare_client()._send("POST", "api/v1/x", fields=[("a[]", "1"), ("b", "가")])
        self.assertEqual(out, {"id": 1})
        req = op.reqs[0]
        h = {k.lower(): v for k, v in req.header_items()}
        self.assertEqual(h["x-csrf-token"], "csrf-fake")
        self.assertEqual(h["x-requested-with"], "XMLHttpRequest")
        self.assertEqual(h["content-type"], "application/x-www-form-urlencoded")
        self.assertNotIn("authorization", h)
        self.assertEqual(req.data, b"a%5B%5D=1&b=%EA%B0%80")

    def test_cookie_permission_401_is_not_a_lost_login(self):
        op = _Opener(exc=_http(401, PERM_401))
        with self._cookie(op) as refresh:
            with self.assertRaises(ea.CanvasActError) as cm:
                _bare_client()._send("POST", "api/v1/x", fields=[])
        self.assertIn("권한", str(cm.exception))
        refresh.assert_not_called()
        self.assertEqual(len(op.reqs), 1)

    def test_cookie_unauthenticated_401_refreshes_once(self):
        op = _Opener(exc=_http(401, AUTH_401))
        with self._cookie(op) as refresh:
            with self.assertRaises(Exception) as cm:
                _bare_client()._send("POST", "api/v1/x", fields=[])
        self.assertNotIsInstance(cm.exception, ea.CanvasActError)
        refresh.assert_called_once()

    def test_token_permission_401_vs_bad_token(self):
        for body, exc in ((PERM_401, ea.CanvasActError), (AUTH_401, auth.AuthRequiredError)):
            with mock.patch.object(auth, "get_configured_etl_token", return_value=("tok-fake", "env")), \
                    mock.patch.object(auth, "etl_credential_id", return_value="id"), \
                    mock.patch.object(etl._SAFE_OPENER, "open", side_effect=_http(401, body)):
                with self.assertRaises(exc):
                    _bare_client()._send("PUT", "api/v1/x", json_body={"a": 1})


if __name__ == "__main__":
    unittest.main()
