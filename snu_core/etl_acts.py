"""
SNU eTL (`myetl.snu.ac.kr`, Canvas LMS) acts (`snu_core.etl_acts`).

- `etl_assignment`: one assignment in full (how it can be submitted, allowed file types, attempts left,
  lock and due state, plagiarism check, the student's own submission history and comments).
- `etl_submit`: submit or resubmit an assignment (file upload, text entry or website URL), with an
  optional comment. Canvas has no student "delete submission", so a submission is changed by resubmitting.
- `etl_submission_comment`: add a comment to one's own submission (e.g. a note to the grader).
- `etl_discussions` / `etl_discussion_post`: read discussion boards and post, reply, edit or delete
  one's own entries.
- `etl_quizzes` / `etl_quiz_act`: Canvas quizzes (classic): list, start an attempt, read questions,
  save answers, hand in.
- `etl_inbox` / `etl_message`: read the eTL inbox and send a message (to the course's instructors, TAs or a
  named course member), or reply in a conversation.

Reads are `access_tier="personal-read"`. Every act is `access_tier="full"` and is a preview unless
`execute=True`; the preview runs every check the site would run that can be checked without sending.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import html as html_lib
import json
import mimetypes
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from . import auth, clock, etl, paths, security, sso

MYETL_HOST = etl.MYETL_HOST
MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_INLINE_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_FILES = 10
MAX_TEXT_CHARS = 200_000
_ID_RE = re.compile(r"^[1-9][0-9]{0,17}$")
_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0"

SUBMISSION_TYPE_LABELS = {
    "online_upload": "파일 업로드",
    "online_text_entry": "텍스트 입력",
    "online_url": "웹사이트 주소",
    "media_recording": "녹음·녹화",
    "student_annotation": "문서 위 주석",
    "online_quiz": "퀴즈",
    "discussion_topic": "토론 글",
    "external_tool": "외부 도구",
    "on_paper": "종이 제출",
    "none": "제출 없음",
    "not_graded": "채점 안 함",
}
DISCUSSION_ACTIONS = ("post", "reply", "edit", "delete")
QUIZ_ACTIONS = ("start", "questions", "answer", "submit")

# None of these acts has been sent live yet: their requests follow eTL's own screens (assignment
# submit form + upload script, submission comment form, discussion entry model, inbox compose form,
# quiz API) and the Canvas source of eTL's build, but no real send has confirmed them.
UNVERIFIED_NOTE = "학교 화면 코드와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어."

# Canvas answers a refused action (not a lost login) with 401 and this body.
_PERMISSION_401_RE = re.compile(r'"status"\s*:\s*"unauthorized"|not authorized to perform', re.I)


def _is_permission_refusal(code: int, body: str) -> bool:
    return code == 401 and bool(_PERMISSION_401_RE.search(body or ""))


class CanvasActError(RuntimeError):
    """eTL answered a write with an error (validation, lock, permission)."""

    def __init__(self, code: int, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"eTL이 요청을 거절했어 (HTTP {code}): {detail}")


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _canvas_detail(raw: str) -> str:
    try:
        return etl._extract_canvas_error_detail(json.loads(raw))
    except Exception:
        txt = re.sub(r"\s+", " ", etl._linear_strip_html_tags(raw or ""))
        return txt[:200] or "알 수 없는 오류"


def _csrf_from_opener(opener: Any) -> str:
    for h in getattr(opener, "handlers", []):
        jar = getattr(h, "cookiejar", None)
        if jar is None:
            continue
        for c in jar:
            if c.name == "_csrf_token" and (c.domain or "").lstrip(".").lower() == "myetl.snu.ac.kr":
                return urllib.parse.unquote(c.value or "")
    return ""


class CanvasClient:
    """Reads and writes `myetl.snu.ac.kr` Canvas API with the stored token or SSO cookies.

    One client is one action: every read, upload and write it makes is under the same login (or
    token), so a check and the write it leads to can't be split between two students."""

    def __init__(self) -> None:
        self._login = sso.current()

    def get(self, path: str) -> Any:
        with self._login.active():
            return etl._myetl_get_json(path)

    def list(self, path: str, *, max_items: int = 100) -> list[dict[str, Any]]:
        with self._login.active():
            return etl._myetl_paginated_list(path, max_items=max_items)

    def send(self, method: str, path: str, *, fields: list[tuple[str, str]] | None = None, json_body: Any = None) -> Any:
        with self._login.active():
            return self._send(method, path, fields=fields, json_body=json_body)

    # -- writes ------------------------------------------------------------
    def _send(self, method: str, path: str, *, fields: list[tuple[str, str]] | None = None, json_body: Any = None) -> Any:
        url = path if path.startswith("https://") else f"{MYETL_HOST}/{path.lstrip('/')}"
        etl._assert_myetl_https_url(url)
        if json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            ctype = "application/json"
        else:
            data = urllib.parse.urlencode(fields or []).encode("utf-8")
            ctype = "application/x-www-form-urlencoded"
        headers = {"User-Agent": _UA, "Accept": "application/json", "Content-Type": ctype}

        tok, tok_src = auth.get_configured_etl_token()
        self._login.hold_value("etl_credential", auth.etl_credential_id(tok))
        if tok:
            req = urllib.request.Request(url, data=data, method=method, headers={**headers, "Authorization": f"Bearer {tok}"})
            try:
                with etl._SAFE_OPENER.open(req, timeout=40) as resp:
                    etl._assert_myetl_https_url(resp.geturl())
                    return auth.parse_canvas_json(resp.read(5_000_000).decode("utf-8", "replace") or "{}")
            except urllib.error.HTTPError as e:
                body = _read_err(e)
                if _is_permission_refusal(e.code, body):
                    raise CanvasActError(e.code, "권한이 없어: " + _canvas_detail(body)) from e
                if etl._is_canvas_token_auth_failure(e.code, body):
                    raise auth.AuthRequiredError("eTL(Canvas) 액세스 토큰 인증에 실패했어. 토큰을 다시 발급해 갱신해 줘.") from e
                raise CanvasActError(e.code, _canvas_detail(body)) from e

        # every write of the action, and one sent again after a renewal, goes only under its login
        opened_from = self._login.hold()
        for attempt in range(2):
            opener, _fp = auth.etl_cookie_opener(opened_from)
            csrf = _csrf_from_opener(opener)
            need_refresh = not csrf
            if csrf:
                req = urllib.request.Request(
                    url,
                    data=data,
                    method=method,
                    headers={**headers, "X-CSRF-Token": csrf, "X-Requested-With": "XMLHttpRequest"},
                )
                try:
                    with opener.open(req, timeout=40) as resp:
                        final = urllib.parse.urlparse(resp.geturl())
                        rtype = (resp.headers.get("Content-Type") or "").lower()
                        if (final.hostname or "").lower() != "myetl.snu.ac.kr" or final.path.startswith("/login") or "html" in rtype:
                            need_refresh = True  # bounced to a login page: nothing was written
                        else:
                            return auth.parse_canvas_json(resp.read(5_000_000).decode("utf-8", "replace") or "{}")
                except urllib.error.HTTPError as e:
                    body = _read_err(e)
                    low = body.lower()
                    if _is_permission_refusal(e.code, body):
                        # eTL refused the action itself (locked, not allowed): the login is fine
                        raise CanvasActError(e.code, "권한이 없어: " + _canvas_detail(body)) from e
                    if e.code == 401 or (e.code == 422 and "authenticity" in low) or "unauthenticated" in low:
                        need_refresh = True
                    else:
                        raise CanvasActError(e.code, _canvas_detail(body)) from e
            if need_refresh and attempt == 0:
                auth.refresh_etl_session(opened_from=opened_from)
                continue
            sso.lost("eTL", "새로 들어가도 eTL이 세션을 받아 주지 않았어")
        sso.lost("eTL", "eTL 세션을 확인하지 못했어")

    # -- screen pages (GET only) ------------------------------------------
    def page(self, path: str) -> tuple[int, str] | None:
        """GET one of eTL's own screens (HTML) or a LearningX fragment with the SSO session.

        Returns `(status, text)`, or None when it can't be read (no SSO session, token-only use,
        network). Used only to see what the school's screen would show before an act."""
        with self._login.active():
            return self._page(path)

    def _page(self, path: str) -> tuple[int, str] | None:
        url = path if path.startswith("https://") else f"{MYETL_HOST}/{path.lstrip('/')}"
        etl._assert_myetl_https_url(url)
        tok, _src = auth.get_configured_etl_token()
        try:
            opened_from = self._login.hold()
        except sso.SESSION_ERRORS:
            if tok:
                return None  # token-only use: eTL's screens need the SSO session
            raise
        for attempt in range(2):
            try:
                opener, _fp = auth.etl_cookie_opener(opened_from)
            except sso.SESSION_ERRORS:
                if tok:
                    return None
                raise
            req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "text/html,*/*"})
            try:
                with opener.open(req, timeout=30) as resp:
                    final = urllib.parse.urlparse(resp.geturl())
                    if (final.hostname or "").lower() != "myetl.snu.ac.kr" or final.path.startswith("/login"):
                        if attempt == 0 and not tok:
                            auth.refresh_etl_session(opened_from=opened_from)
                            continue
                        return None
                    return resp.status, resp.read(3_000_000).decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                return e.code, _read_err(e)
            except (urllib.error.URLError, OSError, TimeoutError):
                return None
        return None

    def upload(self, upload_url: str, params: dict[str, Any], file_param: str, filename: str, data: bytes, content_type: str) -> dict[str, Any]:
        """Step 2+3 of Canvas file upload: POST the bytes to `upload_url`, then confirm on eTL."""
        with self._login.active():
            return self._upload(upload_url, params, file_param, filename, data, content_type)

    def _upload(self, upload_url: str, params: dict[str, Any], file_param: str, filename: str, data: bytes, content_type: str) -> dict[str, Any]:
        security.validate_external_url(upload_url)
        if urllib.parse.urlparse(upload_url).scheme.lower() != "https":
            raise security.SecurityPolicyError("eTL 업로드 주소가 https가 아니어서 보내지 않았어.")
        boundary = "----snuskill" + uuid.uuid4().hex
        parts: list[bytes] = []
        for k, v in (params or {}).items():
            parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{_q(str(k))}"\r\n\r\n{"" if v is None else v}\r\n'.encode("utf-8")
            )
        parts.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{_q(file_param or "file")}"; filename="{_q(filename)}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode("utf-8")
        )
        parts.append(data)
        parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
        body = b"".join(parts)
        # No eTL credentials go to the upload host: the signed upload_params authorize the upload.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), security.SafeHTTPSHandler(), _NoRedirect()
        )
        req = urllib.request.Request(
            upload_url,
            data=body,
            method="POST",
            headers={"User-Agent": _UA, "Accept": "application/json", "Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        location = ""
        payload: Any = None
        status = 0
        try:
            with opener.open(req, timeout=180) as resp:
                status = int(getattr(resp, "status", 0) or 0)
                location = resp.headers.get("Location") or ""
                raw = resp.read(2_000_000).decode("utf-8", "replace")
                try:
                    payload = json.loads(raw) if raw.strip() else None
                except ValueError:
                    payload = None
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                status = e.code
                location = e.headers.get("Location") or ""
            else:
                raise CanvasActError(e.code, "파일 업로드 실패: " + _canvas_detail(_read_err(e))) from e
        success_url = _s((params or {}).get("success_url"))
        if success_url:
            # eTL keeps files in an S3-compatible bucket. Asked with `no_redirect` (as eTL's own upload
            # script does), the bucket answers 201 and the script then GETs `success_url` with the
            # session; that call marks the file available and returns it (with its id).
            if not 200 <= status < 300:
                raise RuntimeError(f"저장소가 파일을 받지 않았어 (HTTP {status}). 제출은 보내지 않았어.")
            etl._assert_myetl_https_url(success_url)
            confirmed = etl._myetl_get_json(success_url)
            if isinstance(confirmed, dict) and confirmed.get("id"):
                return confirmed
            raise RuntimeError("파일은 올렸지만 eTL이 파일 번호를 돌려주지 않았어. 제출은 보내지 않았어.")
        if not location and status == 201 and isinstance(payload, dict) and payload.get("location"):
            location = str(payload["location"])  # inst-fs style: 201 with the file's eTL address
        if location:
            location = urllib.parse.urljoin(upload_url, location)
            host = (urllib.parse.urlparse(location).hostname or "").lower()
            if host == "myetl.snu.ac.kr":
                confirmed = etl._myetl_get_json(location)  # authenticated GET marks the file available
                if isinstance(confirmed, dict) and confirmed.get("id"):
                    return confirmed
        if isinstance(payload, dict) and payload.get("id"):
            return payload
        raise RuntimeError("파일은 올렸지만 eTL이 파일 번호를 돌려주지 않았어. 제출은 보내지 않았어.")


def _read_err(e: urllib.error.HTTPError) -> str:
    try:
        return e.read(65536).decode("utf-8", "replace")
    except Exception:
        return ""


def _q(s: str) -> str:
    return s.replace("\\", "_").replace('"', "_").replace("\r", " ").replace("\n", " ")


def _client(client: Any = None) -> Any:
    return client if client is not None else CanvasClient()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> dt.datetime:
    return clock.now()


def _s(v: Any) -> str:
    return "" if v is None else str(v).strip()


def _text_to_html(text: str) -> str:
    """Plain text to simple HTML paragraphs (a body that already is HTML is kept as is)."""
    t = (text or "").replace("\r\n", "\n").strip()
    if re.search(r"</?(p|div|br|ul|ol|li|h[1-6]|table|strong|em|a)\b", t, re.I):
        return t
    paras = [p for p in re.split(r"\n{2,}", t) if p.strip()]
    return "".join("<p>" + html_lib.escape(p).replace("\n", "<br>") + "</p>" for p in paras)


def _course(c: Any, course: str) -> dict[str, Any]:
    if client_is_fake(c):
        return c.resolve_course(course)
    return etl._resolve_course_target(course)


def client_is_fake(c: Any) -> bool:
    return hasattr(c, "resolve_course")


def _match_one(items: list[dict[str, Any]], target: str, *, key: str, label: str, kind: str) -> dict[str, Any]:
    raw = _s(target)
    if not raw:
        raise security.InputValidationError(f"어떤 {kind}인지 줘.")
    if _ID_RE.fullmatch(raw):
        for it in items:
            if str(it.get("id")) == raw:
                return it
    kw = raw.lower()
    exact = [it for it in items if _s(it.get(key)).lower() == kw]
    if len(exact) == 1:
        return exact[0]
    hits = [it for it in items if kw in _s(it.get(key)).lower()]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise security.InputValidationError(f"찾지 못했어: {kind} '{raw}'. 목록에서 번호를 확인해 줘.")
    names = ", ".join(f"{_s(h.get(key))} (ID: {h.get('id')})" for h in hits[:6])
    raise security.InputValidationError(f"'{raw}'에 맞는 {label} 항목이 여러 개야. 번호로 지정해 줘: {names}")


def _find_assignment(c: Any, course_id: Any, assignment: str) -> dict[str, Any]:
    raw = _s(assignment)
    if _ID_RE.fullmatch(raw):
        try:
            a = c.get(f"api/v1/courses/{course_id}/assignments/{raw}?include[]=submission")
            if isinstance(a, dict) and a.get("id"):
                return a
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    items = c.list(f"api/v1/courses/{course_id}/assignments?include[]=submission&per_page=50", max_items=200)
    return _match_one(items, raw, key="name", label="과제", kind="과제")


def _submission_public(sub: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(sub, dict) or not sub:
        return {}
    files = [
        {"file_id": f.get("id"), "name": _s(f.get("display_name") or f.get("filename")), "size": f.get("size")}
        for f in (sub.get("attachments") or [])
        if isinstance(f, dict)
    ]
    out = {
        "attempt": sub.get("attempt"),
        "state": _s(sub.get("workflow_state")) or "unsubmitted",
        "submission_type": _s(sub.get("submission_type")),
        "submitted_at": etl.format_kst(sub.get("submitted_at")),
        "late": bool(sub.get("late")),
        "missing": bool(sub.get("missing")),
        "excused": bool(sub.get("excused")),
        "score": sub.get("score"),
        "grade": sub.get("grade"),
        "files": files,
    }
    if sub.get("body"):
        out["text"] = etl.strip_html(sub.get("body"), max_chars=1500)
    if sub.get("url"):
        out["url"] = _s(sub.get("url"))
    td = sub.get("turnitin_data")
    if isinstance(td, dict):
        scores = [
            {"similarity": v.get("similarity_score"), "status": v.get("status")}
            for k, v in td.items()
            if isinstance(v, dict) and k.startswith("attachment_")
        ]
        if scores:
            out["plagiarism_reports"] = scores
    return out


def _screen(c: Any, path: str) -> tuple[int, str] | None:
    """eTL's own screen for `path` (GET), or None when it can't be read (fakes without `page` too)."""
    fn = getattr(c, "page", None)
    if fn is None:
        return None
    try:
        return fn(path)
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        return None


_PLEDGE_RE = re.compile(r"""<input\b[^>]*class=["'][^"']*\b(?:turnitin|vericite)_pledge\b""", re.I)


def _screen_pledge(c: Any, cid: Any, aid: Any) -> bool | None:
    """Does eTL's assignment screen show the plagiarism-check (카피킬러 등) pledge box?

    The screen's submit script refuses to submit until that box is ticked, and ticking it sets
    `submission[eula_agreement_timestamp]` to the time in ms. None: the screen couldn't be read."""
    got = _screen(c, f"courses/{cid}/assignments/{aid}")
    if not got or got[0] != 200 or "submit_assignment" not in got[1]:
        return None
    return bool(_PLEDGE_RE.search(got[1]))


def _grade_as_group(a: dict[str, Any]) -> bool:
    """Group assignment graded as a group: the screen sends every comment to the whole group."""
    return bool(a.get("group_category_id")) and not bool(a.get("grade_group_students_individually"))


def _plagiarism_check(a: dict[str, Any]) -> bool:
    if a.get("turnitin_enabled") or a.get("vericite_enabled"):
        return True
    sub = a.get("submission") if isinstance(a.get("submission"), dict) else {}
    return bool(sub.get("has_originality_report") or isinstance(sub.get("turnitin_data"), dict))


def _assignment_state(a: dict[str, Any], now: dt.datetime) -> dict[str, Any]:
    sub = a.get("submission") if isinstance(a.get("submission"), dict) else {}
    types = [str(t) for t in (a.get("submission_types") or []) if t]
    allowed = a.get("allowed_attempts")
    used = int(sub.get("attempt") or 0) if sub.get("submitted_at") or sub.get("attempt") else 0
    extra = int(sub.get("extra_attempts") or 0)
    left: int | None = None
    if isinstance(allowed, int) and allowed > 0:
        left = max(0, allowed + extra - used)
    unlock = etl.parse_iso_datetime(a.get("unlock_at"))
    lock = etl.parse_iso_datetime(a.get("lock_at"))
    due = etl.parse_iso_datetime(a.get("due_at"))
    lock_info = a.get("lock_info") if isinstance(a.get("lock_info"), dict) else {}
    locked = bool(a.get("locked_for_user")) or (unlock is not None and now < unlock) or (lock is not None and now >= lock)
    reason = ""
    if locked:
        reason = etl.strip_html(a.get("lock_explanation") or "", max_chars=300) or (
            f"{etl.format_kst(a.get('unlock_at'))}부터 열려." if unlock is not None and now < unlock else f"{etl.format_kst(a.get('lock_at'))}에 마감(잠김)됐어."
        )
        if lock_info.get("context_module"):
            reason = reason or "앞 모듈을 먼저 끝내야 열려."
    return {
        "submission_types": types,
        "submission_type_labels": [SUBMISSION_TYPE_LABELS.get(t, t) for t in types],
        "allowed_extensions": [str(x).lower().lstrip(".") for x in (a.get("allowed_extensions") or []) if x],
        "allowed_attempts": allowed if isinstance(allowed, int) and allowed > 0 else None,
        "attempts_used": used,
        "attempts_left": left,
        "locked": locked,
        "lock_reason": reason,
        "due_passed": due is not None and now > due,
        "plagiarism_check": _plagiarism_check(a),
    }


# ---------------------------------------------------------------------------
# Assignment detail
# ---------------------------------------------------------------------------


def etl_assignment(course: str, assignment: str, *, client: Any = None) -> dict[str, Any]:
    """One assignment in full, with the student's own submission history and comments."""
    c = _client(client)
    crs = _course(c, course)
    cid = crs["course_id"]
    a = _find_assignment(c, cid, assignment)
    now = _now()
    state = _assignment_state(a, now)
    history: list[dict[str, Any]] = []
    comments: list[dict[str, Any]] = []
    rubric_assessment: Any = None
    try:
        s = c.get(
            f"api/v1/courses/{cid}/assignments/{a['id']}/submissions/self"
            "?include[]=submission_history&include[]=submission_comments&include[]=rubric_assessment"
        )
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        s = None
    if isinstance(s, dict):
        for h in s.get("submission_history") or []:
            if isinstance(h, dict) and (h.get("submitted_at") or h.get("attempt")):
                history.append(_submission_public(h))
        for cm in s.get("submission_comments") or []:
            if isinstance(cm, dict):
                comments.append(
                    {
                        "id": cm.get("id"),
                        "author": _s(cm.get("author_name")),
                        "at": etl.format_kst(cm.get("created_at")),
                        "text": etl.strip_html(cm.get("comment"), max_chars=1500),
                        "files": [_s(f.get("display_name")) for f in (cm.get("attachments") or []) if isinstance(f, dict)],
                    }
                )
        rubric_assessment = s.get("rubric_assessment")
    rubric = [
        {
            "id": r.get("id"),
            "criterion": _s(r.get("description")),
            "points": r.get("points"),
            "detail": etl.strip_html(r.get("long_description"), max_chars=400),
        }
        for r in (a.get("rubric") or [])
        if isinstance(r, dict)
    ]
    return {
        "ok": True,
        "course": {"course_id": cid, "name": crs.get("name")},
        "assignment": {
            "assignment_id": a.get("id"),
            "title": _s(a.get("name")),
            "due_at": etl.format_kst(a.get("due_at")),
            "unlock_at": etl.format_kst(a.get("unlock_at")),
            "lock_at": etl.format_kst(a.get("lock_at")),
            "points_possible": a.get("points_possible"),
            "is_group_assignment": bool(a.get("group_category_id")),
            "peer_reviews": bool(a.get("peer_reviews")),
            "description_text": etl.strip_html(a.get("description") or "", max_chars=4000),
            "attachments": etl._extract_embedded_canvas_files(a.get("description") or ""),
            "url": _s(a.get("html_url")) or f"{MYETL_HOST}/courses/{cid}/assignments/{a.get('id')}",
            **state,
        },
        "my_submission": _submission_public(a.get("submission") or {}),
        "history": history,
        "comments": comments,
        "rubric": rubric,
        "rubric_assessment": rubric_assessment if isinstance(rubric_assessment, dict) else None,
        "can_submit_now": bool(
            not state["locked"]
            and (state["attempts_left"] is None or state["attempts_left"] > 0)
            and any(t in ("online_upload", "online_text_entry", "online_url") for t in state["submission_types"])
        ),
        "note": "학생이 제출을 지우는 기능은 eTL에 없어. 바꾸려면 다시 제출해(새 시도로 기록되고 최근 것이 채점 대상).",
    }


# ---------------------------------------------------------------------------
# Files for upload
# ---------------------------------------------------------------------------


def uploads_dir() -> Path:
    d = paths.get_data_dir() / "uploads"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def _safe_name(name: str) -> str:
    n = os.path.basename(_s(name).replace("\\", "/"))
    n = re.sub(r"[\x00-\x1f]", "", n).strip()
    if not n or n in (".", ".."):
        raise security.InputValidationError("파일 이름이 비어 있어.")
    return n[:200]


def _load_files(files: list[Any] | None, *, allow_arbitrary_local: bool) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    total = 0
    for f in files or []:
        if isinstance(f, str):
            f = {"path": f}
        if not isinstance(f, dict):
            raise security.InputValidationError("파일은 경로 문자열이나 {path} / {name, content_base64}로 줘.")
        if f.get("content_base64") is not None:
            name = _safe_name(f.get("name") or "")
            try:
                data = base64.b64decode(str(f["content_base64"]), validate=True)
            except (binascii.Error, ValueError) as e:
                raise security.InputValidationError(f"{name}: base64 내용을 읽지 못했어.") from e
            if len(data) > MAX_INLINE_UPLOAD_BYTES:
                raise security.InputValidationError(f"{name}: 직접 넣는 파일은 25MB까지야. 더 큰 파일은 경로로 줘.")
        else:
            raw = _s(f.get("path"))
            if not raw:
                raise security.InputValidationError("파일 경로(path)가 비어 있어.")
            if allow_arbitrary_local:
                p = Path(raw).expanduser()
            else:
                # Remote callers may only hand over files already inside this tool's data folder
                # (downloads/ or uploads/), named relative to it or by absolute path.
                if "\x00" in raw or ".." in Path(raw).parts:
                    raise security.SecurityPolicyError("허용되지 않는 파일 경로야.")
                root = paths.get_data_dir().resolve()
                p = Path(raw) if Path(raw).is_absolute() else (root / raw)
                try:
                    rp = p.resolve(strict=True)
                except OSError as e:
                    raise security.InputValidationError(f"파일을 찾지 못했어: {Path(raw).name}") from e
                okroots = [paths.downloads_dir().resolve(), uploads_dir().resolve()]
                if p.is_symlink() or not any(rp.is_relative_to(r) for r in okroots):
                    raise security.SecurityPolicyError(
                        "원격 연결에서는 이 도구의 downloads/ 또는 uploads/ 폴더 안 파일만 올릴 수 있어. 내용은 content_base64로 줘도 돼."
                    )
                p = rp
            if not p.is_file():
                raise security.InputValidationError(f"파일을 찾지 못했어: {p.name}")
            size = p.stat().st_size
            if size > MAX_UPLOAD_BYTES:
                raise security.InputValidationError(f"{p.name}: 파일이 100MB를 넘어.")
            name = _safe_name(f.get("name") or p.name)
            data = p.read_bytes()
        if not data:
            raise security.InputValidationError(f"{name}: 빈 파일이야.")
        total += len(data)
        if total > MAX_UPLOAD_BYTES:
            raise security.InputValidationError("올릴 파일 합계가 100MB를 넘어.")
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        out.append({"name": name, "data": data, "size": len(data), "content_type": ctype})
    if len(out) > MAX_FILES:
        raise security.InputValidationError(f"파일은 한 번에 {MAX_FILES}개까지 올릴 수 있어.")
    return out


# ---------------------------------------------------------------------------
# Submit
# ---------------------------------------------------------------------------


def etl_submit(
    course: str,
    assignment: str,
    *,
    text: str = "",
    url: str = "",
    files: list[Any] | None = None,
    comment: str = "",
    agree_eula: bool = False,
    execute: bool = False,
    allow_arbitrary_local: bool = True,
    client: Any = None,
) -> dict[str, Any]:
    """Submit or resubmit an assignment. Preview (nothing sent) unless `execute=True`."""
    c = _client(client)
    crs = _course(c, course)
    cid = crs["course_id"]
    a = _find_assignment(c, cid, assignment)
    now = _now()
    st = _assignment_state(a, now)
    loaded = _load_files(files, allow_arbitrary_local=allow_arbitrary_local)
    text = (text or "").strip()
    url = (url or "").strip()
    comment = (comment or "").strip()
    if len(text) > MAX_TEXT_CHARS or len(comment) > 8000:
        raise security.InputValidationError("텍스트가 너무 길어.")
    chosen = [k for k, v in (("online_upload", loaded), ("online_text_entry", text), ("online_url", url)) if v]
    if len(chosen) > 1:
        raise security.InputValidationError("한 번 제출에는 파일, 텍스트, 주소 중 하나만 줄 수 있어.")
    if not chosen:
        raise security.InputValidationError(
            "제출할 내용(files, text, url 중 하나)을 줘. 댓글만 남기려면 \ue000etl_submission_comment\ue001를 써."
        )
    stype = chosen[0]
    problems: list[str] = []
    warnings: list[str] = []
    if stype not in st["submission_types"]:
        problems.append(
            f"이 과제는 {', '.join(st['submission_type_labels']) or '온라인 제출 없음'} 방식만 받아. "
            f"({SUBMISSION_TYPE_LABELS.get(stype, stype)} 방식으로는 못 내)"
        )
    if st["locked"]:
        problems.append(f"지금은 제출할 수 없어: {st['lock_reason']}")
    if st["attempts_left"] == 0:
        problems.append(f"제출 가능 횟수({st['allowed_attempts']}번)를 다 썼어.")
    exts = st["allowed_extensions"]
    for f in loaded:
        ext = f["name"].rsplit(".", 1)[-1].lower() if "." in f["name"] else ""
        if exts and ext not in exts:
            problems.append(f"{f['name']}: 이 과제는 {', '.join(exts)} 파일만 받아.")
    if url:
        try:
            security.validate_external_url(url)
        except security.SecurityPolicyError as e:
            problems.append(f"주소를 쓸 수 없어: {e}")
    if st["due_passed"] and not st["locked"]:
        warnings.append(f"마감({etl.format_kst(a.get('due_at'))})이 지났어. 내면 늦은 제출로 표시돼.")
    sub = a.get("submission") if isinstance(a.get("submission"), dict) else {}
    if sub.get("submitted_at"):
        warnings.append(
            f"이미 {etl.format_kst(sub.get('submitted_at'))}에 낸 제출이 있어. 다시 내면 새 시도({int(sub.get('attempt') or 1) + 1}번째)로 기록돼."
        )
    pledge = _screen_pledge(c, cid, a.get("id")) if not problems else None
    needs_pledge = bool(pledge) or (pledge is None and st["plagiarism_check"])
    if pledge:
        # the screen's submit script stops here until the student ticks the pledge
        if agree_eula:
            warnings.append("표절 검사(카피킬러 등) 서약·약관 동의 시각을 함께 보내.")
        else:
            problems.append(
                "이 과제는 학교 화면에서 표절 검사(카피킬러 등) 서약 동의 체크를 해야 제출돼. 학생이 동의하면 `agree_eula=true`로 다시 불러."
            )
    elif needs_pledge:
        if agree_eula:
            warnings.append("표절 검사(카피킬러 등) 이용 약관 동의 시각을 함께 보내.")
        else:
            warnings.append("이 과제는 표절 검사를 해. 학교 화면에서는 검사 도구 약관 동의 체크가 있어서, 학생이 동의하면 `agree_eula=true`로 불러.")
    if pledge is None and not problems and not st["plagiarism_check"]:
        warnings.append("학교 과제 화면을 읽지 못해 표절 검사 서약 칸이 있는지는 확인하지 못했어.")
    group_comment = bool(comment) and _grade_as_group(a)
    if group_comment:
        warnings.append("조별 과제라 학교 화면처럼 댓글이 조원 전체에게 보여.")
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "course": {"course_id": cid, "name": crs.get("name")},
        "assignment": {"assignment_id": a.get("id"), "title": _s(a.get("name")), "due_at": etl.format_kst(a.get("due_at"))},
        "submission_type": stype,
        "submission_type_label": SUBMISSION_TYPE_LABELS.get(stype, stype),
        "files": [{"name": f["name"], "size": f["size"]} for f in loaded],
        "text_chars": len(text),
        "url": url,
        "comment": comment,
        "attempts_left": st["attempts_left"],
        "problems": problems,
        "warnings": warnings,
        "request_verified": False,
        "verify_note": UNVERIFIED_NOTE,
    }
    if problems:
        result.update(ok=False, status="not_allowed", message="이대로는 제출할 수 없어. 아무것도 보내지 않았어.")
        return result
    if not execute:
        result.update(status="preview", message="제출할 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 제출해.")
        return result

    # The API form of eTL's submit (Canvas `submissions#create`): its parameters are checked per type
    # (online_upload: file_ids[], online_text_entry: body, online_url: url), plus the comment, the
    # pledge time and the group-comment flag that eTL's submit form also carries.
    fields: list[tuple[str, str]] = [("submission[submission_type]", stype)]
    if stype == "online_upload":
        for f in loaded:
            # Step 1 of the upload; `no_redirect` as eTL's upload script asks, so the bucket answers
            # 201 and the file is finished through `success_url` (see CanvasClient._upload).
            pre = c.send(
                "POST",
                f"api/v1/courses/{cid}/assignments/{a['id']}/submissions/self/files",
                fields=[
                    ("name", f["name"]),
                    ("size", str(f["size"])),
                    ("content_type", f["content_type"]),
                    ("on_duplicate", "rename"),
                    ("no_redirect", "true"),
                ],
            )
            if not isinstance(pre, dict) or not pre.get("upload_url"):
                raise RuntimeError("eTL이 파일 업로드 주소를 주지 않았어. 제출은 보내지 않았어.")
            info = c.upload(
                str(pre["upload_url"]), pre.get("upload_params") or {}, str(pre.get("file_param") or "file"), f["name"], f["data"], f["content_type"]
            )
            fields.append(("submission[file_ids][]", str(info["id"])))
    elif stype == "online_text_entry":
        fields.append(("submission[body]", _text_to_html(text)))
    else:
        fields.append(("submission[url]", url))
    if comment:
        fields.append(("comment[text_comment]", comment))
        if group_comment:
            fields.append(("submission[group_comment]", "1"))
    if agree_eula and needs_pledge:
        # what the pledge box's click handler writes: `(new Date).getTime()`
        fields.append(("submission[eula_agreement_timestamp]", str(int(time.time() * 1000))))
    resp = c.send("POST", f"api/v1/courses/{cid}/assignments/{a['id']}/submissions", fields=fields)
    out_sub = _submission_public(resp if isinstance(resp, dict) else {})
    result.update(
        executed=True,
        status="submitted",
        submission=out_sub,
        message=f"제출했어 ({out_sub.get('attempt') or '?'}번째 시도, {out_sub.get('submitted_at') or '시각 미확인'}).",
    )
    return result


def etl_submission_comment(course: str, assignment: str, text: str, *, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Add a comment to one's own submission. Preview unless `execute=True`."""
    c = _client(client)
    crs = _course(c, course)
    cid = crs["course_id"]
    a = _find_assignment(c, cid, assignment)
    body = (text or "").strip()
    if not body:
        raise security.InputValidationError("댓글 내용을 줘.")
    if len(body) > 8000:
        raise security.InputValidationError("댓글이 너무 길어 (8000자까지).")
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "course": {"course_id": cid, "name": crs.get("name")},
        "assignment": {"assignment_id": a.get("id"), "title": _s(a.get("name"))},
        "comment": body,
        "request_verified": False,
        "verify_note": UNVERIFIED_NOTE,
    }
    group = _grade_as_group(a)
    if group:
        result["note"] = "조별 과제라 학교 화면처럼 댓글이 조원 전체에게 보여."
    if not execute:
        result.update(status="preview", message="댓글을 남길 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 남겨.")
        return result
    # eTL's comment box (submission page) sends the comment, and `group_comment` 1 for a group graded
    # as a group (hidden, checked) or 0 (radio default: only me); this is its API form.
    fields = [("comment[text_comment]", body)]
    if group:
        fields.append(("comment[group_comment]", "1"))
    resp = c.send("PUT", f"api/v1/courses/{cid}/assignments/{a['id']}/submissions/self", fields=fields)
    n = len((resp or {}).get("submission_comments") or []) if isinstance(resp, dict) else None
    result.update(executed=True, status="done", comment_count=n, message="댓글을 남겼어.")
    return result


# ---------------------------------------------------------------------------
# Discussions
# ---------------------------------------------------------------------------


def _topic_public(t: dict[str, Any]) -> dict[str, Any]:
    perms = t.get("permissions") if isinstance(t.get("permissions"), dict) else {}
    asg = t.get("assignment") if isinstance(t.get("assignment"), dict) else {}
    return {
        "topic_id": t.get("id"),
        "title": _s(t.get("title")),
        "author": _s((t.get("author") or {}).get("display_name")) if isinstance(t.get("author"), dict) else "",
        "posted_at": etl.format_kst(t.get("posted_at")),
        "last_reply_at": etl.format_kst(t.get("last_reply_at")),
        "entries": t.get("discussion_subentry_count"),
        "unread": t.get("unread_count"),
        "locked": bool(t.get("locked_for_user") or t.get("locked")),
        "lock_reason": etl.strip_html(t.get("lock_explanation") or "", max_chars=200),
        "lock_at": etl.format_kst(t.get("lock_at")),
        "can_reply": bool(perms.get("reply")) and not bool(t.get("locked_for_user")),
        "must_post_first": bool(t.get("require_initial_post")),
        "graded": bool(t.get("assignment_id")),
        "due_at": etl.format_kst(asg.get("due_at")) if asg else "",
        "threaded": _s(t.get("discussion_type")) == "threaded",
        "url": _s(t.get("html_url")),
    }


def _entry_public(e: dict[str, Any], names: dict[Any, str], depth: int = 0) -> dict[str, Any]:
    out = {
        "entry_id": e.get("id"),
        "author": names.get(e.get("user_id"), _s(e.get("user_name"))),
        "at": etl.format_kst(e.get("created_at")),
        "edited_at": etl.format_kst(e.get("updated_at")) if e.get("updated_at") != e.get("created_at") else "",
        "deleted": bool(e.get("deleted")),
        "text": etl.strip_html(e.get("message") or "", max_chars=2000),
        "files": [_s(a.get("display_name")) for a in ([e.get("attachment")] if isinstance(e.get("attachment"), dict) else []) + list(e.get("attachments") or []) if isinstance(a, dict)],
    }
    if depth < 6:
        out["replies"] = [_entry_public(r, names, depth + 1) for r in (e.get("replies") or []) if isinstance(r, dict)]
    return out


def _find_topic(c: Any, cid: Any, topic: str) -> dict[str, Any]:
    raw = _s(topic)
    if _ID_RE.fullmatch(raw):
        try:
            t = c.get(f"api/v1/courses/{cid}/discussion_topics/{raw}")
            if isinstance(t, dict) and t.get("id"):
                return t
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    items = c.list(f"api/v1/courses/{cid}/discussion_topics?per_page=50", max_items=200)
    return _match_one(items, raw, key="title", label="토론", kind="토론 주제")


def etl_discussions(course: str, *, topic: str = "", limit: int = 30, client: Any = None) -> dict[str, Any]:
    """List a course's discussion topics, or read one topic with all entries."""
    c = _client(client)
    crs = _course(c, course)
    cid = crs["course_id"]
    head = {"ok": True, "course": {"course_id": cid, "name": crs.get("name")}}
    if not _s(topic):
        try:
            items = c.list(f"api/v1/courses/{cid}/discussion_topics?per_page=50", max_items=200)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404):
                return {**head, "topics": [], "count": 0, "message": "이 과목은 토론 메뉴를 쓰지 않아."}
            raise
        topics = [_topic_public(t) for t in items if isinstance(t, dict)]
        return {**head, "topics": topics[: max(1, int(limit or 30))], "count": len(topics),
                "message": "" if topics else "이 과목에는 토론 주제가 없어."}
    t = _find_topic(c, cid, topic)
    out = {**head, "topic": {**_topic_public(t), "message_text": etl.strip_html(t.get("message") or "", max_chars=4000)}}
    try:
        view = c.get(f"api/v1/courses/{cid}/discussion_topics/{t['id']}/view")
    except urllib.error.HTTPError as e:
        if e.code == 403:
            out.update(entries=[], message="이 토론은 내 글을 먼저 올려야 다른 글이 보여.")
            return out
        raise
    except CanvasActError:
        view = {}
    names = {p.get("id"): _s(p.get("display_name")) for p in (view.get("participants") or []) if isinstance(p, dict)} if isinstance(view, dict) else {}
    entries = [_entry_public(e, names) for e in ((view or {}).get("view") or []) if isinstance(e, dict)]
    out.update(entries=entries, entry_count=len(entries))
    return out


_PERMS_RE = re.compile(r'"PERMISSIONS"\s*:\s*\{([^{}]*)\}')
_CUR_USER_RE = re.compile(r'"CURRENT_USER"\s*:\s*\{\s*"id"\s*:\s*"?(\d+)')


def _screen_discussion(c: Any, cid: Any, tid: Any) -> dict[str, Any] | None:
    """The permissions eTL's discussion screen gets in `ENV.DISCUSSION` (None: screen not read)."""
    got = _screen(c, f"courses/{cid}/discussion_topics/{tid}")
    if not got or got[0] != 200:
        return None
    i = got[1].find('"DISCUSSION"')
    if i < 0:
        return None
    m = _PERMS_RE.search(got[1], i)
    if not m:
        return None
    perms = dict(re.findall(r'"([A-Z_]+)"\s*:\s*(true|false)', m.group(1)))
    u = _CUR_USER_RE.search(got[1], i)
    return {
        "can_reply": perms.get("CAN_REPLY") == "true",
        "can_manage_own": perms.get("CAN_MANAGE_OWN") == "true",
        "moderate": perms.get("MODERATE") == "true",
        "user_id": u.group(1) if u else "",
    }


def _find_entry(c: Any, cid: Any, tid: Any, eid: str) -> dict[str, Any] | bool | None:
    """The entry `eid` from the topic's view (False: not in it, None: the view couldn't be read)."""
    try:
        # as the screen reads it (ENV.DISCUSSION.ROOT_URL): entries newer than the cached view too
        view = c.get(f"api/v1/courses/{cid}/discussion_topics/{tid}/view?include_new_entries=1")
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        return None
    if not isinstance(view, dict):
        return None
    stack = [e for e in (view.get("view") or []) if isinstance(e, dict)]
    while stack:
        e = stack.pop()
        if str(e.get("id")) == eid:
            return e
        stack.extend(r for r in (e.get("replies") or []) if isinstance(r, dict))
    # the view can lag behind new entries ("new_entries"): only a view that lists entries rules one out
    for e in view.get("new_entries") or []:
        if isinstance(e, dict) and str(e.get("id")) == eid:
            return e
    return False if view.get("view") else None


def etl_discussion_post(
    course: str,
    topic: str,
    message: str = "",
    *,
    action: str = "post",
    entry_id: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Post / reply / edit / delete one's own discussion entry. Preview unless `execute=True`."""
    act = _s(action).lower() or "post"
    if act not in DISCUSSION_ACTIONS:
        raise security.InputValidationError(f"action은 {', '.join(DISCUSSION_ACTIONS)} 중 하나야.")
    body = (message or "").strip()
    if act != "delete" and not body:
        raise security.InputValidationError("글 내용(message)을 줘.")
    if len(body) > MAX_TEXT_CHARS:
        raise security.InputValidationError("글이 너무 길어.")
    eid = _s(entry_id)
    if act in ("reply", "edit", "delete") and not _ID_RE.fullmatch(eid):
        raise security.InputValidationError("답글·수정·삭제할 글 번호(entry_id)를 줘. \ue000etl_discussions\ue001로 볼 수 있어.")
    c = _client(client)
    crs = _course(c, course)
    cid = crs["course_id"]
    t = _find_topic(c, cid, topic)
    tp = _topic_public(t)
    problems: list[str] = []
    if act in ("post", "reply") and not tp["can_reply"]:
        problems.append("이 토론은 지금 글을 쓸 수 없어" + (f": {tp['lock_reason']}" if tp["lock_reason"] else " (잠겼거나 권한이 없어)."))
    if act in ("reply", "edit", "delete") and not problems:
        # what eTL's discussion screen allows on an entry: reply when it isn't deleted (and the topic
        # takes replies); edit/delete only on one's own entry when the course lets students manage
        # their own posts (CAN_MANAGE_OWN), or as a moderator.
        scr = _screen_discussion(c, cid, t["id"])
        entry = _find_entry(c, cid, t["id"], eid)
        if entry is False:
            problems.append(f"이 토론에서 글 번호 {eid}를 찾지 못했어. \ue000etl_discussions\ue001로 번호를 확인해 줘.")
        elif isinstance(entry, dict) and entry.get("deleted"):
            problems.append("지워진 글이라 답글·수정·삭제를 할 수 없어.")
        elif act in ("edit", "delete") and scr is not None and not scr["moderate"]:
            own = isinstance(entry, dict) and scr["user_id"] and str(entry.get("user_id")) == scr["user_id"]
            if isinstance(entry, dict) and not own:
                problems.append("내가 쓴 글만 고치거나 지울 수 있어.")
            elif not scr["can_manage_own"]:
                problems.append("이 과목은 학생이 올린 글을 고치거나 지우지 못하게 해 뒀어 (학교 화면에도 수정·삭제가 없어).")
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "action": act,
        "course": {"course_id": cid, "name": crs.get("name")},
        "topic": {"topic_id": tp["topic_id"], "title": tp["title"]},
        "entry_id": int(eid) if eid else None,
        "message": body,
        "problems": problems,
        "request_verified": False,
        "verify_note": UNVERIFIED_NOTE,
    }
    if problems:
        result.update(ok=False, status="not_allowed", note="아무것도 보내지 않았어.")
        return result
    if not execute:
        what = {"post": "글을 올릴", "reply": "답글을 달", "edit": "글을 고칠", "delete": "글을 지울"}[act]
        result.update(status="preview", note=f"{what} 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 보내.")
        return result
    # eTL's discussion screen (Backbone Entry model) uses these same URLs from ENV.DISCUSSION
    # (ROOT_REPLY_URL, REPLY_URL, UPDATE_URL = DELETE_URL); the server reads only `message`.
    base = f"api/v1/courses/{cid}/discussion_topics/{t['id']}/entries"
    if act == "post":
        resp = c.send("POST", base, fields=[("message", _text_to_html(body))])
    elif act == "reply":
        resp = c.send("POST", f"{base}/{eid}/replies", fields=[("message", _text_to_html(body))])
    elif act == "edit":
        resp = c.send("PUT", f"{base}/{eid}", fields=[("message", _text_to_html(body))])
    else:
        resp = c.send("DELETE", f"{base}/{eid}")
    new_id = resp.get("id") if isinstance(resp, dict) else None
    result.update(executed=True, status="done", new_entry_id=new_id if act in ("post", "reply") else None, note="보냈어.")
    return result


# ---------------------------------------------------------------------------
# Quizzes (Canvas classic quizzes)
# ---------------------------------------------------------------------------


def _quiz_public(q: dict[str, Any]) -> dict[str, Any]:
    allowed = q.get("allowed_attempts")
    return {
        "quiz_id": q.get("id"),
        "title": _s(q.get("title")),
        "type": _s(q.get("quiz_type")),
        "due_at": etl.format_kst(q.get("due_at")),
        "unlock_at": etl.format_kst(q.get("unlock_at")),
        "lock_at": etl.format_kst(q.get("lock_at")),
        "time_limit_min": q.get("time_limit"),
        "allowed_attempts": allowed if isinstance(allowed, int) and allowed > 0 else None,
        "question_count": q.get("question_count"),
        "points_possible": q.get("points_possible"),
        "one_question_at_a_time": bool(q.get("one_question_at_a_time")),
        "cant_go_back": bool(q.get("cant_go_back")),
        "needs_access_code": bool(q.get("has_access_code")),
        "needs_lockdown_browser": bool(q.get("require_lockdown_browser")),
        "ip_limited": bool(_s(q.get("ip_filter"))),
        "locked": bool(q.get("locked_for_user")),
        "lock_reason": etl.strip_html(q.get("lock_explanation") or "", max_chars=200),
        "url": _s(q.get("html_url")),
    }


def _quiz_list(c: Any, cid: Any) -> tuple[list[dict[str, Any]], str]:
    try:
        return [q for q in c.list(f"api/v1/courses/{cid}/quizzes?per_page=50", max_items=200) if isinstance(q, dict)], ""
    except urllib.error.HTTPError as e:
        if e.code not in (401, 403, 404):
            raise
    except etl._CanvasForbiddenError:
        pass
    # Quizzes tab hidden: quizzes may still be reachable from assignments.
    items = c.list(f"api/v1/courses/{cid}/assignments?per_page=50", max_items=200)
    qs = []
    tool_items = 0
    for a in items:
        if isinstance(a, dict) and ("external_tool" in (a.get("submission_types") or []) or a.get("is_quiz_lti_assignment")):
            tool_items += 1  # New Quizzes / other LTI tools: taken in the tool's own window, not here
        if isinstance(a, dict) and a.get("quiz_id"):
            try:
                q = c.get(f"api/v1/courses/{cid}/quizzes/{a['quiz_id']}")
                if isinstance(q, dict):
                    qs.append(q)
            except sso.SESSION_ERRORS:
                raise
            except Exception:
                continue
    if qs:
        return qs, ""
    note = "이 과목은 eTL 기본 퀴즈를 쓰지 않아 (퀴즈 메뉴가 꺼져 있고 과제 목록에도 퀴즈가 없어)."
    if tool_items:
        note += f" 외부 도구로 내는 과제 {tool_items}개(새 퀴즈 등)는 이 도구로 응시할 수 없어서 학교 화면에서 해야 해."
    return qs, note


def _my_quiz_submissions(c: Any, cid: Any, qid: Any) -> list[dict[str, Any]]:
    try:
        d = c.get(f"api/v1/courses/{cid}/quizzes/{qid}/submissions")
    except urllib.error.HTTPError:
        return []
    return [s for s in ((d or {}).get("quiz_submissions") or []) if isinstance(s, dict)] if isinstance(d, dict) else []


def _qsub_public(s: dict[str, Any]) -> dict[str, Any]:
    return {
        "submission_id": s.get("id"),
        "attempt": s.get("attempt"),
        "state": _s(s.get("workflow_state")),
        "started_at": etl.format_kst(s.get("started_at")),
        "finished_at": etl.format_kst(s.get("finished_at")),
        "ends_at": etl.format_kst(s.get("end_at")),
        "score": s.get("score"),
        "kept_score": s.get("kept_score"),
        "attempts_left": s.get("attempts_left"),
    }


def etl_quizzes(course: str, *, quiz: str = "", client: Any = None) -> dict[str, Any]:
    """List a course's quizzes, or one quiz with the student's attempts."""
    c = _client(client)
    crs = _course(c, course)
    cid = crs["course_id"]
    head = {"ok": True, "course": {"course_id": cid, "name": crs.get("name")}}
    qs, note = _quiz_list(c, cid)
    if not _s(quiz):
        return {**head, "quizzes": [_quiz_public(q) for q in qs], "count": len(qs), "message": note}
    q = _match_one(qs, quiz, key="title", label="퀴즈", kind="퀴즈")
    subs = _my_quiz_submissions(c, cid, q["id"])
    return {
        **head,
        "quiz": {**_quiz_public(q), "description_text": etl.strip_html(q.get("description") or "", max_chars=3000)},
        "attempts": [_qsub_public(s) for s in subs],
        "in_progress": next((_qsub_public(s) for s in subs if _s(s.get("workflow_state")) == "untaken"), None),
    }


def _question_public(qq: dict[str, Any]) -> dict[str, Any]:
    return {
        "question_id": qq.get("id"),
        "position": qq.get("position"),
        "type": _s(qq.get("question_type")),
        "text": etl.strip_html(qq.get("question_text") or "", max_chars=3000),
        "choices": [
            {"answer_id": a.get("id"), "text": etl.strip_html(a.get("html") or a.get("text") or "", max_chars=500), **({"blank": a.get("blank_id")} if a.get("blank_id") else {})}
            for a in (qq.get("answers") or [])
            if isinstance(a, dict)
        ],
        "matches": [{"match_id": m.get("match_id"), "text": _s(m.get("text"))} for m in (qq.get("matches") or []) if isinstance(m, dict)],
        "saved_answer": qq.get("answer"),
        "flagged": bool(qq.get("flagged")),
    }


def _validate_answers(answers: Any) -> list[dict[str, Any]]:
    if isinstance(answers, dict):
        answers = [{"id": k, "answer": v} for k, v in answers.items()]
    if not isinstance(answers, list) or not answers:
        raise security.InputValidationError("answers는 [{question_id, answer}] 목록이나 {question_id: answer}로 줘.")
    out = []
    for a in answers:
        if not isinstance(a, dict):
            raise security.InputValidationError("answers 항목은 {question_id, answer} 형태야.")
        qid = _s(a.get("question_id", a.get("id")))
        if not _ID_RE.fullmatch(qid):
            raise security.InputValidationError(f"문항 번호가 올바르지 않아: {qid}")
        ans = a.get("answer")
        if not isinstance(ans, (str, int, float, list, dict)) or ans is True or ans is False:
            raise security.InputValidationError(f"문항 {qid}의 답 형식을 알아보지 못했어.")
        if len(json.dumps(ans, ensure_ascii=False)) > 100_000:
            raise security.InputValidationError(f"문항 {qid}의 답이 너무 길어.")
        out.append({"id": int(qid), "answer": ans})
    return out


def _screen_proctoring(c: Any, cid: Any, qid: Any) -> bool | None:
    """Does eTL's quiz screen put a proctoring / pre-exam consent / exam-browser step before the
    'take quiz' button? eTL's own script (LearningX `custom.cheating-prevention`) GETs this fragment
    for students: empty or an error leaves the button as is; any content means it gates the button
    behind AI proctoring, the exam browser or consent boxes. None: the fragment couldn't be read."""
    q = urllib.parse.urlencode({"user_agent": _UA, "locale": "ko"})
    got = _screen(c, f"learningx/courses/{cid}/quizzes/{qid}/cheating-prevention/prep?{q}")
    if got is None:
        return None
    status, text = got
    if status != 200:
        return False
    return bool(text.strip())


def etl_quiz_act(
    course: str,
    quiz: str,
    *,
    action: str,
    answers: Any = None,
    access_code: str = "",
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Take a quiz: `start` an attempt, read its `questions`, `answer` (save), `submit` (hand in)."""
    act = _s(action).lower()
    if act not in QUIZ_ACTIONS:
        raise security.InputValidationError(f"action은 {', '.join(QUIZ_ACTIONS)} 중 하나야.")
    c = _client(client)
    crs = _course(c, course)
    cid = crs["course_id"]
    qs, note = _quiz_list(c, cid)
    if not qs:
        raise security.InputValidationError(note or "이 과목에 퀴즈가 없어.")
    q = _match_one(qs, quiz, key="title", label="퀴즈", kind="퀴즈")
    qp = _quiz_public(q)
    subs = _my_quiz_submissions(c, cid, q["id"])
    live = next((s for s in subs if _s(s.get("workflow_state")) == "untaken"), None)
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "action": act,
        "course": {"course_id": cid, "name": crs.get("name")},
        "quiz": qp,
        "in_progress": _qsub_public(live) if live else None,
    }
    result.update(request_verified=False, verify_note=UNVERIFIED_NOTE)
    code = _s(access_code)
    if qp["one_question_at_a_time"]:
        # Canvas refuses a student's question list for such quizzes ("Cannot receive one question at a
        # time questions in the API"): starting here would only start the clock.
        result.update(
            ok=False,
            status="not_allowed",
            problems=["이 퀴즈는 '한 번에 한 문제씩' 설정이라 eTL이 이 도구에 문항을 주지 않아. 학교 화면에서 응시해야 해."],
            message="아무것도 보내지 않았어.",
        )
        return result
    if act == "start":
        problems = []
        if qp["locked"]:
            problems.append(f"지금은 퀴즈를 볼 수 없어: {qp['lock_reason'] or '잠겨 있어'}")
        done = [s for s in subs if _s(s.get("workflow_state")) in ("complete", "pending_review")]
        if qp["allowed_attempts"] and len(done) >= qp["allowed_attempts"] and not live:
            problems.append(f"응시 가능 횟수({qp['allowed_attempts']}번)를 다 썼어.")
        if qp["needs_access_code"] and not code:
            problems.append("이 퀴즈는 접근 코드(access_code)가 필요해.")
        if qp["needs_lockdown_browser"]:
            problems.append("이 퀴즈는 시험 전용 브라우저로만 볼 수 있어. 학교 화면(전용 브라우저)에서 응시해야 해.")
        if not live and not problems:
            proctor = _screen_proctoring(c, cid, q["id"])
            if proctor is None:
                problems.append(
                    "학교 퀴즈 화면의 시험 감독·응시 전 동의 절차가 있는지 확인하지 못해서 시작하지 않았어. 학교 화면에서 확인해 줘."
                )
            elif proctor:
                problems.append(
                    "이 퀴즈는 학교 화면에서 시험 감독(AI 감독·전용 브라우저)이나 응시 전 필수 동의를 거쳐야 시작돼. 그 절차를 건너뛸 수 없어서 학교 화면에서 응시해야 해."
                )
        if problems:
            result.update(ok=False, status="not_allowed", problems=problems, message="아무것도 보내지 않았어.")
            return result
        if qp["ip_limited"]:
            result["warnings"] = ["이 퀴즈는 교수자가 정한 네트워크(IP)에서만 응시돼. 다른 곳에서는 eTL이 거절해."]
        if live:
            result.update(status="already_started", message="이미 진행 중인 응시가 있어. `questions`로 문항을 봐.")
            return result
        if not execute:
            tl = f"시작하면 {qp['time_limit_min']}분 시간 제한이 바로 흘러." if qp["time_limit_min"] else "시간 제한은 없어."
            result.update(status="preview", message=f"응시를 시작할 준비가 됐어 (응시 횟수 1회 사용). {tl} 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 시작해.")
            return result
        resp = c.send("POST", f"api/v1/courses/{cid}/quizzes/{q['id']}/submissions", fields=[("access_code", code)] if code else [])
        started = ((resp or {}).get("quiz_submissions") or [{}])[0] if isinstance(resp, dict) else {}
        result.update(executed=True, status="started", in_progress=_qsub_public(started), message="응시를 시작했어. `questions`로 문항을 봐.")
        return result

    if not live:
        result.update(ok=False, status="not_started", message="진행 중인 응시가 없어. 먼저 `start`로 시작해.")
        return result
    sid = live["id"]
    if act == "questions":
        d = c.get(f"api/v1/quiz_submissions/{sid}/questions")
        qq = [_question_public(x) for x in ((d or {}).get("quiz_submission_questions") or []) if isinstance(x, dict)] if isinstance(d, dict) else []
        result.update(status="in_progress", questions=qq, question_count=len(qq),
                      answer_formats={
                          "multiple_choice_question / true_false_question": "answer_id (숫자)",
                          "multiple_answers_question": "[answer_id, ...]",
                          "short_answer_question / essay_question": "문자열",
                          "numerical_question / calculated_question": "숫자",
                          "matching_question": "[{\"answer_id\": .., \"match_id\": ..}]",
                          "fill_in_multiple_blanks_question": "{빈칸이름: 문자열}",
                          "multiple_dropdowns_question": "{빈칸이름: answer_id}",
                      })
        return result
    token = _s(live.get("validation_token"))
    attempt = live.get("attempt")
    if act == "answer":
        ans = _validate_answers(answers)
        result["answers"] = ans
        if not execute:
            result.update(status="preview", message=f"답 {len(ans)}개를 저장할 준비가 됐어 (제출은 아니야). 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 저장해.")
            return result
        if not token:
            raise RuntimeError("응시 확인값(validation_token)을 받지 못해 답을 저장하지 못했어.")
        body = {"attempt": attempt, "validation_token": token, "quiz_questions": ans}
        if code:
            body["access_code"] = code
        c.send("POST", f"api/v1/quiz_submissions/{sid}/questions", json_body=body)
        result.update(executed=True, status="saved", message=f"답 {len(ans)}개를 저장했어. 다 풀었으면 `submit`으로 제출해.")
        return result
    # submit
    if not execute:
        result.update(status="preview", message="응시를 제출(종료)할 준비가 됐어. 제출하면 이 응시는 더 못 고쳐. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 제출해.")
        return result
    if not token:
        raise RuntimeError("응시 확인값(validation_token)을 받지 못해 제출하지 못했어.")
    fields = [("attempt", str(attempt)), ("validation_token", token)] + ([("access_code", code)] if code else [])
    resp = c.send("POST", f"api/v1/courses/{cid}/quizzes/{q['id']}/submissions/{sid}/complete", fields=fields)
    fin = ((resp or {}).get("quiz_submissions") or [{}])[0] if isinstance(resp, dict) else {}
    result.update(executed=True, status="submitted", submission=_qsub_public(fin), message="응시를 제출했어.")
    return result


# ---------------------------------------------------------------------------
# Inbox (conversations)
# ---------------------------------------------------------------------------


def _conv_public(cv: dict[str, Any]) -> dict[str, Any]:
    return {
        "conversation_id": cv.get("id"),
        "subject": _s(cv.get("subject")),
        "course": _s(cv.get("context_name")),
        "with": [_s(p.get("name")) for p in (cv.get("participants") or []) if isinstance(p, dict)][:8],
        "last_at": etl.format_kst(cv.get("last_message_at") or cv.get("last_authored_message_at")),
        "last_message": etl.strip_html(cv.get("last_message") or "", max_chars=300),
        "unread": _s(cv.get("workflow_state")) == "unread",
        "message_count": cv.get("message_count"),
    }


def etl_inbox(*, conversation: Any = None, scope: str = "inbox", limit: int = 20, client: Any = None) -> dict[str, Any]:
    """List eTL inbox conversations, or read one conversation's messages."""
    c = _client(client)
    cid = _s(conversation)
    if cid:
        if not _ID_RE.fullmatch(cid):
            raise security.InputValidationError("대화 번호(conversation)는 숫자야.")
        cv = c.get(f"api/v1/conversations/{cid}")
        names = {p.get("id"): _s(p.get("name")) for p in (cv.get("participants") or []) if isinstance(p, dict)}
        msgs = [
            {
                "from": names.get(m.get("author_id"), ""),
                "at": etl.format_kst(m.get("created_at")),
                "text": etl.strip_html(m.get("body") or "", max_chars=3000),
                "files": [_s(a.get("display_name")) for a in (m.get("attachments") or []) if isinstance(a, dict)],
            }
            for m in (cv.get("messages") or [])
            if isinstance(m, dict)
        ]
        return {"ok": True, "conversation": _conv_public(cv), "messages": msgs}
    sc = _s(scope).lower() or "inbox"
    if sc not in ("inbox", "unread", "sent", "archived", "starred"):
        raise security.InputValidationError("scope는 inbox, unread, sent, archived, starred 중 하나야.")
    items = c.list(f"api/v1/conversations?scope={sc}&per_page=50", max_items=max(1, min(int(limit or 20), 100)))
    convs = [_conv_public(x) for x in items if isinstance(x, dict)]
    return {"ok": True, "scope": sc, "conversations": convs, "count": len(convs)}


_GROUP_TARGETS = {"teachers": "teachers", "교수": "teachers", "교수자": "teachers", "tas": "tas", "ta": "tas", "조교": "tas"}


def _resolve_recipients(c: Any, cid: Any, to: list[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for raw in to:
        t = _s(raw)
        if not t:
            continue
        grp = _GROUP_TARGETS.get(t.lower())
        if grp:
            out.append((f"course_{cid}_{grp}", "이 과목 " + ("교수자 전체" if grp == "teachers" else "조교 전체")))
            continue
        q = urllib.parse.quote(t)
        hits = c.list(f"api/v1/search/recipients?context=course_{cid}&search={q}&type=user&per_page=20", max_items=20)
        users = [h for h in hits if isinstance(h, dict) and str(h.get("id", "")).isdigit()]
        if _ID_RE.fullmatch(t):
            users = [u for u in users if str(u.get("id")) == t] or users
        exact = [u for u in users if _s(u.get("name")) == t]
        pick = exact if len(exact) == 1 else users
        if len(pick) != 1:
            if not pick:
                raise security.InputValidationError(f"이 과목에서 '{t}'에 맞는 사람을 찾지 못했어.")
            names = ", ".join(f"{_s(u.get('name'))} (ID: {u.get('id')})" for u in pick[:6])
            raise security.InputValidationError(f"'{t}'에 맞는 사람이 여러 명이야. ID로 지정해 줘: {names}")
        out.append((str(pick[0]["id"]), _s(pick[0].get("name"))))
    if not out:
        raise security.InputValidationError("받는 사람(to)을 줘: teachers(교수자), tas(조교), 이름 또는 사용자 ID.")
    return out


def _course_state(c: Any, cid: str) -> str:
    """A course's workflow_state ("completed" once concluded), "" when it can't be read."""
    try:
        d = c.get(f"api/v1/courses/{cid}")
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        return ""
    return _s(d.get("workflow_state")) if isinstance(d, dict) else ""


def etl_message(
    *,
    body: str,
    course: str = "",
    to: list[str] | None = None,
    subject: str = "",
    conversation: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Send an eTL inbox message to course members, or reply in a conversation. Preview unless `execute=True`."""
    text = (body or "").strip()
    if not text:
        raise security.InputValidationError("메시지 내용(body)을 줘.")
    if len(text) > 20000:
        raise security.InputValidationError("메시지가 너무 길어.")
    c = _client(client)
    conv = _s(conversation)
    result: dict[str, Any] = {
        "ok": True, "executed": False, "body": text, "request_verified": False, "verify_note": UNVERIFIED_NOTE,
    }
    concluded = "과목이 종료돼서 eTL이 이 과목의 메시지를 받지 않아 (학교 화면도 '종료된 과목'으로 거절해)."
    if conv:
        if not _ID_RE.fullmatch(conv):
            raise security.InputValidationError("대화 번호(conversation)는 숫자야.")
        cv = c.get(f"api/v1/conversations/{conv}")
        cvp = _conv_public(cv if isinstance(cv, dict) else {})
        result.update(mode="reply", conversation=cvp)
        m = re.fullmatch(r"course_(\d+)", _s((cv or {}).get("context_code")) if isinstance(cv, dict) else "")
        if m and _course_state(c, m.group(1)) == "completed":
            result.update(ok=False, status="not_allowed", problems=[concluded], message="아무것도 보내지 않았어.")
            return result
        if not execute:
            who = ", ".join(cvp.get("with") or []) or "대화 참여자"
            result.update(
                status="preview",
                message=f"답장을 보낼 준비가 됐어 (이 대화 참여자 전체에게 가: {who}). 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 보내.",
            )
            return result
        # eTL's reply form posts `body` (+ its own view fields) to add_message; with no `recipients[]`
        # the message goes to everyone already in the conversation (the screen's "reply all").
        c.send("POST", f"api/v1/conversations/{conv}/add_message", fields=[("body", text)])
        result.update(executed=True, status="sent", message="답장을 보냈어.")
        return result
    if not _s(course):
        raise security.InputValidationError("새 메시지는 과목(course)과 받는 사람(to)이 필요해.")
    crs = _course(c, course)
    cid = crs["course_id"]
    rec = _resolve_recipients(c, cid, list(to or []))
    subj = (subject or "").strip()[:255]
    result.update(mode="new", course={"course_id": cid, "name": crs.get("name")}, to=[n for _, n in rec], subject=subj)
    if _s(crs.get("workflow_state")) == "completed":
        result.update(ok=False, status="not_allowed", problems=[concluded], message="아무것도 보내지 않았어.")
        return result
    if not subj:
        result.update(ok=False, status="not_ready", message="제목(subject)을 줘.")
        return result
    if not execute:
        result.update(status="preview", message="메시지를 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 보내 (받는 사람마다 따로 보내져).")
        return result
    # eTL's compose form (conversations MessageFormDialog) with its "send an individual message to each
    # recipient" box ticked: group_conversation=true + bulk_message=1, user_note=0, the course as
    # context_code. Its `mode=async` is left out so eTL answers with the new conversations.
    fields = [("recipients[]", r) for r, _ in rec] + [
        ("subject", subj),
        ("body", text),
        ("context_code", f"course_{cid}"),
        ("group_conversation", "true"),
        ("bulk_message", "1"),
        ("user_note", "0"),
    ]
    resp = c.send("POST", "api/v1/conversations", fields=fields)
    ids = [x.get("id") for x in resp if isinstance(x, dict)] if isinstance(resp, list) else []
    result.update(executed=True, status="sent", conversation_ids=ids, message="메시지를 보냈어.")
    return result
