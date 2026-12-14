"""
Logged-in 수강신청 site (`sugang.snu.ac.kr`): my lists and acts (`snu sugang my`, `snu sugang act`).

Reads (personal mode):
- 관심강좌, 장바구니, 예비장바구니, 수강신청내역, 예비수강신청내역 of the student's own account.

Acts (full mode only), every one previews by default and is sent only with `execute=True`:
- 관심강좌 담기·빼기, 장바구니·예비장바구니 담기·빼기, 수강신청·취소, 예비수강신청·취소.

수강신청 and 예비수강신청 need the site's security number (보안숫자, a small picture of digits). This
module never reads or bypasses it: it saves the picture, hands it back to the caller (a person or the
calling AI), and sends the digits it is given in the same site session.

The request shapes come from the site's own public search page scripts. Removal (`*_remove`, `cancel`)
uses the same endpoints with `workType=D`; that part is marked `verified: False` until it is seen on a
real logged-in page.

Logging in through this tool opens a new 수강신청 site session for the account; the site allows one
session per account, so a session open in the student's own browser is logged out.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import random
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import auth, paths, security, sugang
from .mysnu import _sso_fingerprint

SUGANG_ORIGIN = "https://sugang.snu.ac.kr"
SUGANG_HOST = "sugang.snu.ac.kr"
SUGANG_MAIN = f"{SUGANG_ORIGIN}/sugang/co/co010.action"
# The site's own login button posts its form to /SSOService.do, which relays to nsso.snu.ac.kr and back.
SSO_LOGIN_URL = f"{SUGANG_ORIGIN}/SSOService.do"
_SSO_RELAY_PATH = "/SSOService.do"
SESSION_PROBE_PATH = "/sugang/cc/cc210.action"
SESSION_RENEW_PATH = "/sugang/session/sessionRenewal.action"
SECURITY_IMAGE_PATH = "/sugang/ca/number.action"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_IMAGE_BYTES = 512 * 1024

RELOGIN_MESSAGE = (
    "로그인이 필요해. 서울대 통합 로그인(SSO) 세션이 없거나 만료돼서 수강신청 사이트에 들어가지 못했어. "
    "`snu auth login`으로 다시 로그인한 다음 `snu auth save`로 저장해 줘."
)
DUP_LOGIN_NOTE = (
    "수강신청 사이트는 한 계정에 한 세션만 허용해서, 이 도구가 로그인하면 브라우저에 열려 있던 수강신청 사이트는 로그아웃돼."
)

_SECURITY_CODE_RE = re.compile(r"^[0-9A-Za-z]{1,8}$")


class SessionExpired(Exception):
    """The site sent its login/main page (or a redirect) instead of the requested page."""


class SessionTakenOver(Exception):
    """The site said the session ended because the account logged in elsewhere (`ca201`)."""


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------


def _host_of(domain: str) -> str:
    return (domain or "").strip().lstrip(".").lower()


def _is_sugang_cookie(c: dict[str, Any]) -> bool:
    return _host_of(str(c.get("domain") or "")) == SUGANG_HOST


def _is_sso_host(host: str) -> bool:
    return host in ("sso.snu.ac.kr", "nsso.snu.ac.kr") or host.endswith(".nsso.snu.ac.kr")


def _wait_for_sugang(browser: Any, *, ticks: int = 25) -> str:
    wait_fn = getattr(browser, "wait", time.sleep)
    sso_ticks = 0
    for _ in range(ticks):
        cur = browser.get_url() or ""
        parsed = urllib.parse.urlparse(cur)
        host = (parsed.hostname or "").lower()
        if _is_sso_host(host):
            sso_ticks += 1
            if host != "sso.snu.ac.kr" and auth._is_interactive_nsso_login_page(browser, cur, nsso_ticks=sso_ticks):
                raise auth.AuthRequiredError(RELOGIN_MESSAGE)
            if sso_ticks > 12:
                raise auth.AuthRequiredError(RELOGIN_MESSAGE)
            wait_fn(1.0)
            continue
        if parsed.scheme == "https" and host == SUGANG_HOST and sso_ticks and parsed.path != _SSO_RELAY_PATH:
            return cur
        wait_fn(1.0)
    raise auth.AuthRequiredError(RELOGIN_MESSAGE)


def _establish_cookies() -> list[dict[str, Any]]:
    """Open the 수강신청 site's SSO login in a headless browser with the saved SSO cookies."""
    from .adapters.browser import get_browser_adapter

    state_fp = paths.browser_state_file()
    if not state_fp.exists():
        raise auth.AuthRequiredError(RELOGIN_MESSAGE)
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
        try:
            if not browser.load_state(state_fp):
                raise auth.AuthRequiredError(RELOGIN_MESSAGE)
            browser.open_url(SSO_LOGIN_URL, wait_sec=3.0)
            _wait_for_sugang(browser)
            data_dir = paths.get_data_dir()
            data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=str(data_dir), prefix=".sugang_capture.", suffix=".tmp")
            os.close(fd)
            tmp_fp = Path(tmp_name)
            try:
                browser.save_state(tmp_fp)
                st = json.loads(tmp_fp.read_text(encoding="utf-8") or "{}")
            finally:
                try:
                    tmp_fp.unlink()
                except OSError:
                    pass
        finally:
            browser.close()
    cookies = [c for c in (st.get("cookies") or []) if isinstance(c, dict) and _is_sugang_cookie(c)]
    if not cookies:
        raise auth.AuthRequiredError(RELOGIN_MESSAGE)
    return cookies


def state_file() -> Path:
    return paths.get_data_dir() / "sugang_state.json"


def _cookie_from_dict(c: dict[str, Any]) -> http.cookiejar.Cookie | None:
    name = str(c.get("name") or "").strip()
    if not name or not _is_sugang_cookie(c):
        return None
    exp = c.get("expires")
    expires = int(exp) if isinstance(exp, (int, float)) and exp > 0 else None
    return http.cookiejar.Cookie(
        version=0, name=name, value=str(c.get("value") or ""), port=None, port_specified=False,
        domain=SUGANG_HOST, domain_specified=False, domain_initial_dot=False,
        path=str(c.get("path") or "/"), path_specified=True, secure=True, expires=expires,
        discard=expires is None, comment=None, comment_url=None, rest={}, rfc2109=False,
    )


class SugangClient:
    """A logged-in 수강신청 site session, cached in a `0600` file and reopened once through SSO when it ended."""

    def __init__(
        self,
        *,
        establish: Callable[[], list[dict[str, Any]]] | None = None,
        transport: Callable[..., tuple[int, str, bytes, str]] | None = None,
    ) -> None:
        self._establish = establish or _establish_cookies
        self._transport = transport
        self.jar = http.cookiejar.CookieJar()
        self._loaded = False
        self.opened_new_session = False

    # -- cookies -----------------------------------------------------------
    def _set_cookies(self, cookies: list[dict[str, Any]]) -> None:
        self.jar.clear()
        for c in cookies:
            ck = _cookie_from_dict(c)
            if ck is not None:
                self.jar.set_cookie(ck)
        if not any(ck.name == "enter" for ck in self.jar):
            ck = _cookie_from_dict({"domain": SUGANG_HOST, "name": "enter", "value": "Y", "path": "/"})
            if ck is not None:
                self.jar.set_cookie(ck)

    def _cookies(self) -> list[dict[str, Any]]:
        return [
            {"domain": SUGANG_HOST, "name": ck.name, "value": ck.value or "", "path": ck.path or "/",
             "expires": ck.expires or -1, "secure": True}
            for ck in self.jar
        ]

    def _save(self) -> None:
        try:
            paths.write_private_json(
                state_file(),
                {
                    "sso_fingerprint": _sso_fingerprint(paths.browser_state_file()),
                    "saved_at": int(time.time()),
                    "cookies": self._cookies(),
                },
            )
        except Exception:
            pass

    def drop(self) -> None:
        self.jar.clear()
        self._loaded = False
        try:
            state_file().unlink()
        except OSError:
            pass

    def _load_cached(self) -> bool:
        cache = paths.read_private_json(state_file())
        if not isinstance(cache, dict):
            return False
        fp = _sso_fingerprint(paths.browser_state_file())
        if not fp or cache.get("sso_fingerprint") != fp:
            return False
        cookies = [c for c in (cache.get("cookies") or []) if isinstance(c, dict) and _is_sugang_cookie(c)]
        if not cookies:
            return False
        self._set_cookies(cookies)
        return True

    def ensure(self, *, fresh: bool = False) -> None:
        if self._loaded and not fresh:
            return
        if fresh or not self._load_cached():
            self._set_cookies(self._establish() or [])
            self.opened_new_session = True
            self._save()
        self._loaded = True

    # -- HTTP --------------------------------------------------------------
    def _send(self, method: str, path: str, form: dict[str, Any] | None, *, ajax: bool) -> tuple[int, str, bytes, str]:
        """Returns `(status, content_type, body, final_url)`."""
        url = f"{SUGANG_ORIGIN}{path}"
        headers = {
            "User-Agent": sugang.USER_AGENT,
            "Accept-Language": "ko-KR,ko;q=0.9",
            "Referer": SUGANG_MAIN,
        }
        data = None
        if form is not None:
            data = urllib.parse.urlencode({k: str(v) for k, v in form.items()}).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        if ajax:
            headers["X-Requested-With"] = "XMLHttpRequest"
            headers["Accept"] = "application/json, text/javascript, */*; q=0.01"
        if self._transport is not None:
            return self._transport(method, url, data, headers, self.jar)
        opener = security.build_safe_opener(
            urllib.request.HTTPCookieProcessor(self.jar), require_https=True, allowed_hosts={SUGANG_HOST},
        )
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=20) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                return resp.status, resp.headers.get("Content-Type", ""), raw, resp.geturl() or url
        except security.SecurityPolicyError:
            raise SessionExpired() from None  # sent away from the site (to a login page)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"수강신청 사이트가 HTTP {e.code}로 응답했어.") from None
        except urllib.error.URLError as e:
            reason = security.sanitize_error_text(str(getattr(e, "reason", e)))
            raise RuntimeError(f"수강신청 사이트에 연결하지 못했어: {reason}") from None

    def _request(self, method: str, path: str, form: dict[str, Any] | None = None, *, ajax: bool = False) -> tuple[str, bytes]:
        status, ctype, raw, final_url = self._send(method, path, form, ajax=ajax)
        if status in (301, 302, 303, 307, 308):
            raise SessionExpired()
        final = urllib.parse.urlparse(final_url or "")
        if (final.hostname or "").lower() != SUGANG_HOST or final.path != urllib.parse.urlparse(path).path:
            raise SessionExpired()  # redirected to the main/login page: not logged in
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("수강신청 사이트 응답이 너무 커서 읽지 않았어.")
        self._save()
        return ctype, raw

    def page(self, path: str, form: dict[str, Any] | None = None) -> str:
        _ct, raw = self._request("POST" if form else "GET", path, form)
        return raw.decode("utf-8", "replace")

    def json(self, path: str, form: dict[str, Any]) -> dict[str, Any]:
        _ct, raw = self._request("POST", path, form, ajax=True)
        text = raw.decode("utf-8", "replace").strip()
        try:
            data = json.loads(text)
        except ValueError:
            raise SessionExpired() from None
        if not isinstance(data, dict):
            raise RuntimeError("수강신청 사이트 응답 형식을 알아보지 못했어.")
        return data

    def image(self) -> bytes:
        ctype, raw = self._request("GET", f"{SECURITY_IMAGE_PATH}?v={random.random():.16f}")
        if len(raw) > MAX_IMAGE_BYTES or not raw:
            raise RuntimeError("보안숫자 그림을 받지 못했어.")
        if _image_ext(raw) is None:
            raise SessionExpired()
        return raw

    def renew(self) -> None:
        try:
            self._request("POST", SESSION_RENEW_PATH, {}, ajax=True)
        except Exception:
            pass

    def call(self, fn: Callable[[], Any]) -> Any:
        """Run `fn` in a live session; reopen the session once through SSO if it ended."""
        self.ensure()
        try:
            return fn()
        except SessionExpired:
            self.drop()
        self.ensure(fresh=True)
        try:
            return fn()
        except SessionExpired:
            self.drop()
            raise auth.AuthRequiredError(RELOGIN_MESSAGE) from None


def _image_ext(raw: bytes) -> str | None:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if raw[:3] == b"\xff\xd8\xff":
        return ".jpg"
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return ".gif"
    return None


# ---------------------------------------------------------------------------
# Reads: my lists
# ---------------------------------------------------------------------------

LIST_KINDS: dict[str, dict[str, Any]] = {
    "interest": {"label": "관심강좌", "page": "/sugang/cc/cc210.action"},
    "cart": {"label": "장바구니", "page": "/sugang/ca/ca510.action", "tt": "/sugang/ca/ca510ttajax.action"},
    "precart": {"label": "예비장바구니", "page": "/sugang/ca/ca710.action", "tt": "/sugang/ca/ca710ttajax.action"},
    "registered": {"label": "수강신청내역", "page": "/sugang/ca/ca110.action"},
    "preregistered": {"label": "예비수강신청내역", "page": "/sugang/ca/ca210.action"},
}
_CODE_IN_TEXT_RE = re.compile(r"[A-Z0-9]{1,5}\.[0-9A-Z]{3,7}[A-Z]?")


def _strip_tags(html: str) -> str:
    html = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", "\n", html)
    html = re.sub(r"&nbsp;|&#160;", " ", html)
    return html


def _text_lines_with_codes(html: str, limit: int = 60) -> list[str]:
    lines = []
    for ln in _strip_tags(html).split("\n"):
        ln = re.sub(r"\s+", " ", ln).strip()
        if ln and _CODE_IN_TEXT_RE.search(ln) and ln not in lines:
            lines.append(ln[:200])
        if len(lines) >= limit:
            break
    return lines


def _parse_list_page(html: str) -> list[dict[str, Any]]:
    _total, _explicit, rows = sugang._parse_sugang_search_html_with_meta(html)
    keep = ("course_code", "section", "title", "classification", "professor", "department", "credits",
            "schedule", "enrolled", "quota", "remaining_seats", "cart_count", "is_full")
    return [{k: r.get(k) for k in keep} for r in rows]


def sugang_my(kind: str = "cart", *, client: Any = None) -> dict[str, Any]:
    """Read the student's own 관심강좌 / 장바구니 / 예비장바구니 / 수강신청내역 / 예비수강신청내역."""
    k = (kind or "").strip().lower()
    if k not in LIST_KINDS:
        raise security.InputValidationError(f"`kind`는 {', '.join(LIST_KINDS)} 중 하나여야 해.")
    spec = LIST_KINDS[k]
    c = client if client is not None else SugangClient()

    def _read() -> dict[str, Any]:
        out: dict[str, Any] = {"ok": True, "kind": k, "label": spec["label"]}
        if spec.get("tt"):
            data = c.json(spec["tt"], {"workType": "V"})
            items = []
            for r in data.get("LIST") or []:
                if not isinstance(r, dict):
                    continue
                items.append({
                    "course_code": str(r.get("sbjtCd") or "").strip(),
                    "section": str(r.get("ltNo") or "").strip(),
                    "title": str(r.get("sbjtNm") or "").strip(),
                    "time_code": str(r.get("ltTimeForTT") or "").strip(),
                })
            out["courses"] = items
            out["source"] = "시간표 비교 화면 자료"
            if items:
                return out
        html = c.page(spec["page"])
        rows = _parse_list_page(html)
        out["courses"] = rows
        out["source"] = "목록 화면"
        if not rows:
            lines = _text_lines_with_codes(html)
            if lines:
                out["page_lines"] = lines
                out["note"] = "목록 화면 구조를 알아보지 못해서, 과목번호가 있는 줄을 그대로 돌려줘."
        return out

    res = c.call(_read)
    res["count"] = len(res.get("courses") or [])
    if getattr(c, "opened_new_session", False):
        res["session_note"] = DUP_LOGIN_NOTE
    res["verified"] = False
    res["verified_note"] = "로그인한 목록 화면은 아직 실제 계정으로 확인하지 못한 구조로 읽어. 결과가 비면 사이트에서 직접 확인해 줘."
    return res


# ---------------------------------------------------------------------------
# Acts
# ---------------------------------------------------------------------------

ACTIONS: dict[str, dict[str, Any]] = {
    "interest_add": {"label": "관심강좌 담기", "path": "/sugang/cc/cc210InDelajax.action", "work": "I", "style": "interest", "verified": True},
    "interest_remove": {"label": "관심강좌 빼기", "path": "/sugang/cc/cc210InDelajax.action", "work": "D", "style": "interest", "verified": False},
    "cart_add": {"label": "장바구니 담기", "path": "/sugang/ca/ca501ajax.action", "work": "I", "style": "cart", "verified": True},
    "cart_remove": {"label": "장바구니 빼기", "path": "/sugang/ca/ca501ajax.action", "work": "D", "style": "cart", "verified": False},
    "precart_add": {"label": "예비장바구니 담기", "path": "/sugang/ca/ca701ajax.action", "work": "I", "style": "cart", "verified": True},
    "precart_remove": {"label": "예비장바구니 빼기", "path": "/sugang/ca/ca701ajax.action", "work": "D", "style": "cart", "verified": False},
    "register": {"label": "수강신청", "path": "/sugang/ca/ca101InDelajax.action", "work": "I", "style": "register", "code": True, "verified": True},
    "cancel": {"label": "수강신청 취소", "path": "/sugang/ca/ca101InDelajax.action", "work": "D", "style": "register", "verified": False},
    "preregister": {"label": "예비수강신청", "path": "/sugang/ca/ca201InDelajax.action", "work": "I", "style": "register", "code": True, "verified": True},
    "precancel": {"label": "예비수강신청 취소", "path": "/sugang/ca/ca201InDelajax.action", "work": "D", "style": "register", "verified": False},
}


def _build_form(action: str, course: dict[str, Any], *, security_code: str = "", repeat: str = " ") -> dict[str, str]:
    spec = ACTIONS[action]
    code, section = course["course_code"], course["section"]
    if spec["style"] == "register":
        form = {"sbjtCd": code, "ltNo": section, "workType": spec["work"], "check": "0", "repeat": repeat}
        if spec.get("code"):
            form["inputText"] = security_code
        return form
    if spec["style"] == "cart" and repeat == "C":
        return {"workType": spec["work"], "repeat": "C", "check": "0", "sbjtCd": code, "ltNo": section}
    sem = str(course.get("semester_code") or "")
    return {
        "workType": spec["work"],
        "check": "0",
        "openSchyy": str(course.get("year") or ""),
        "openShtmFg": sem[:10],
        "openDetaShtmFg": sem[10:20],
        "sbjtNm": str(course.get("title") or ""),
        "sbjtCd": code,
        "ltNo": section,
        "ltTimeForTT": "",
        "sbjtSubhCd": str(course.get("sub_code") or "000"),
    }


def _find_course(course: str, *, year: int | None, semester: str) -> dict[str, Any]:
    parsed, section, is_code = sugang._parse_course_spec(course)
    if not is_code:
        raise security.InputValidationError("신청·담기는 교과목번호와 분반으로 정확히 줘 (예: `4190.101(001)`).")
    res = sugang.sugang_search(course, year=year, semester=semester, limit=30)
    rows = [r for r in (res.get("courses") or []) if r["course_code"].upper() == parsed.upper()]
    if section:
        rows = [r for r in rows if r["section"] == section]
    if not rows:
        raise security.InputValidationError(
            f"'{course}' 강좌를 {res.get('year')}학년도 {res.get('semester_label')} 수강편람에서 못 찾았어."
        )
    if len(rows) > 1:
        secs = ", ".join(f"{r['course_code']}({r['section']}) {r['professor']}" for r in rows[:10])
        raise security.InputValidationError(f"분반이 여러 개야: {secs}. `과목번호(분반)`으로 하나를 정해 줘.")
    return rows[0]


def _interpret(style: str, data: dict[str, Any]) -> dict[str, Any]:
    """Map a site answer to `{"status": done|refused|needs_retake_confirmation|taken_over, "message": ...}`."""
    if style == "interest":
        d = data.get("DATA") if isinstance(data.get("DATA"), dict) else {}
        code = str(d.get("code") or "")
        if code in ("cc009", "cc00"):
            return {"status": "done", "code": code, "message": str(d.get("message") or "관심강좌에 저장했어.")}
        return {"status": "refused", "code": code, "message": str(d.get("message") or "사이트가 거절했어.")}
    if style == "cart" and str(data.get("code") or "") == "cc007":
        return {"status": "needs_retake_confirmation", "code": "cc007", "message": str(data.get("message") or "")}
    rst = data.get("RST") if isinstance(data.get("RST"), dict) else {}
    code = str(rst.get("code") or "")
    msg = str(rst.get("msg") or "")
    success = str(rst.get("success") or "")
    if code == "cc007" and success != "Y":
        return {"status": "needs_retake_confirmation", "code": code, "message": msg}
    if code == "ca201":
        return {"status": "taken_over", "code": code, "message": msg}
    if success == "Y":
        return {"status": "done", "code": code, "message": msg}
    return {"status": "refused", "code": code, "message": msg or "사이트가 거절했어."}


def _save_security_image(raw: bytes) -> Path:
    ext = _image_ext(raw) or ".png"
    d = paths.downloads_dir()
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    for old in d.glob("sugang_security_code_*"):
        try:
            if time.time() - old.stat().st_mtime > 600:
                old.unlink()
        except OSError:
            pass
    fp = d / f"sugang_security_code_{int(time.time())}{ext}"
    fd = os.open(str(fp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return fp


def sugang_act(
    action: str,
    course: str,
    *,
    year: int | None = None,
    semester: str = "",
    execute: bool = False,
    security_code: str = "",
    confirm_retake: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Preview (default) or send one 수강신청 site act for one course section."""
    act = (action or "").strip().lower()
    if act not in ACTIONS:
        raise security.InputValidationError(f"`action`은 {', '.join(ACTIONS)} 중 하나여야 해.")
    spec = ACTIONS[act]
    code_in = (security_code or "").strip()
    if code_in and not _SECURITY_CODE_RE.fullmatch(code_in):
        raise security.InputValidationError("보안숫자(`security_code`)는 그림에 보이는 숫자만 1~8자로 줘.")

    target = _find_course(course, year=year, semester=semester)
    course_view = {
        k: target.get(k)
        for k in ("course_code", "section", "title", "professor", "credits", "schedule", "classification",
                  "enrolled", "quota", "remaining_seats", "is_full", "year", "semester_label")
    }
    base: dict[str, Any] = {
        "ok": True,
        "action": act,
        "action_label": spec["label"],
        "course": course_view,
        "request_verified": spec["verified"],
    }
    warnings: list[str] = []
    if act in ("register", "preregister", "cart_add", "precart_add") and target.get("is_full"):
        warnings.append("지금 정원이 다 찬 강좌야. 신청은 거절될 수 있어.")
    if not spec["verified"]:
        warnings.append(
            "이 동작의 요청 모양(workType=D)은 사이트 공개 화면에서 확인하지 못한 추정이야. 실행하면 사이트 답을 그대로 돌려줘."
        )

    if not execute:
        form = _build_form(act, target, security_code="<보안숫자>" if spec.get("code") else "")
        base.update({
            "status": "preview",
            "sent": False,
            "would_send": {"url": f"{SUGANG_ORIGIN}{spec['path']}", "form": form},
            "next": "실제로 보내려면 같은 값에 `execute=true`(명령어는 `--execute`)를 더해 다시 불러."
            + (" 수강신청·예비수강신청은 먼저 보안숫자 그림을 받아 숫자를 `security_code`로 넘겨야 해." if spec.get("code") else ""),
            "notes": [DUP_LOGIN_NOTE, "수강신청 기간이 아니거나 취소여석 시간 직전 10분에는 사이트가 신청·취소를 막아."],
        })
        if warnings:
            base["warnings"] = warnings
        return base

    c = client if client is not None else SugangClient()

    if spec.get("code") and not code_in:
        raw = c.call(c.image)
        fp = _save_security_image(raw)
        base.update({
            "status": "needs_security_code",
            "sent": False,
            "security_code_image": str(fp),
            "images": [str(fp)],
            "next": "그림에 보이는 숫자를 읽어서 같은 값에 `security_code`를 더해 다시 불러. 같은 세션에서만 맞으니 10분 안에 해 줘.",
        })
        if getattr(c, "opened_new_session", False):
            base["session_note"] = DUP_LOGIN_NOTE
        if warnings:
            base["warnings"] = warnings
        return base

    def _send(repeat: str) -> dict[str, Any]:
        c.ensure()
        return c.json(spec["path"], _build_form(act, target, security_code=code_in, repeat=repeat))

    c.ensure()
    had_session = not getattr(c, "opened_new_session", False)
    try:
        data = _send(" ")
    except SessionExpired:
        c.drop()
        if spec.get("code"):
            c.ensure(fresh=True)
            raw = c.call(c.image)
            fp = _save_security_image(raw)
            base.update({
                "status": "needs_security_code",
                "sent": False,
                "security_code_image": str(fp),
                "images": [str(fp)],
                "message": "수강신청 사이트 세션이 끝나서 보안숫자가 바뀌었어. 새 그림의 숫자로 다시 불러 줘.",
                "session_note": DUP_LOGIN_NOTE,
            })
            return base
        c.ensure(fresh=True)
        try:
            data = _send(" ")
        except SessionExpired:
            c.drop()
            raise auth.AuthRequiredError(RELOGIN_MESSAGE) from None
    result = _interpret(spec["style"], data)
    if result["status"] == "needs_retake_confirmation" and confirm_retake:
        try:
            data = _send("C")
        except SessionExpired:
            c.drop()
            raise auth.AuthRequiredError(RELOGIN_MESSAGE) from None
        result = _interpret(spec["style"], data)
        result["retake_confirmed"] = True
    if result["status"] == "taken_over":
        c.drop()
    base.update(result)
    base["sent"] = True
    base["ok"] = result["status"] == "done"
    if result["status"] == "needs_retake_confirmation":
        base["ok"] = True
        base["next"] = "사이트가 재이수(재수강) 확인을 물었어. 학생이 동의하면 `confirm_retake=true`를 더해 다시 불러."
    elif result["status"] == "taken_over":
        base["next"] = "다른 곳에서 같은 계정으로 로그인해서 이 세션이 끊겼어. 다시 부르면 새로 로그인해."
    if not had_session or getattr(c, "opened_new_session", False):
        base["session_note"] = DUP_LOGIN_NOTE
    if warnings:
        base["warnings"] = warnings
    return base
