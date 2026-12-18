"""
Logged-in 수강신청 site (`sugang.snu.ac.kr`): my lists and acts (`snu sugang my`, `snu sugang act`).

Reads (personal mode):
- 관심강좌, 장바구니, 예비장바구니, 수강신청내역, 예비수강신청내역 of the student's own account.

Acts (full mode only), every one previews by default and is sent only with `execute=True`:
- 관심강좌 담기·빼기, 장바구니·예비장바구니 담기·빼기, 수강신청·취소, 예비수강신청·취소.

Every request is built the way the site's own screen builds it (read from the pages' scripts):
- 담기 (관심강좌·장바구니·예비장바구니) send the whole `CC100` form of the 강좌검색 result page
  (`/sugang/cc/cc100InterfaceSrch.action`) as jQuery `.serialize()` would, with the course's row ticked and
  `workType=I`, to `cc210InDelajax` / `ca501ajax` / `ca701ajax`. The page is fetched and its form
  serialized here, so every field the site's screen sends is sent too.
- 수강신청·예비수강신청 send `{sbjtCd, ltNo, workType=I, check=0, inputText, repeat=" "}` to
  `ca101InDelajax` / `ca201InDelajax` (`repeat="C"` after the site's 재이수 question is accepted).
- 빼기 serialize the list page's own form (`CC210`, `CA510`, `CA710`) with the course's row ticked and
  `workType=D`, to the same ajax endpoints. 취소 is not ajax: the 수강신청내역 / 예비수강신청내역 page posts
  its `CA110` / `CA210` form with `workType=D` to `/sugang/ca/ca110.action` / `ca210.action`; the result
  is read back from the list.

None of these acts has been sent for real yet (`request_verified: False`).

수강신청 and 예비수강신청 need the site's security number (보안숫자, a small picture of digits). This
module never reads or bypasses it: it saves the picture, hands it back to the caller (a person or the
calling AI), and sends the digits it is given in the same site session.

Logging in through this tool opens a new 수강신청 site session for the account; the site allows one
session per account, so a session open in the student's own browser is logged out.
"""

from __future__ import annotations

import html as html_lib
import http.cookiejar
import json
import os
import random
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Sequence

from . import paths, security, sso, sugang

SUGANG_ORIGIN = "https://sugang.snu.ac.kr"
SUGANG_HOST = "sugang.snu.ac.kr"
SUGANG_MAIN = f"{SUGANG_ORIGIN}/sugang/co/co010.action"
SEARCH_RESULT_PATH = "/sugang/cc/cc100InterfaceSrch.action"
SEARCH_RESULT_URL = f"{SUGANG_ORIGIN}{SEARCH_RESULT_PATH}"
# The site's own login button posts its form to /SSOService.do, which relays to nsso.snu.ac.kr and back.
SSO_LOGIN_URL = f"{SUGANG_ORIGIN}/SSOService.do"
_SSO_RELAY_PATH = "/SSOService.do"
SESSION_PROBE_PATH = "/sugang/cc/cc210.action"
SESSION_RENEW_PATH = "/sugang/session/sessionRenewal.action"
SECURITY_IMAGE_PATH = "/sugang/ca/number.action"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_IMAGE_BYTES = 512 * 1024

RELOGIN_MESSAGE = sso.RELOGIN_MESSAGE
DUP_LOGIN_NOTE = (
    "수강신청 사이트는 한 계정에 한 세션만 허용해서, 이 도구가 로그인하면 브라우저에 열려 있던 수강신청 사이트는 로그아웃돼."
)

_SECURITY_CODE_RE = re.compile(r"^[0-9A-Za-z]{1,8}$")

# A form body: a dict, or a list of `(name, value)` pairs when a name repeats (as a screen form's does).
FormData = Any


def _enc(v: Any) -> str:
    # encodeURIComponent, with spaces as "+" (what jQuery.param / .serialize() send)
    return urllib.parse.quote("" if v is None else str(v), safe="-_.!~*'()").replace("%20", "+")


def encode_form(form: FormData) -> str:
    items = form.items() if isinstance(form, dict) else form
    return "&".join(f"{_enc(k)}={_enc(v)}" for k, v in items)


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


def _establish_cookies() -> list[dict[str, Any]]:
    """A new course-registration session, handed over from the saved SSO login without a browser."""
    cookies = [c for c in sso.enter(sso.SUGANG) if _is_sugang_cookie(c)]
    if not cookies:
        sso.lost(sso.SUGANG.name, "세션을 받지 못했어")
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
        self._login = sso.current()  # the login this action belongs to (shared within one command)
        self._establish = establish or _establish_cookies
        self._transport = transport
        self.jar = http.cookiejar.CookieJar()
        self._loaded = False
        self.opened_new_session = False
        self._opened_from = ""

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
        opened_from = self._opened_from

        def write() -> None:
            paths.write_private_json(
                state_file(),
                {"sso_fingerprint": opened_from, "saved_at": int(time.time()), "cookies": self._cookies()},
            )

        try:
            sso.save_if_same(opened_from, write)  # not tied to a login saved while the site opened
        except Exception:
            pass

    def drop(self) -> None:
        self.jar.clear()
        self._loaded = False
        sso.drop_if_same(state_file(), self._login.fp)

    def _load_cached(self) -> bool:
        cache = paths.read_private_json(state_file())
        if not isinstance(cache, dict):
            return False
        fp = self._login.hold()
        if not fp or cache.get("sso_fingerprint") != fp:
            return False
        cookies = [c for c in (cache.get("cookies") or []) if isinstance(c, dict) and _is_sugang_cookie(c)]
        if not cookies:
            return False
        self._set_cookies(cookies)
        # cookies the site swaps during this run are saved back under the same login
        self._opened_from = fp
        return True

    def ensure(self, *, fresh: bool = False) -> None:
        if self._loaded and not fresh:
            return
        if fresh or not self._load_cached():
            self._opened_from = self._login.hold()
            with self._login.active():  # entered with this action's login, whatever was saved since
                cookies = self._establish() or []
            self._set_cookies(cookies)
            self.opened_new_session = True
            self._save()
        self._loaded = True

    # -- HTTP --------------------------------------------------------------
    def _send(
        self, method: str, path: str, form: FormData | None, *, ajax: bool, referer: str = "",
    ) -> tuple[int, str, bytes, str]:
        """Returns `(status, content_type, body, final_url)`."""
        url = f"{SUGANG_ORIGIN}{path}"
        headers = {
            "User-Agent": sugang.USER_AGENT,
            "Accept-Language": "ko-KR,ko;q=0.9",
            "Referer": referer or SUGANG_MAIN,
        }
        data = None
        if form is not None:
            data = encode_form(form).encode("utf-8")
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

    def _request(
        self, method: str, path: str, form: FormData | None = None, *, ajax: bool = False, referer: str = "",
    ) -> tuple[str, bytes]:
        status, ctype, raw, final_url = self._send(method, path, form, ajax=ajax, referer=referer)
        if status in (301, 302, 303, 307, 308):
            raise SessionExpired()
        final = urllib.parse.urlparse(final_url or "")
        if (final.hostname or "").lower() != SUGANG_HOST or final.path != urllib.parse.urlparse(path).path:
            raise SessionExpired()  # redirected to the main/login page: not logged in
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("수강신청 사이트 응답이 너무 커서 읽지 않았어.")
        self._save()
        return ctype, raw

    def page(self, path: str, form: FormData | None = None, *, referer: str = "") -> str:
        _ct, raw = self._request("POST" if form else "GET", path, form, referer=referer)
        return raw.decode("utf-8", "replace")

    def json(self, path: str, form: FormData, *, referer: str = "") -> dict[str, Any]:
        """An ajax call the way the site's `AjaxUtils.sendAjax` / `$.ajax` makes it (POST, form-encoded)."""
        _ct, raw = self._request("POST", path, form, ajax=True, referer=referer)
        text = raw.decode("utf-8", "replace").strip()
        try:
            data = json.loads(text)
        except ValueError:
            raise SessionExpired() from None
        if not isinstance(data, dict):
            raise RuntimeError("수강신청 사이트 응답 형식을 알아보지 못했어.")
        if str(data.get("status") or "") == "N":  # AjaxUtils.loginJson: 세션만료
            raise SessionExpired()
        return data

    def image(self, *, referer: str = "") -> bytes:
        ctype, raw = self._request("GET", f"{SECURITY_IMAGE_PATH}?v={random.random():.16f}", referer=referer)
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
            sso.lost(sso.SUGANG.name, "새로 들어가도 세션이 바로 끊겼어")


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
    "cart": {"label": "장바구니", "page": "/sugang/ca/ca510.action"},
    "precart": {"label": "예비장바구니", "page": "/sugang/ca/ca710.action"},
    "registered": {"label": "수강신청내역", "page": "/sugang/ca/ca110.action"},
    "preregistered": {"label": "예비수강신청내역", "page": "/sugang/ca/ca210.action"},
}
# Every list page carries a hidden course-detail pane whose blank code reads "000.000 000" (seen live);
# with that left out, a list page with no course code on it is an empty list.
_PLACEHOLDER_CODE_RE = re.compile(r"^0{3}\.0{3}\b")
_CODE_IN_VALUE_RE = re.compile(r'value="([A-Z0-9]{1,5}\.[0-9A-Z]{3,7}[A-Z]?)"')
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
        html = c.page(spec["page"])
        rows = _parse_list_page(html)
        out["courses"] = rows
        out["source"] = "목록 화면"
        if not rows:
            lines = [ln for ln in _text_lines_with_codes(html) if not _PLACEHOLDER_CODE_RE.match(ln)]
            for code in _CODE_IN_VALUE_RE.findall(html):  # codes kept only in form fields
                if code not in lines:
                    lines.append(code)
            if lines:
                out["page_lines"] = lines[:60]
                out["note"] = "목록 화면 구조를 알아보지 못해서, 과목번호가 있는 줄을 그대로 돌려줘."
            elif 'class="course-info-list"' in html:
                out["note"] = f"{spec['label']} 목록이 비어 있어."
            else:
                raise SessionExpired()  # not a list page at all (the logged-out site redirects instead)
        return out

    res = c.call(_read)
    res["count"] = len(res.get("courses") or [])
    if getattr(c, "opened_new_session", False):
        res["session_note"] = DUP_LOGIN_NOTE
    res["verified"] = False
    res["verified_note"] = (
        "로그인과 빈 목록 화면은 실제 계정으로 확인했어. 강좌가 들어 있는 목록은 강좌 검색과 같은 화면 구조로 "
        "읽는데 아직 실제로는 확인하지 못했어. 결과가 이상하면 사이트에서 직접 확인해 줘."
    )
    return res


# ---------------------------------------------------------------------------
# Screen forms: a page's <form> serialized the way a browser and jQuery `.serialize()` do
# ---------------------------------------------------------------------------

_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "keygen", "link", "meta", "param", "source",
    "track", "wbr",
})
_SUBMITTABLE_TAGS = frozenset({"input", "select", "textarea", "keygen"})
_SUBMITTER_TYPES = frozenset({"submit", "button", "image", "reset", "file"})
_BLOCK_CLOSES_P = frozenset({
    "address", "article", "aside", "blockquote", "div", "dl", "fieldset", "footer", "form", "h1", "h2", "h3",
    "h4", "h5", "h6", "header", "hr", "nav", "ol", "p", "pre", "section", "table", "ul",
})
_LSN_MAIN_NAME = "lsnTmtablFormaSmryCtnt_main"
_LSN_HIDDEN_PREFIX = "lsnTmtablFormaSmryCtnt_hidden_"
# The list pages' own load script that fills each row's hidden 강의시간 value (수강신청내역, 관심강좌, ...).
_LSN_SCRIPT_MARK = "span[name='lsnTmtablFormaSmryCtnt_main']"


class FormControl:
    __slots__ = ("tag", "name", "type", "value", "checked", "disabled", "attrs", "parent", "owner",
                 "form_attr", "options", "multiple", "text")

    def __init__(self, tag: str, attrs: dict[str, str], parent: int, owner: int | None) -> None:
        self.tag = tag
        self.attrs = attrs
        self.name = attrs.get("name", "")
        default_type = "submit" if tag == "button" else ("select-one" if tag == "select" else "text")
        self.type = (attrs.get("type") or default_type).strip().lower() if tag in ("input", "button") else default_type
        if tag == "textarea":
            self.type = "textarea"
        self.value: str | None = attrs.get("value")
        self.checked = "checked" in attrs
        self.disabled = "disabled" in attrs
        self.parent = parent
        self.owner = owner
        self.form_attr = attrs.get("form")
        self.options: list[dict[str, Any]] = []
        self.multiple = "multiple" in attrs
        if self.multiple:
            self.type = "select-multiple"
        self.text = ""

    def current_values(self) -> list[str]:
        """What jQuery's `.val()` gives for this control (several for a multi-select)."""
        if self.tag == "select":
            opts = self.options
            chosen = [o for o in opts if o["selected"]]
            if not self.multiple:
                if chosen:
                    chosen = [chosen[-1]]  # in a single select the last `selected` option wins
                else:
                    size_s = (self.attrs.get("size") or "").strip()
                    if (int(size_s) if size_s.isdigit() else 0) <= 1:
                        first = next((o for o in opts if not o["disabled"]), None)
                        chosen = [first] if first else []
            out = []
            for o in chosen:
                if o["disabled"]:
                    continue
                v = o["value"] if o["value"] is not None else " ".join(o["text"].split())
                out.append(v)
            return out
        if self.tag == "textarea":
            t = self.text[1:] if self.text.startswith("\n") else self.text
            return [t if self.value is None else self.value]
        if self.type in ("checkbox", "radio"):
            return [self.value if self.value is not None else "on"]
        return [self.value or ""]


class ScreenForm:
    """One `<form>` of a page: its listed controls in tree order."""

    def __init__(self, page: "ScreenPage", index: int) -> None:
        self.page = page
        self.index = index
        self.meta = page.forms[index]
        self.controls = [c for c in page.controls if c.owner == index]

    def named(self, name: str) -> list[FormControl]:
        return [c for c in self.controls if c.name == name]

    def set(self, name: str, value: str) -> None:
        found = self.named(name)
        if len(found) != 1:
            raise RuntimeError(f"화면 폼에서 `{name}` 칸이 {len(found)}개라서 값을 정하지 못했어.")
        found[0].value = value

    def pairs(self) -> list[tuple[str, str]]:
        """`$(form).serialize()`: successful controls in order, as `(name, value)` pairs."""
        out: list[tuple[str, str]] = []
        for c in self.controls:
            if not c.name or c.disabled or c.tag not in _SUBMITTABLE_TAGS:
                continue
            if c.type in _SUBMITTER_TYPES:
                continue
            if c.type in ("checkbox", "radio") and not c.checked:
                continue
            for v in c.current_values():
                out.append((c.name, re.sub(r"\r?\n", "\r\n", v)))
        return out


class ScreenPage(HTMLParser):
    """The forms of one HTML page, each control owned by the form an HTML parser gives it.

    Follows the parts of the HTML parsing rules that decide form ownership on these pages: a `<form>`
    inside an open form is dropped (its controls belong to the outer form); `</form>` closes only the
    form itself, and controls after it belong to the nearest form element still around them.
    """

    def __init__(self, html_text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, str]] = []
        self.controls: list[FormControl] = []
        self._stack: list[list[Any]] = []  # [tag, element id, form ancestor, is form element]
        self._fp: int | None = None
        self._next_id = 1
        self._select: FormControl | None = None
        self._option: dict[str, Any] | None = None
        self._textarea: FormControl | None = None
        self._spans: dict[int, list[str]] = {}  # element id -> [span id, text]
        self.lsn_texts: list[tuple[str, str]] = []
        self.raw = html_text
        self.feed(html_text)
        self.close()
        for c in self.controls:
            if c.form_attr is not None:
                c.owner = next((i for i, f in enumerate(self.forms) if f.get("id") == c.form_attr), None)

    # -- tree ----------------------------------------------------------------
    def _top_form(self) -> int | None:
        return self._stack[-1][2] if self._stack else None

    def _push(self, tag: str, form: int | None, *, is_form: bool = False) -> int:
        eid = self._next_id
        self._next_id += 1
        self._stack.append([tag, eid, form, is_form])
        return eid

    def _closed(self, entry: list[Any]) -> None:
        tag, eid = entry[0], entry[1]
        if tag == "select":
            self._select = None
            self._option = None
        elif tag == "option":
            self._option = None
        elif tag == "textarea":
            self._textarea = None
        span = self._spans.pop(eid, None)
        if span is not None:
            self.lsn_texts.append((span[0], span[1]))

    def _pop_to(self, index: int) -> None:
        while len(self._stack) > index:
            self._closed(self._stack.pop())

    def _open_index(self, tag: str, stop: tuple[str, ...] = ()) -> int | None:
        for i in range(len(self._stack) - 1, -1, -1):
            t = self._stack[i][0]
            if t == tag:
                return i
            if t in stop:
                return None
        return None

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)  # `<div/>` is just a start tag in HTML

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a: dict[str, str] = {}
        for k, v in attrs:
            if k not in a:  # the first of a repeated attribute counts
                a[k] = "" if v is None else v
        if tag == "form":
            if self._fp is not None:
                return  # a form inside an open form is dropped
            self.forms.append({"id": a.get("id", ""), "name": a.get("name", ""), "action": a.get("action", "")})
            self._fp = len(self.forms) - 1
            self._push("form", self._fp, is_form=True)
            return
        # implied end tags that matter for which element is a control's parent
        if tag in ("option", "optgroup") and self._stack and self._stack[-1][0] == "option":
            self._pop_to(len(self._stack) - 1)
        elif tag == "li":
            i = self._open_index("li", ("ul", "ol", "div", "table"))
            if i is not None:
                self._pop_to(i)
        elif tag in ("td", "th"):
            i = self._open_index("td", ("tr", "table"))
            j = self._open_index("th", ("tr", "table"))
            k = max(x for x in (i, j, -1) if x is not None)
            if k >= 0:
                self._pop_to(k)
        elif tag == "tr":
            i = self._open_index("tr", ("table",))
            if i is not None:
                self._pop_to(i)
        if tag in _BLOCK_CLOSES_P:
            i = self._open_index("p", ("div", "td", "th", "table", "button", "li"))
            if i is not None:
                self._pop_to(i)

        parent = self._stack[-1][1] if self._stack else 0
        ancestor_form = self._top_form()
        owner = self._fp if self._fp is not None else ancestor_form
        if tag in ("input", "select", "textarea", "button", "keygen"):
            c = FormControl(tag, a, parent, owner)
            self.controls.append(c)
            if tag == "select":
                self._select = c
            elif tag == "textarea":
                self._textarea = c
        elif tag == "option" and self._select is not None:
            opt = {"value": a.get("value"), "selected": "selected" in a, "disabled": "disabled" in a, "text": ""}
            self._select.options.append(opt)
            self._option = opt
        if tag in _VOID_TAGS:
            return
        eid = self._push(tag, ancestor_form)
        if a.get("name") == _LSN_MAIN_NAME and a.get("id"):
            self._spans[eid] = [a["id"], ""]

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            node, self._fp = self._fp, None
            if node is None:
                return
            for i in range(len(self._stack) - 1, -1, -1):
                if self._stack[i][3] and self._stack[i][2] == node:
                    self._closed(self._stack.pop(i))  # only the form leaves; what is open inside stays
                    break
            return
        i = self._open_index(tag)
        if i is not None:
            self._pop_to(i)

    def handle_data(self, data: str) -> None:
        if self._option is not None:
            self._option["text"] += data
        if self._textarea is not None:
            self._textarea.text += data
        for span in self._spans.values():
            span[1] += data

    # -- lookups --------------------------------------------------------------
    def form(self, key: str) -> ScreenForm | None:
        for i, f in enumerate(self.forms):
            if f.get("id") == key:
                return ScreenForm(self, i)
        for i, f in enumerate(self.forms):
            if f.get("name") == key:
                return ScreenForm(self, i)
        return None

    def control_by_id(self, element_id: str) -> FormControl | None:
        return next((c for c in self.controls if c.attrs.get("id") == element_id), None)

    def run_lsn_script(self) -> None:
        """The list pages' load script: each row's hidden 강의시간 value from the text shown beside it."""
        if _LSN_SCRIPT_MARK not in self.raw:
            return
        done: set[str] = set()
        for span_id, text in self.lsn_texts:
            if span_id in done or not span_id.startswith(_LSN_MAIN_NAME + "_"):
                continue
            done.add(span_id)
            target = self.control_by_id(_LSN_HIDDEN_PREFIX + span_id[len(_LSN_MAIN_NAME) + 1:])
            if target is not None:
                target.value = _lsn_time_string(text)


def _lsn_time_string(text: str) -> str:
    # split_target = "/" + text; drop line breaks and every space; split on "/"; 14 characters each;
    # repeated ones once; each followed by one space (the Korean screen)
    s = "/" + text
    s = re.sub(r"(\r\n\t|\n|\r\t)", "", s)
    s = re.sub(r"[\s\ufeff]", "", s)
    seen: list[str] = []
    for part in s.split("/"):
        part = part[:14]
        if part not in seen:
            seen.append(part)
    return "".join(p[:14] + " " for p in seen)


def _same_section(a: str, b: str) -> bool:
    a, b = (a or "").strip(), (b or "").strip()
    return a == b or a.replace("*", "") == b.replace("*", "")


def _row_ticks(form: ScreenForm) -> list[tuple[FormControl, str, str]]:
    """Each row's tick box (`check`) with the course code and section the row carries beside it."""
    ticks = [c for c in form.controls if c.name == "check" and c.type in ("checkbox", "radio")]
    out: list[tuple[FormControl, str, str]] = []
    for t in ticks:
        sibs = [c for c in form.controls if c.parent == t.parent and c is not t]

        def first(*names: str) -> str:
            for n in names:
                for c in sibs:
                    if c.name == n and (c.value or "").strip():
                        return (c.value or "").strip()
            return ""

        out.append((t, first("sbjtCd", "h_sbjtCd"), first("ltNo", "h_ltNo")))
    if ticks and not any(code for _t, code, _s in out):
        # no values beside the boxes: pair them with the form's course fields in order, when the counts agree
        for code_name, sec_name in (("sbjtCd", "ltNo"), ("h_sbjtCd", "h_ltNo")):
            codes, secs = form.named(code_name), form.named(sec_name)
            if len(codes) == len(ticks) == len(secs):
                return [(t, (c.value or "").strip(), (s.value or "").strip()) for t, c, s in zip(ticks, codes, secs)]
    return out


def _pick_row(form: ScreenForm, code: str, section: str) -> FormControl | None:
    hits = [(t, s) for t, c, s in _row_ticks(form) if c.upper() == code.upper() and (not section or _same_section(s, section))]
    if not hits:
        return None
    if len({s for _t, s in hits}) > 1:
        secs = ", ".join(sorted({s for _t, s in hits}))
        raise security.InputValidationError(f"목록에 {code} 분반이 여러 개야({secs}). `과목번호(분반)`으로 하나를 정해 줘.")
    return hits[0][0]


def _tick_only(form: ScreenForm, target: FormControl) -> None:
    for c in form.controls:
        if c.name == "check" and c.type in ("checkbox", "radio"):
            c.checked = c is target


_MSG_LITERAL_RE = re.compile(r"""(?:alert|MessageBox\.Alert)\(\s*(?:fnLocaleStr\(\s*)?(["'])((?:(?!\1).){1,300})\1""")


def _page_messages(after: str, before: str = "") -> list[str]:
    """Alert texts a page shows that the page before it did not (the site's answer to a submitted form)."""
    seen = {m.group(2) for m in _MSG_LITERAL_RE.finditer(before)}
    out: list[str] = []
    for m in _MSG_LITERAL_RE.finditer(after):
        msg = html_lib.unescape(m.group(2)).replace("\\n", " ").strip()
        if m.group(2) not in seen and msg and msg not in out:
            out.append(msg)
    return out[:5]


# ---------------------------------------------------------------------------
# Acts
# ---------------------------------------------------------------------------

UNVERIFIED_NOTE = "학교 화면 코드와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어."

ACTIONS: dict[str, dict[str, Any]] = {
    "interest_add": {
        "label": "관심강좌 담기", "path": "/sugang/cc/cc210InDelajax.action", "kind": "add", "reply": "interest",
        "screen": "강좌검색 결과 화면의 관심강좌 저장(fnCourseMark): CC100 폼 전체, workType=I",
    },
    "interest_remove": {
        "label": "관심강좌 빼기", "path": "/sugang/cc/cc210InDelajax.action", "kind": "remove", "reply": "interest_remove",
        "list": "interest", "form": "CC210",
        "screen": "관심강좌 화면의 삭제(fnDelete): CC210 폼 전체, workType=D",
    },
    "cart_add": {
        "label": "장바구니 담기", "path": "/sugang/ca/ca501ajax.action", "kind": "add", "reply": "cart",
        "screen": "강좌검색 결과 화면의 장바구니 담기(addCart): CC100 폼 전체, workType=I",
    },
    "cart_remove": {
        "label": "장바구니 빼기", "path": "/sugang/ca/ca501ajax.action", "kind": "remove", "reply": "rst",
        "list": "cart", "form": "CA510",
        "screen": "장바구니 화면의 삭제(deleteCart): CA510 폼 전체, workType=D",
    },
    "precart_add": {
        "label": "예비장바구니 담기", "path": "/sugang/ca/ca701ajax.action", "kind": "add", "reply": "cart",
        "screen": "강좌검색 결과 화면의 예비장바구니 담기(addPreCart): CC100 폼 전체, workType=I",
    },
    "precart_remove": {
        "label": "예비장바구니 빼기", "path": "/sugang/ca/ca701ajax.action", "kind": "remove", "reply": "rst",
        "list": "precart", "form": "CA710",
        "screen": "예비장바구니 화면의 삭제(deleteCart): CA710 폼 전체, workType=D",
    },
    "register": {
        "label": "수강신청", "path": "/sugang/ca/ca101InDelajax.action", "kind": "register", "reply": "rst", "code": True,
        "screen": "강좌검색 결과 화면의 수강신청(fnCourseApprove → listcrud)",
    },
    "cancel": {
        "label": "수강신청 취소", "path": "/sugang/ca/ca110.action", "kind": "cancel", "list": "registered", "form": "CA110",
        "screen": "수강신청내역 화면의 삭제(fnDelete): CA110 폼 전체를 workType=D로 화면 제출",
    },
    "preregister": {
        "label": "예비수강신청", "path": "/sugang/ca/ca201InDelajax.action", "kind": "register", "reply": "rst", "code": True,
        "screen": "강좌검색 결과 화면의 예비수강신청(fnCoursePreApprove → listcrud)",
    },
    "precancel": {
        "label": "예비수강신청 취소", "path": "/sugang/ca/ca210.action", "kind": "cancel", "list": "preregistered", "form": "CA210",
        "screen": "예비수강신청내역 화면의 삭제(fnDelete): CA210 폼 전체를 workType=D로 화면 제출",
    },
}
MAX_SEARCH_PAGES = 5


def _register_form(code: str, section: str, input_text: str, repeat: str) -> list[tuple[str, str]]:
    # param_save / param_save_01 of the search page, in its key order
    return [("sbjtCd", code), ("ltNo", section), ("workType", "I"), ("check", "0"), ("inputText", input_text),
            ("repeat", repeat)]


def _cart_retake_form(data: dict[str, Any], code: str, section: str) -> list[tuple[str, str]]:
    # addCartx / addPreCartx: repeatData from the site's own answer
    return [("workType", "I"), ("repeat", "C"), ("check", "0"),
            ("sbjtCd", str(data.get("sbjtCd") or code)), ("ltNo", str(data.get("ltNo") or section))]


def _fetch_search_result(form: dict[str, Any]) -> str:
    """The public 강좌검색 result page (the same CC100 form a logged-in screen has)."""
    return sugang._sugang_fetch(SEARCH_RESULT_PATH, form=form).decode("utf-8", "replace")


def _search_result_form(course: dict[str, Any], work_type: str) -> tuple[list[tuple[str, str]], dict[str, Any]]:
    """`$("#CC100").serialize()` of the search result page with this course's row ticked."""
    code, section = str(course["course_code"]), str(course.get("section") or "")
    sem = str(course.get("semester_code") or "")
    year = int(course.get("year") or 0)
    if not (code and section and year and len(sem) >= 20):
        raise RuntimeError("강좌의 학년도·학기를 알 수 없어서 강좌검색 화면을 다시 열지 못했어.")
    for page_no in range(1, MAX_SEARCH_PAGES + 1):
        html = _fetch_search_result(sugang._search_form(
            open_year=year, shtm_fg=sem[:10], deta_fg=sem[10:20], page=page_no, code_filter=code, name_filter="",
            professor="", course_type_code="", grade_year=None, available_only=False, extra_form=None,
        ))
        page = ScreenPage(html)
        form = page.form("CC100")
        if form is None:
            raise RuntimeError("강좌검색 결과 화면에서 CC100 폼을 찾지 못해서 보내지 않았어.")
        tick = _pick_row(form, code, section)
        if tick is not None:
            _tick_only(form, tick)
            form.set("workType", work_type)
            # the page's onload (fnInit) copies the searched code into the search box, which is in CC100
            boxes = form.named("hTotalSearch")
            if len(boxes) == 1:
                srch_cd, srch_nm = form.named("srchSbjtCd"), form.named("srchSbjtNm")
                cd = (srch_cd[0].value or "") if srch_cd else ""
                nm = (srch_nm[0].value or "") if srch_nm else ""
                boxes[0].value = cd if cd else nm
            return form.pairs(), {"page": page_no, "row": tick.value}
        if len(_row_ticks(form)) < 10:
            break
    raise security.InputValidationError(f"강좌검색 결과 화면에서 {code}({section}) 줄을 찾지 못해서 보내지 않았어.")


def _pairs_view(pairs: Sequence[tuple[str, str]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            out[k] = (out[k] if isinstance(out[k], list) else [out[k]]) + [v]
        else:
            out[k] = v
    return out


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


def _interpret(reply: str, data: dict[str, Any]) -> dict[str, Any]:
    """Map a site answer to `{"status": done|refused|needs_retake_confirmation|taken_over|answered, ...}`."""
    if str(data.get("status") or "") == "dup":  # AjaxUtils.loginJson: 이중접속
        return {"status": "taken_over", "code": "dup",
                "message": "같은 학번으로 다른 곳에서 로그인해서 이 연결이 끊겼어."}
    if reply == "interest":
        d = data.get("DATA") if isinstance(data.get("DATA"), dict) else {}
        code = str(d.get("code") or "")
        if code in ("cc009", "cc00"):
            return {"status": "done", "code": code, "message": str(d.get("message") or "관심강좌에 저장했어.")}
        return {"status": "refused", "code": code, "message": str(d.get("message") or "사이트가 거절했어.")}
    if reply == "interest_remove":
        # the screen says "삭제되었습니다" for any answer; the list is read again to see what happened
        return {"status": "answered", "code": "", "message": ""}
    if reply == "cart" and str(data.get("code") or "") == "cc007":
        return {"status": "needs_retake_confirmation", "code": "cc007", "message": str(data.get("message") or ""),
                "retake": {"sbjtCd": str(data.get("sbjtCd") or ""), "ltNo": str(data.get("ltNo") or "")}}
    rst = data.get("RST") if isinstance(data.get("RST"), dict) else {}
    code = str(rst.get("code") or "")
    msg = str(rst.get("msg") or "")
    success = str(rst.get("success") or "")
    if reply == "rst" and code == "cc007" and success != "Y":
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


def _in_list(html: str, form_key: str, code: str, section: str) -> bool | None:
    """Whether the list page still shows the course (None when the page is not that list)."""
    form = ScreenPage(html).form(form_key)
    if form is None:
        return None
    try:
        return _pick_row(form, code, section) is not None
    except security.InputValidationError:
        return True


def _remove_from_list(c: Any, spec: dict[str, Any], code: str, section: str) -> dict[str, Any]:
    """빼기·취소: the list page's own form, this course's row ticked, `workType=D`; then the list again."""
    lk = LIST_KINDS[spec["list"]]
    list_path = lk["page"]
    list_url = f"{SUGANG_ORIGIN}{list_path}"
    form_key = spec["form"]
    state: dict[str, Any] = {"sent": False}

    def run() -> dict[str, Any] | None:
        html = c.page(list_path)
        page = ScreenPage(html)
        form = page.form(form_key)
        if form is None:
            if 'class="course-info-list"' not in html:
                raise SessionExpired()
            raise RuntimeError(f"{lk['label']} 화면에서 {form_key} 폼을 찾지 못해서 보내지 않았어.")
        tick = _pick_row(form, code, section)
        if tick is None:
            return None
        page.run_lsn_script()
        _tick_only(form, tick)
        form.set("workType", "D")
        pairs = form.pairs()
        state["pairs"] = pairs
        state["sent"] = True
        if spec["kind"] == "remove":
            return {"result": _interpret(spec["reply"], c.json(spec["path"], pairs, referer=list_url))}
        resp = c.page(spec["path"], pairs, referer=list_url)
        msgs = _page_messages(resp, html)
        return {"result": {"status": "answered", "code": "", "message": " / ".join(msgs)}, "after": resp}

    out = c.call(run)
    if out is None:
        if state["sent"]:
            return {"status": "done", "sent": True,
                    "message": f"보낸 뒤 다시 연 {lk['label']} 목록에 이 강좌가 없어."}
        label = f"{code}({section})" if section else code
        return {"status": "not_in_list", "sent": False,
                "message": f"{lk['label']} 목록에 {label} 강좌가 없어서 아무것도 보내지 않았어."}
    result = dict(out["result"])
    still: bool | None = None
    if result["status"] != "taken_over":
        after = out.get("after")
        try:
            still = _in_list(after, form_key, code, section) if after else None
            if still is None:
                still = _in_list(c.page(list_path), form_key, code, section)
        except Exception:
            still = None
    if result["status"] != "taken_over":
        if still is False:
            result["status"] = "done"
            result["message"] = result.get("message") or f"{lk['label']} 목록에서 빠진 걸 확인했어."
        elif still is True and result["status"] == "answered" and result.get("message"):
            result["status"] = "refused"  # the page answered with a message and the course is still listed
        elif still is True and result["status"] in ("done", "answered"):
            result["status"] = "unconfirmed"
            result["message"] = ((result.get("message") or "") + f" (보냈지만 {lk['label']} 목록에 아직 남아 있어.)").strip()
        elif still is True and result["status"] == "refused":
            pass
        elif result["status"] == "answered":
            result["status"] = "unconfirmed"
            result["message"] = ((result.get("message") or "") + " (목록을 다시 읽지 못해서 결과를 확인하지 못했어.)").strip()
    result["in_list_after"] = still
    result["sent"] = True
    result["sent_form"] = _pairs_view(state.get("pairs") or [])
    return result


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
    kind = spec["kind"]
    code_in = (security_code or "").strip()
    if code_in and not _SECURITY_CODE_RE.fullmatch(code_in):
        raise security.InputValidationError("보안숫자(`security_code`)는 그림에 보이는 숫자만 1~8자로 줘.")
    parsed_code, parsed_section, is_code = sugang._parse_course_spec(course)
    if not is_code:
        raise security.InputValidationError("교과목번호와 분반으로 정확히 줘 (예: `4190.101(001)`).")

    if kind in ("add", "register"):
        target = _find_course(course, year=year, semester=semester)
    else:
        try:  # only for showing the course; the list page decides what is removed
            target = _find_course(course, year=year, semester=semester)
        except (security.InputValidationError, RuntimeError):
            target = {"course_code": parsed_code, "section": parsed_section, "title": "", "professor": ""}
    code = str(target["course_code"])
    section = str(target.get("section") or parsed_section or "")
    course_view = {
        k: target.get(k)
        for k in ("course_code", "section", "title", "professor", "credits", "schedule", "classification",
                  "enrolled", "quota", "remaining_seats", "is_full", "year", "semester_label")
    }
    course_view["section"] = section
    base: dict[str, Any] = {
        "ok": True,
        "action": act,
        "action_label": spec["label"],
        "course": course_view,
        "request_verified": False,
        "verified_note": UNVERIFIED_NOTE,
        "screen": spec["screen"],
    }
    warnings: list[str] = []
    if kind in ("add", "register") and act != "interest_add" and target.get("is_full"):
        warnings.append("지금 정원이 다 찬 강좌야. 신청은 거절될 수 있어.")

    if not execute:
        url = f"{SUGANG_ORIGIN}{spec['path']}"
        if kind == "add":
            try:
                pairs, info = _search_result_form(target, "I")
                would = {"url": url, "method": "POST (ajax)", "referer": SEARCH_RESULT_URL, "form": _pairs_view(pairs),
                         "built_from": f"강좌검색 결과 {info['page']}쪽의 CC100 폼, 이 강좌 줄(check={info['row']}) 선택"}
            except (security.InputValidationError, RuntimeError) as e:
                would = {"url": url, "method": "POST (ajax)", "referer": SEARCH_RESULT_URL,
                         "form": {"workType": "I", "check": "<강좌검색 결과에서 이 강좌 줄>", "sbjtCd": code, "ltNo": section},
                         "built_from": f"강좌검색 결과 화면의 CC100 폼 (미리 보기에서 화면을 다시 만들지 못했어: {e})"}
        elif kind == "register":
            would = {"url": url, "method": "POST (ajax)", "referer": SEARCH_RESULT_URL,
                     "form": _pairs_view(_register_form(code, section, "<보안숫자>", " "))}
        else:
            lk = LIST_KINDS[spec["list"]]
            would = {
                "url": url,
                "method": "POST (ajax)" if kind == "remove" else "POST (화면 제출)",
                "referer": f"{SUGANG_ORIGIN}{lk['page']}",
                "form": {"workType": "D", "check": "<목록에서 이 강좌 줄>", "<나머지>": f"{spec['form']} 폼의 다른 값 그대로"},
                "built_from": f"보낼 때 {lk['label']} 화면({lk['page']})을 열어 {spec['form']} 폼에서 이 강좌 줄만 선택하고 "
                              "workType=D로 만들어. 미리 보기에서는 로그인 세션을 열지 않아서 목록을 읽지 않아.",
            }
        base.update({
            "status": "preview",
            "sent": False,
            "would_send": would,
            "next": "실제로 보내려면 같은 값에 \ue000execute=true\ue001(명령어는 `--execute`)를 더해 다시 불러."
            + (" 수강신청·예비수강신청은 먼저 보안숫자 그림을 받아 숫자를 `security_code`로 넘겨야 해." if spec.get("code") else ""),
            "notes": [DUP_LOGIN_NOTE, "수강신청 기간이 아니거나 취소여석 시간 직전 10분에는 사이트가 신청·취소를 막아."],
        })
        if warnings:
            base["warnings"] = warnings
        return base

    c = client if client is not None else SugangClient()

    def finish(result: dict[str, Any]) -> dict[str, Any]:
        if result["status"] == "taken_over":
            c.drop()
        base.update(result)
        base.setdefault("sent", True)
        base["ok"] = result["status"] in ("done", "needs_retake_confirmation")
        if result["status"] == "needs_retake_confirmation":
            base["next"] = "사이트가 재이수(재수강) 확인을 물었어. 학생이 동의하면 `confirm_retake=true`를 더해 다시 불러."
        elif result["status"] == "taken_over":
            base["next"] = "다른 곳에서 같은 계정으로 로그인해서 이 세션이 끊겼어. 다시 부르면 새로 로그인해."
        elif result["status"] == "unconfirmed":
            base["next"] = "사이트에서 목록을 직접 확인해 줘."
        if getattr(c, "opened_new_session", False):
            base["session_note"] = DUP_LOGIN_NOTE
        if warnings:
            base["warnings"] = warnings
        return base

    if kind in ("remove", "cancel"):
        return finish(_remove_from_list(c, spec, code, section))

    if kind == "add":
        pairs, info = _search_result_form(target, "I")  # the public page; no session needed to build it
        base["sent_form"] = _pairs_view(pairs)
        data = c.call(lambda: c.json(spec["path"], pairs, referer=SEARCH_RESULT_URL))
        result = _interpret(spec["reply"], data)
        if result["status"] == "needs_retake_confirmation" and confirm_retake:
            again = _cart_retake_form(data, code, section)
            data = c.call(lambda: c.json(spec["path"], again, referer=SEARCH_RESULT_URL))
            result = _interpret(spec["reply"], data)
            result["retake_confirmed"] = True
        result.pop("retake", None)
        result["sent"] = True
        return finish(result)

    # 수강신청 / 예비수강신청: the security number belongs to the session that showed its picture
    def ask_code(message: str = "") -> dict[str, Any]:
        raw = c.call(lambda: c.image(referer=SEARCH_RESULT_URL))
        fp = _save_security_image(raw)
        base.update({
            "status": "needs_security_code",
            "sent": False,
            "security_code_image": str(fp),
            "images": [str(fp)],
            "next": "그림에 보이는 숫자를 읽어서 같은 값에 `security_code`를 더해 다시 불러. 같은 세션에서만 맞으니 10분 안에 해 줘.",
        })
        if message:
            base["message"] = message
        if getattr(c, "opened_new_session", False):
            base["session_note"] = DUP_LOGIN_NOTE
        if warnings:
            base["warnings"] = warnings
        return base

    if not code_in:
        return ask_code()

    c.ensure()
    try:
        data = c.json(spec["path"], _register_form(code, section, code_in, " "), referer=SEARCH_RESULT_URL)
    except SessionExpired:
        c.drop()
        c.ensure(fresh=True)
        return ask_code("수강신청 사이트 세션이 끝나서 보안숫자가 바뀌었어. 새 그림의 숫자로 다시 불러 줘.")
    result = _interpret("rst", data)
    if result["status"] == "needs_retake_confirmation" and confirm_retake:
        try:
            data = c.json(spec["path"], _register_form(code, section, code_in, "C"), referer=SEARCH_RESULT_URL)
        except SessionExpired:
            c.drop()
            sso.lost(sso.SUGANG.name, "새로 들어가도 세션이 바로 끊겼어")
        result = _interpret("rst", data)
        result["retake_confirmed"] = True
    result["sent"] = True
    return finish(result)
