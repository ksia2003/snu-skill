"""The SNU single sign-on (SSO): is the student signed in, and how each site takes the login over.

Every personal feature rests on one thing: the SNU SSO session (`nsso.snu.ac.kr`) the student
opened with the phone approval. Each site (mySNU's academic system, course registration,
extracurricular, career center, eTL, ...) takes that login over into a session of its own. This
module is the only place that decides

* whether the SSO session is alive (`check`), from the SSO server's own answer every time (a kept
  answer could belong to an older moment or another login),
* how a site takes the login over (`enter`), without a browser, and
* what a failure means (`lost`): the login has ended (sign in again), or it is alive and the site
  refused (a site problem, not a reason to sign in again), or it could not be told (network).

The facts these rest on, checked with a real login, are in `references/login.md`. Keep them in
step: a change here should come with a fact there.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import hashlib
import html
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Iterator, NoReturn

from . import auth, paths, security

ALIVE, SIGNED_OUT, UNKNOWN = "alive", "signed_out", "unknown"
SSO_HOST = "nsso.snu.ac.kr"
_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
_MAX_PAGE = 4 * 1024 * 1024
_REQUEST_TIMEOUT = 25.0
_ENTER_DEADLINE = 75.0  # the career center's last step alone has taken 18 s
_MAX_HOPS = 14

RELOGIN_MESSAGE = (
    "서울대 통합 로그인이 끊겼어. `snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → "
    "\ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘."
)
NO_LOGIN_MESSAGE = (
    "저장된 서울대 통합 로그인이 없어. `snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → "
    "\ue000auth_save\ue001\ue003) 후 `snu auth save`로 로그인해 줘."
)


class SignedOut(auth.AuthRequiredError):
    """The SSO session has ended (or there is none): the student has to sign in again."""


class SiteRefused(RuntimeError):
    """The SSO session is alive, but a site did not take it: not a reason to sign in again."""

    def __init__(self, site_name: str, detail: str) -> None:
        self.site_name = site_name
        self.detail = detail
        super().__init__(
            f"서울대 통합 로그인은 살아 있어. 그런데 {site_name}이(가) 로그인을 받아 주지 않았어({detail}). "
            "다시 로그인할 필요는 없어. 잠시 뒤 다시 해 보고, 계속 안 되면 그 사이트가 점검 중인지 확인해 줘."
        )


class CheckFailed(RuntimeError):
    """The SSO server could not be asked (network), or the saved login could not be read: neither
    "signed in" nor "signed out" is known."""


class LoginChanged(RuntimeError):
    """The saved login became another one while a request was under way: its result is dropped and
    nothing is sent again with the new login."""

    def __init__(self) -> None:
        super().__init__(
            "요청하는 사이에 저장된 로그인이 바뀌었어. 섞이지 않게 그 결과는 버렸고 아무것도 다시 보내지 않았어. 같은 명령을 다시 해 줘."
        )


# The session itself failed (as opposed to one request): code that keeps going after a failed
# request, to return a partial answer, must let these through.
SESSION_ERRORS: tuple[type[BaseException], ...] = (auth.AuthRequiredError, SiteRefused, CheckFailed, LoginChanged)


def classify(exc: BaseException) -> tuple[str, str, int] | None:
    """(label, JSON flag, CLI exit code) for a login-related error, the same in every front end.
    Only an ended SSO login says "sign in again"; a token, account or permission problem doesn't."""
    if isinstance(exc, auth.BrowserUnavailableError):
        return "[브라우저 문제]", "browser_unavailable", 1
    if isinstance(exc, SignedOut):
        return "[재로그인 필요]", "auth_required", 3
    if isinstance(exc, auth.AuthRequiredError):
        return "[인증 문제]", "auth_problem", 1
    if isinstance(exc, SiteRefused):
        return "[사이트 문제]", "login_alive", 1
    if isinstance(exc, CheckFailed):
        return "[확인 불가]", "login_unknown", 1
    if isinstance(exc, LoginChanged):
        return "[로그인 바뀜]", "login_changed", 1
    return None


# ── saved login ─────────────────────────────────────────────────────────────


def _is_sso_cookie(c: dict[str, Any]) -> bool:
    host = str(c.get("domain") or "").lower().lstrip(".")
    return host == SSO_HOST or host == "snu.ac.kr"


def sso_cookies(state: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [c for c in (state or {}).get("cookies") or [] if isinstance(c, dict) and _is_sso_cookie(c)]


_UNREADABLE = (
    "저장된 로그인 파일을 읽지 못했어({why}). 로그인이 끝났는지는 알 수 없어. 데이터 폴더 권한을 확인하고, "
    "파일이 망가진 거라면 `snu auth login --mobile` 후 `snu auth save`로 새로 저장하면 돼."
)


def read_saved_state() -> dict[str, Any] | None:
    """The saved login, or None when there is none. A file that is there but can't be read is not
    "no login": that raises CheckFailed."""
    try:
        fp = paths.browser_state_file()
        if paths._is_link_or_junction(fp):
            raise CheckFailed(_UNREADABLE.format(why="링크 파일이라 읽지 않았어"))
        if not fp.exists():
            return None
        state = json.loads(fp.read_text(encoding="utf-8"))
    except CheckFailed:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise CheckFailed(_UNREADABLE.format(why=type(exc).__name__)) from None
    cookies = state.get("cookies") if isinstance(state, dict) else None
    if not isinstance(cookies, list) or not all(
        # a browser may save a cookie without a name; a domain it always has
        isinstance(c, dict) and isinstance(c.get("name"), str) and isinstance(c.get("value"), str)
        and isinstance(c.get("domain"), str) and bool(c.get("domain"))
        for c in cookies
    ):
        raise CheckFailed(_UNREADABLE.format(why="형식이 맞지 않아"))
    return state


def saved_cookies() -> list[dict[str, Any]]:
    """The saved SSO cookies (`nsso.snu.ac.kr` and the `.snu.ac.kr` ones every site sees)."""
    return sso_cookies(read_saved_state())


_FINGERPRINT_COOKIES = ("pni_token", "smlt")


def fingerprint(cookies: list[dict[str, Any]] | None = None) -> str:
    """Identifies one login: site sessions opened from another login are not reused."""
    cookies = saved_cookies() if cookies is None else cookies
    parts = []
    for c in cookies:
        host = str(c.get("domain") or "").lower().lstrip(".")
        name = str(c.get("name") or "")
        if host == SSO_HOST or (host == "snu.ac.kr" and name in _FINGERPRINT_COOKIES):
            parts.append(f"{host}|{name}|{c.get('value') or ''}")
    return hashlib.sha256("\n".join(sorted(parts)).encode("utf-8")).hexdigest() if parts else ""


# ── pages and forms ─────────────────────────────────────────────────────────


@dataclass
class Form:
    name: str
    action: str
    method: str
    fields: dict[str, str] = field(default_factory=dict)


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[Form] = []
        self._cur: Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = Form(a.get("name") or a.get("id") or "", a.get("action", ""), (a.get("method") or "get").lower())
            self.forms.append(self._cur)
        elif tag == "input" and self._cur is not None and a.get("name"):
            self._cur.fields[a["name"]] = a.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._cur = None


@dataclass
class Page:
    url: str
    text: str

    @property
    def host(self) -> str:
        return (urllib.parse.urlsplit(self.url).hostname or "").lower()

    @property
    def path(self) -> str:
        return urllib.parse.urlsplit(self.url).path or "/"

    def forms(self) -> list[Form]:
        p = _FormParser()
        try:
            p.feed(self.text)
            p.close()
        except Exception:  # noqa: BLE001 - a broken page has no usable forms
            return []
        return p.forms

    def form(self, name: str) -> Form | None:
        return next((f for f in self.forms() if f.name == name), None)

    def scripted_action(self, form_name: str) -> str:
        """Where the page's script sends a form: `$('form[name=X]').attr('action', '/URL').submit()`."""
        for name, action in _SCRIPTED_SUBMIT.findall(self.text):
            if name == form_name:
                return action
        return ""

    def target_host(self, form: Form) -> str:
        return (urllib.parse.urlsplit(urllib.parse.urljoin(self.url, form.action or self.url)).hostname or "").lower()


_SCRIPTED_SUBMIT = re.compile(
    r"""form\[name=['"]?(\w+)['"]?\]['"]?\)\.attr\(\s*['"]action['"]\s*,\s*['"]([^'"]+)['"]\s*\)\.submit\(\)"""
)


def is_sso_login_page(page: Page) -> bool:
    """The SSO showing its login screen: the session has ended. (`references/login.md` §2)"""
    if page.host != SSO_HOST:
        return False
    return "/login/view" in page.path.lower() or bool(re.search(r'type="password"|name="login_id"', page.text))


# ── one walk through a site's login ─────────────────────────────────────────


class Walk:
    """HTTP requests with one cookie jar, to the given hosts (and the SSO) only, each sent with the
    previous address as its Referer (sites reject a handoff without one), within one deadline."""

    def __init__(self, cookies: list[dict[str, Any]], hosts: frozenset[str], *, deadline: float = _ENTER_DEADLINE) -> None:
        self.hosts = frozenset(hosts) | {SSO_HOST}
        self.jar = auth._cookie_jar_from_cookies(cookies)
        self.opener = security.build_safe_opener(
            urllib.request.HTTPCookieProcessor(self.jar), require_https=True, allowed_hosts=set(self.hosts)
        )
        self.last = ""
        self.visited: list[str] = []  # every address reached, for a site's own "done" rule
        self.vouched = False  # the SSO handed its sign-in token over during this walk
        self.until = time.monotonic() + deadline

    def fetch(self, url: str, data: dict[str, str] | None = None, *, method: str = "") -> Page:
        url = urllib.parse.urljoin(self.last or url, url)
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or host not in self.hosts:
            raise security.SecurityPolicyError(f"로그인 과정이 허용하지 않은 주소로 가려고 했어: {host}")
        left = self.until - time.monotonic()
        if left <= 0:
            raise TimeoutError("login handoff deadline")
        method = (method or ("post" if data is not None else "get")).lower()
        body = None
        if data is not None and method == "get":
            url = parts._replace(query=urllib.parse.urlencode(data)).geturl()
        elif data is not None:
            body = urllib.parse.urlencode(data).encode("utf-8")
        headers = {"User-Agent": _UA, "Accept-Language": "ko-KR,ko;q=0.9"}
        # what a browser sends: the path without its query on the same site, the origin across
        # sites (sites refuse a hand-off without one; login values in a query never travel on)
        referer = auth._relay_referer(self.last, url) if self.last else ""
        if referer:
            headers["Referer"] = referer
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET", headers=headers)
        with self.opener.open(req, timeout=min(_REQUEST_TIMEOUT, left)) as resp:
            final = resp.geturl() or url
            raw = self._read_body(resp)
        if len(raw) > _MAX_PAGE:
            raise RuntimeError("로그인 과정의 화면이 너무 커서 읽지 않았어.")
        self.last = final
        self.visited.append(final)
        return Page(final, raw.decode("utf-8", "replace"))

    def _read_body(self, resp: Any) -> bytes:
        """The body, never waiting past the walk's deadline (a server trickling bytes can't stretch it):
        `read1` returns whatever has arrived, and the socket's own wait is cut to the time left."""
        out = bytearray()
        read1 = getattr(resp, "read1", None)
        while len(out) <= _MAX_PAGE:
            left = self.until - time.monotonic()
            if left <= 0:
                raise TimeoutError("login handoff deadline")
            try:
                resp.fp.raw._sock.settimeout(min(_REQUEST_TIMEOUT, left))
            except AttributeError:
                pass  # not a socket-backed response (tests)
            chunk = read1(65536) if read1 is not None else resp.read(65536)
            if time.monotonic() > self.until:
                raise TimeoutError("login handoff deadline")
            if not chunk:
                if isinstance(getattr(resp, "length", None), int) and resp.length > 0:
                    raise OSError("login handoff page cut short")  # fewer bytes than announced
                break
            out += chunk
        return bytes(out)

    def submit(self, page: Page, form: Form) -> Page:
        return self.fetch(urllib.parse.urljoin(page.url, form.action or page.url), dict(form.fields), method=form.method)

    def cookies(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": c.domain, "name": c.name, "value": c.value, "path": c.path or "/",
                "secure": bool(c.secure), "expires": c.expires if c.expires else -1,
            }
            for c in self.jar
        ]


@dataclass(frozen=True)
class Site:
    key: str
    name: str  # as said to the student, e.g. "마이스누 학사정보"
    hosts: frozenset[str]
    start: Callable[[Walk], Page]
    done: Callable[[Walk, Page], bool]
    auto_forms: tuple[str, ...] = ()  # a site's own forms its page submits by itself
    step: Callable[[Walk, Page], Page | None] | None = None  # a site's own step (eTL's sign-in form)


def _relay_form(page: Page, site: Site) -> Form | None:
    """The handoff form a page submits by itself, when the page is one of the SSO handoff steps."""
    forms = page.forms()
    for f in forms:  # site -> SSO
        if f.name == "frmSSO" and page.target_host(f) == SSO_HOST:
            return f
    if page.host == SSO_HOST:  # SSO -> site, carrying the sign-in token
        for f in forms:
            if f.name == "loginForm" and "pni_data" in f.fields and page.target_host(f) in site.hosts:
                return f
    for name in site.auto_forms:
        f = next((x for x in forms if x.name == name), None)
        if f is None:
            continue
        scripted = page.scripted_action(name)
        if scripted and (not f.action or urllib.parse.urljoin(page.url, f.action) == page.url):
            f = Form(f.name, scripted, "post" if f.method == "get" and scripted else f.method, dict(f.fields))
        if page.target_host(f) in site.hosts and urllib.parse.urljoin(page.url, f.action or page.url) != page.url:
            return f
    return None


_PASSNI_ERR = re.compile(r"""var\s+err_code\s*=\s*['"]([^'"]*)['"]""")
_JS_GO = re.compile(r"""(?:document\.)?location\.(?:href|replace)\s*(?:=|\()\s*['"]([^'"]+)['"]""")


def _script_next(page: Page, site: Site) -> str | None:
    """A Pass-Ni result page picks its next address by `err_code`; another short page may just move on."""
    targets = _JS_GO.findall(page.text)
    m = _PASSNI_ERR.search(page.text)
    if m is not None:
        code = m.group(1).strip()
        if code:
            lost(site.name, f"통합 로그인 연결 오류 {code}")
        # the success branch: the first address that is neither the error page nor the bare home
        # page (which the "no permission" branch uses)
        ok = [t for t in targets if "error" not in t.lower() and t.strip() not in ("/", "")]
        return ok[0] if ok else None
    if len(page.text) < 8000 and len(set(targets)) == 1:
        return targets[0]
    return None


def enter(site: Site, cookies: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Take the saved SSO login over into `site`; return every cookie the walk ended with.

    Raises SignedOut when the SSO shows its login screen (or nothing is saved), SiteRefused when
    the SSO is alive but the site does not finish the handoff, CheckFailed when neither is known,
    and RuntimeError when the site could not be reached."""
    if cookies is None:
        bound = _ACTIVE.get()
        if bound is not None:
            bound.hold()
            cookies = list(bound.cookies or [])
        else:
            cookies = saved_cookies()
    if not cookies:
        raise SignedOut(NO_LOGIN_MESSAGE)
    walk = Walk(cookies, site.hosts)
    try:
        page = site.start(walk)
        for _ in range(_MAX_HOPS):
            if is_sso_login_page(page):
                raise SignedOut(RELOGIN_MESSAGE)
            if page.host in site.hosts and site.done(walk, page):
                return walk.cookies()
            nxt = site.step(walk, page) if site.step is not None else None
            if nxt is None:
                form = _relay_form(page, site)
                if form is not None:
                    if page.host == SSO_HOST and form.fields.get("pni_data"):
                        walk.vouched = True
                    nxt = walk.submit(page, form)
            if nxt is None:
                go = _script_next(page, site)
                if go is not None:
                    nxt = walk.fetch(go)
            if nxt is None:
                break
            page = nxt
    except security.HostLookupError:
        raise RuntimeError(f"{site.name} 주소를 찾지 못해서(인터넷 연결이나 DNS 문제) 로그인을 넘기지 못했어. 잠시 뒤 다시 해 줘.") from None
    except (*SESSION_ERRORS, security.SecurityPolicyError):
        raise
    except (TimeoutError, urllib.error.URLError, OSError) as exc:
        reason = "응답이 늦어서" if isinstance(exc, TimeoutError) or "timed out" in str(exc) else "연결하지 못해서"
        raise RuntimeError(f"{site.name}에 {reason} 로그인을 넘기지 못했어. 잠시 뒤 다시 해 줘.") from None
    lost(site.name, "입장 과정이 예상과 다른 화면에서 멈췄어")


# ── the SSO itself ──────────────────────────────────────────────────────────

_CHECK_ENTRY = "https://my.snu.ac.kr/SSOService.do"
_CHECK_HOST = "my.snu.ac.kr"


def probe(cookies: list[dict[str, Any]]) -> tuple[str, str]:
    """Ask the SSO server about these cookies (`references/login.md` §2): two requests."""
    if not cookies:
        return SIGNED_OUT, "저장된 통합 로그인이 없어"
    walk = Walk(cookies, frozenset({_CHECK_HOST}), deadline=40.0)
    try:
        page = walk.fetch(_CHECK_ENTRY)
        relay = page.form("frmSSO")
        if relay is None or page.target_host(relay) != SSO_HOST:
            return UNKNOWN, "마이스누가 통합 로그인으로 넘기지 않았어"
        answer = walk.submit(page, relay)
    except security.HostLookupError as exc:
        return UNKNOWN, "학교 서버 주소를 찾지 못했어(인터넷 연결이나 DNS 문제): " + security.sanitize_error_text(str(exc))[:120]
    except security.SecurityPolicyError:
        raise
    except (TimeoutError, urllib.error.URLError, OSError, ValueError) as exc:
        return UNKNOWN, "학교 통합 로그인 서버에 연결하지 못했어: " + security.sanitize_error_text(str(exc))[:120]
    if is_sso_login_page(answer):
        return SIGNED_OUT, "통합 로그인이 로그인 화면을 보여 줬어"
    back = answer.form("loginForm")
    if answer.host == SSO_HOST and back is not None and back.fields.get("pni_data"):
        return ALIVE, "통합 로그인이 로그인 증표를 돌려줬어"
    return UNKNOWN, "통합 로그인의 답을 알아보지 못했어"


def check() -> dict[str, Any]:
    """{"state": alive | signed_out | unknown, "reason", "checked_at"} for the saved login (inside an
    action, that action's login), asked of the SSO server now. An unreadable saved login is
    "unknown", never "signed out"."""
    now = time.time()
    try:
        bound = _ACTIVE.get()
        if bound is not None:
            bound.hold()  # inside an action: what is asked about is the action's own login
            cookies = list(bound.cookies or [])
        else:
            cookies = saved_cookies()
    except CheckFailed as exc:
        return {"state": UNKNOWN, "reason": str(exc), "checked_at": now}
    state, reason = probe(cookies)
    return {"state": state, "reason": reason, "checked_at": now}


def lost(site_name: str, detail: str) -> NoReturn:
    """A site would not let us in even with a fresh handoff: say what that means, from the SSO itself."""
    res = check()
    if res["state"] == SIGNED_OUT:
        raise SignedOut(RELOGIN_MESSAGE)
    if res["state"] == ALIVE:
        raise SiteRefused(site_name, detail)
    raise CheckFailed(
        f"{site_name}에 들어가지 못했고, 통합 로그인이 살아 있는지도 확인하지 못했어({res['reason']}). 잠시 뒤 다시 해 줘."
    )


# ── a site's saved session ──────────────────────────────────────────────────


_NOT_READ: Any = object()  # a value the action could not read when it started


class Binding:
    """The login one action belongs to (one command or one tool call, however many requests it makes).

    Taken once, as a snapshot: the SSO cookies and their fingerprint. Every site entered during
    the action (a reopen after a session ended, so any retried request too) is entered with these
    cookies, never with a login saved meanwhile; site sessions are read from the cache only when
    they came from this login. Values the action depends on beyond the SSO (the library account,
    an eTL token) are held the same way: if one changes midway, the action stops (LoginChanged)
    instead of going on as another student."""

    def __init__(self) -> None:
        self.fp: str | None = None
        self.cookies: list[dict[str, Any]] | None = None
        self._values: dict[str, str] = {}
        self._error: CheckFailed | None = None

    @classmethod
    def taken_now(cls) -> "Binding":
        """A binding whose login is the one saved at this moment: the start of a command or tool call
        (taken later, a login saved meanwhile, say during a course search, would become its login)."""
        b = cls()
        try:
            lock = paths.login_state_lock()
            lock.__enter__()
        except OSError as exc:
            # no usable data folder: nothing to read a login from; said when the action needs one
            b._error = CheckFailed(_UNREADABLE.format(why=type(exc).__name__))
            return b
        try:  # the login, its library pass and the eTL credential of one moment
            try:
                b.hold()
            except CheckFailed as exc:
                b._error = exc  # raised again when the action needs its login
            from . import sports  # its own login (phone approval on the sports site)

            for key, read in (
                ("library_user", auth.saved_library_user),
                ("etl_credential", lambda: auth.etl_credential_id(auth.get_configured_etl_token()[0])),
                ("sports_session", sports.session_id),
            ):
                try:
                    b._values[key] = read()
                except Exception:  # noqa: BLE001 - unreadable now: "unknown", never what is found later
                    b._values[key] = _NOT_READ
        finally:
            lock.__exit__(None, None, None)
        return b

    def hold(self) -> str:
        if self.fp is None:
            if self._error is not None:
                raise CheckFailed(str(self._error))
            cookies = saved_cookies()
            self.cookies, self.fp = cookies, fingerprint(cookies)
        return self.fp

    def hold_value(self, key: str, value: str) -> None:
        """`value` (e.g. the library account) must be what it was when the action started."""
        if self._error is not None:
            raise CheckFailed(str(self._error))  # nothing could be read at the start: nothing is vouched for
        seen = self._values.setdefault(key, value)
        if seen is _NOT_READ:
            raise CheckFailed("명령을 시작할 때 로그인 정보를 읽지 못해서, 지금 쓰려는 계정이 같은 계정인지 확인할 수 없어. 잠시 뒤 다시 해 줘.")
        if seen != value:
            raise LoginChanged()

    def library_user_at_start(self) -> str | None:
        if self._error is not None:
            raise CheckFailed(str(self._error))
        seen = self._values.get("library_user")
        if seen is _NOT_READ:
            raise CheckFailed("명령을 시작할 때 도서관 출입증을 읽지 못해서 같은 계정인지 확인할 수 없어. 잠시 뒤 다시 해 줘.")
        return seen

    def saved_state(self) -> dict[str, Any]:
        """The saved login file, read once, if it still is this action's login: whatever is built
        from it (a browser's cookies, an HTTP opener) is then built from what was checked."""
        state = read_saved_state() or {}
        if fingerprint(sso_cookies(state)) != self.hold():
            raise LoginChanged()
        return state

    def require_saved(self) -> str:
        """For work that reads the saved login file itself (eTL's session cookies live there): the
        saved login must still be this action's."""
        fp = self.hold()
        if fingerprint() != fp:
            raise LoginChanged()
        return fp

    @contextlib.contextmanager
    def active(self) -> Iterator["Binding"]:
        token = _ACTIVE.set(self)
        try:
            yield self
        finally:
            _ACTIVE.reset(token)


_ACTIVE: contextvars.ContextVar[Binding | None] = contextvars.ContextVar("snu_login_binding", default=None)


def current() -> Binding:
    """The running action's binding (a new one when called outside an action, e.g. in tests)."""
    return _ACTIVE.get() or Binding()


@contextlib.contextmanager
def action() -> Iterator[Binding]:
    """One command or tool call: everything inside it belongs to one login. Nested calls share it."""
    existing = _ACTIVE.get()
    if existing is not None:
        yield existing
        return
    with Binding.taken_now().active() as b:
        yield b


def save_if_same(opened_from: str | None, write: Callable[[], None]) -> bool:
    """Run `write` (a site session's save) only while the saved login is still `opened_from`,
    checked and written under one lock so a login saved meanwhile can't slip in between."""
    with paths.login_state_lock():
        if not opened_from or fingerprint() != opened_from:
            return False
        write()
        return True


def drop_if_same(file: Path, opened_from: str | None, *, key: str = "") -> None:
    """Remove a saved site session (or one `key` of it) unless it belongs to another login than
    `opened_from` (None: whatever it belongs to)."""
    with paths.login_state_lock():
        try:
            cache = paths.read_private_json(file)
        except Exception:  # noqa: BLE001
            cache = None
        entry = cache.get(key) if (key and isinstance(cache, dict)) else cache
        if opened_from is not None and isinstance(entry, dict) and entry.get("sso_fingerprint") not in (None, opened_from):
            return
        try:
            if key:
                if isinstance(cache, dict) and key in cache:
                    cache.pop(key, None)
                    paths.write_private_json(file, cache)
            else:
                file.unlink()
        except OSError:
            pass


class SessionCache:
    """A site session saved in the data folder, valid only for the login it was opened from."""

    def __init__(self, file: Callable[[], Path], keep: Callable[[dict[str, Any]], bool], *, max_age: float | None = None) -> None:
        self.file = file
        self.keep = keep
        self.max_age = max_age

    def load(self, expected: str | None = None) -> list[dict[str, Any]] | None:
        """The saved session, if it came from login `expected` (default: the saved login)."""
        try:
            cache = paths.read_private_json(self.file())
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(cache, dict):
            return None
        fp = fingerprint() if expected is None else expected
        if not fp or cache.get("sso_fingerprint") != fp:
            return None
        if self.max_age is not None:
            try:
                if time.time() - float(cache.get("saved_at") or 0) > self.max_age:
                    return None
            except (TypeError, ValueError):
                return None
        cookies = [c for c in cache.get("cookies") or [] if isinstance(c, dict) and self.keep(c)]
        return cookies or None

    def save(self, cookies: list[dict[str, Any]], opened_from: str) -> None:
        def write() -> None:
            paths.write_private_json(self.file(), {"sso_fingerprint": opened_from, "saved_at": int(time.time()), "cookies": cookies})

        try:
            save_if_same(opened_from, write)  # not tied to a login saved while the site opened
        except Exception:  # noqa: BLE001 - an unsaved session only costs the next call a new one
            pass

    def drop(self, opened_from: str | None = None) -> None:
        drop_if_same(self.file(), opened_from)


# ── the sites (each handoff as checked in `references/login.md` §3) ─────────


def _has_cookie(walk: Walk, host: str, name: str) -> bool:
    return any(c.name == name and c.domain.lstrip(".").lower() == host for c in walk.jar)


SHINE = Site(
    key="shine",
    name="마이스누 학사정보",
    hosts=frozenset({"shine.snu.ac.kr"}),
    start=lambda w: w.fetch("https://shine.snu.ac.kr/com/ssoLoginForSWAction.action?systemCd=P&unitBussCd=01&pgmCd=P010106&lanCd=ko"),
    done=lambda w, p: "/com/" not in p.path and _has_cookie(w, "shine.snu.ac.kr", "JSESSIONID"),
)

SUGANG = Site(
    key="sugang",
    name="수강신청",
    hosts=frozenset({"sugang.snu.ac.kr"}),
    start=lambda w: w.fetch("https://sugang.snu.ac.kr/SSOService.do"),
    done=lambda w, p: w.vouched and p.path != "/SSOService.do" and "error" not in p.path.lower(),
)

EXTRA = Site(
    key="extra",
    name="비교과",
    hosts=frozenset({"extra.snu.ac.kr"}),
    start=lambda w: w.fetch("https://extra.snu.ac.kr/comm/login/user/login.do"),
    done=lambda w, p: p.path not in ("/comm/login/user/login.do", "/SSOService.do", "/comm/login/user/loginProc.do")
    and not p.path.startswith("/error"),
    auto_forms=("ssoLoginForm",),
)


def _career_start(w: Walk) -> Page:
    login = w.fetch("https://career.snu.ac.kr/student/login/login")
    form = login.form("loginForm")
    # the page's login button posts this form to the Pass-Ni agent (`fnLogin`)
    return w.fetch("https://career.snu.ac.kr/passni/sso/spLogin.php", dict(form.fields) if form else {"redirect_url": ""})


CAREER = Site(
    key="career",
    name="경력개발센터",
    hosts=frozenset({"career.snu.ac.kr"}),
    start=_career_start,
    done=lambda w, p: p.path.startswith("/student") and not p.path.startswith("/student/login"),
)

_ETL_CRYPT = re.compile(
    r"""window\.loginCryption\(\s*["']([A-Za-z0-9+/=]+)["']\s*,\s*["'](-----BEGIN RSA PRIVATE KEY-----[A-Za-z0-9+/=\s]+-----END RSA PRIVATE KEY-----)["']\s*\)"""
)


_MAX_KEY_BITS = 8192


def _der(b: bytes, i: int) -> tuple[int, bytes, int]:
    """One DER element at `i`: (tag, value, next index). ValueError on anything cut short."""
    if i + 2 > len(b):
        raise ValueError("truncated key")
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        if not 0 < k <= 4 or i + k > len(b):
            raise ValueError("bad key length")
        ln = int.from_bytes(b[i : i + k], "big")
        i += k
    if i + ln > len(b):
        raise ValueError("truncated key")
    return tag, b[i : i + ln], i + ln


def rsa_pkcs1_decrypt(cipher_b64: str, pem: str) -> str:
    """What eTL's own `loginCryption` does with JSEncrypt: RSA PKCS#1 v1.5 decryption.
    Every malformed input is a ValueError that carries nothing of the input."""
    try:
        der = base64.b64decode(re.sub(r"-----[^-]+-----|\s", "", pem), validate=True)
        cipher = base64.b64decode(cipher_b64, validate=True)
    except (ValueError, TypeError):
        raise ValueError("not base64") from None
    tag, seq, _ = _der(der, 0)
    if tag != 0x30:
        raise ValueError("not an RSA private key")
    ints: list[int] = []
    i = 0
    while i < len(seq) and len(ints) < 4:
        tag, v, i = _der(seq, i)
        if tag != 0x02:
            raise ValueError("not an RSA private key")
        ints.append(int.from_bytes(v, "big"))
    if len(ints) < 4:
        raise ValueError("not an RSA private key")
    _version, n, _e, d = ints
    if not 512 <= n.bit_length() <= _MAX_KEY_BITS or not 0 < d < n:
        raise ValueError("unexpected key size")
    k = (n.bit_length() + 7) // 8
    if len(cipher) != k:
        raise ValueError("bad cipher length")
    c = int.from_bytes(cipher, "big")
    if not 0 < c < n:
        raise ValueError("bad cipher text")
    m = pow(c, d, n).to_bytes(k, "big")
    # 00 02, at least eight non-zero padding bytes, 00, message
    sep = m.find(b"\x00", 2)
    if m[:2] != b"\x00\x02" or sep < 10:
        raise ValueError("bad padding")
    try:
        return m[sep + 1 :].decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("bad message") from None


_ETL_SIGN_IN = "https://myetl.snu.ac.kr/login/canvas"


def _etl_step(w: Walk, page: Page) -> Page | None:
    if page.host != "myetl.snu.ac.kr" or not page.path.startswith("/learningx/login"):
        return None
    m = _ETL_CRYPT.search(page.text)
    form = page.form("login_form")
    if m is None or form is None:
        return None
    if urllib.parse.urljoin(page.url, form.action) != _ETL_SIGN_IN:
        lost("eTL", "로그인 화면이 다른 곳으로 보내려고 했어")
    fields = dict(form.fields)
    # a value made for this one sign-in; only sent back to eTL's sign-in address, never shown or kept
    try:
        fields["pseudonym_session[password]"] = rsa_pkcs1_decrypt(m.group(1), m.group(2))
    except ValueError:
        lost("eTL", "로그인 화면의 암호를 풀지 못했어")
    return w.fetch(_ETL_SIGN_IN, fields)


ETL = Site(
    key="etl",
    name="eTL",
    hosts=frozenset({"myetl.snu.ac.kr", "etl.snu.ac.kr"}),
    start=lambda w: w.fetch("https://myetl.snu.ac.kr/"),
    done=lambda w, p: p.host == "myetl.snu.ac.kr" and not p.path.startswith(("/learningx/login", "/login")),
    step=_etl_step,
)


# The library homepage's own login, which the off-campus proxy (`libproxy`) asks for. Signed in, its
# login page carries a `gourl` hand-off script; signed out, a "통합 로그인" link through the SSO.
_LIB_HOME = "lib.snu.ac.kr"
_LIB_SP_LOGIN = re.compile(r'href="([^"]*/passni/sso/spLogin\.php\?[^"]*returl=[^"]*)"')


def _lib_home_step(w: Walk, page: Page) -> Page | None:
    if page.host == _LIB_HOME and page.path.startswith("/login") and "logintype=sso" not in urllib.parse.urlsplit(page.url).query:
        m = _LIB_SP_LOGIN.search(page.text)
        if m:
            return w.fetch(html.unescape(m.group(1)))
    return None


LIB_HOME = Site(
    key="lib_home",
    name="도서관 홈페이지",
    hosts=frozenset({_LIB_HOME}),
    start=lambda w: w.fetch(f"https://{_LIB_HOME}/login/"),
    done=lambda w, p: p.host == _LIB_HOME and "var gourl" in p.text,
    step=_lib_home_step,
)


# ── a browser that opened a school page with the saved login ────────────────


def _browser_shows_sso_login(browser: Any, url: str) -> bool:
    """Clear evidence only: the SSO's login address, or its sign-in fields on the page. A relay page
    that is slow to move on is not evidence (`settle_browser` asks the SSO about that)."""
    if "/login/view" in (urllib.parse.urlsplit(url).path or "").lower():
        return True
    try:
        return browser.eval_js(
            'Boolean(document.querySelector("input[name=\\"login_id\\"], input[name=\\"push_login_id\\"], '
            'input[name=\\"fido2_login_id\\"], input[type=\\"password\\"]"))'
        ) is True
    except security.SecurityPolicyError:
        raise
    except Exception:  # noqa: BLE001 - an unreadable page is no evidence either way
        return False


def _browser_reached_login_screen(site_name: str) -> NoReturn:
    """The browser shows the SSO's login screen. The browser may just not have taken the saved
    cookies, so the SSO itself is asked before anything is said about the login."""
    res = check()
    if res["state"] == SIGNED_OUT:
        raise SignedOut(RELOGIN_MESSAGE)
    if res["state"] == ALIVE:
        raise auth.BrowserUnavailableError(
            f"{site_name}: 통합 로그인은 살아 있는데 브라우저가 저장된 로그인을 제대로 받지 못했어. 로그인은 그대로니 잠시 뒤 다시 해 줘."
        )
    raise CheckFailed(f"{site_name}이(가) 로그인 화면을 보였고, 통합 로그인이 살아 있는지도 확인하지 못했어({res['reason']}). 잠시 뒤 다시 해 줘.")


def settle_browser(
    browser: Any,
    site_name: str,
    *,
    wait: Callable[[float], None],
    handoff: Callable[[str, str], bool] = lambda host, path: host == SSO_HOST,
    stuck: Callable[[Any, str, str], bool] | None = None,
    stuck_ok: bool = False,
    ticks: int = 30,
) -> str:
    """Let the browser finish the login hand-off after opening a page; return where it settled.

    `handoff(host, path)` says which pages are hand-off steps. The SSO's login screen means the login
    has ended; a page that stays on a hand-off step is judged by the SSO itself (`lost`).
    `stuck(browser, host, path)` recognizes a step that will not move on by itself (no time is spent
    waiting for it); with `stuck_ok` that one returns "" for the caller to mend, while a step that
    is merely slow is still judged by the SSO."""
    cur = ""
    stuck_here = False
    for _ in range(max(1, ticks)):
        cur = browser.get_url() or ""
        parts = urllib.parse.urlsplit(cur)
        host, path = (parts.hostname or "").lower(), parts.path or "/"
        if host == SSO_HOST and _browser_shows_sso_login(browser, cur):
            _browser_reached_login_screen(site_name)
        if host != SSO_HOST and not handoff(host, path):
            return cur
        if stuck is not None and stuck(browser, host, path):
            stuck_here = True
            break
        wait(0.5)  # 15 s in all: the library homepage alone has taken 9 s to move on
    if stuck_ok and stuck_here:
        return ""  # a step that won't move on by itself: the caller mends it
    lost(site_name, "로그인 연결 화면에서 넘어가지 않았어")

