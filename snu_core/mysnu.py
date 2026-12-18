"""
mySNU personal academic records (`snu_core.mysnu`): grades, graduation check, student record.

Architecture & Security Boundaries:
- Zero third-party Python dependencies (Python >= 3.10 stdlib only).
- Every function here reads the signed-in student's own records, so every tool is
  `access_tier="personal-read"` (blocked in public mode) and read-only. Nothing here writes to mySNU.
- mySNU's academic screens run on SHINE (`shine.snu.ac.kr`), which answers JSON to
  `POST <path>.action?strPgmCd=<program>` calls. A SHINE session is opened once with the saved SNU SSO
  cookies in a headless browser (`my.snu.ac.kr/SSOService.do` -> SHINE), and only the
  `my.snu.ac.kr`/`shine.snu.ac.kr` cookies are cached in a `0600` file outside the repo
  (`mysnu_state.json`), tied to the SSO session they came from. Later calls use plain HTTPS.
- Output is a whitelist: resident registration number, birth date, gender, nationality, staff numbers and
  other identifiers SHINE returns are never copied into results.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html as html_lib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import auth, clock, paths, security

KST = clock.KST

SSO_ENTRY_URL = "https://my.snu.ac.kr/SSOService.do"
SHINE_ORIGIN = "https://shine.snu.ac.kr"
SHINE_ENTRY_URL = f"{SHINE_ORIGIN}/mysnu/subIndex_haksa.html?_portal=S%7C01%7CS010101%7Cko"
SHINE_REFERER = f"{SHINE_ORIGIN}/mysnu/subIndex_haksa.html"
_SESSION_HOSTS = ("my.snu.ac.kr", "shine.snu.ac.kr")
_SSO_FINGERPRINT_HOSTS = ("nsso.snu.ac.kr",)
_SSO_FINGERPRINT_NAMES = ("pni_token", "smlt")
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
SESSION_EXPIRED_MARK = "MSG_R002"

# SHINE program codes (menu ids) the calls are made under.
PGM_MY_INFO = "S010101"
PGM_GRADES = "S030302"
PGM_WARNINGS = "S030320"
PGM_SCHREG_MOD = "S070101"
PGM_GRAD_RESULT = "S080102"

UNDERGRAD_PROGRAM = "C013300001"  # 학사 과정

_TERM_CODES = {
    ("U000200001", "U000300001"): ("1학기", 1),
    ("U000200001", "U000300002"): ("여름학기", 2),
    ("U000200002", "U000300001"): ("2학기", 3),
    ("U000200002", "U000300002"): ("겨울학기", 4),
}
_TERM_ALIASES = {
    "1": "1학기", "1학기": "1학기", "봄": "1학기", "spring": "1학기",
    "2": "2학기", "2학기": "2학기", "가을": "2학기", "fall": "2학기",
    "여름": "여름학기", "여름학기": "여름학기", "s": "여름학기", "summer": "여름학기",
    "겨울": "겨울학기", "겨울학기": "겨울학기", "w": "겨울학기", "winter": "겨울학기",
}
_NOT_EARNED_GRADES = {"F", "U", "NP", "W"}

RELOGIN_MESSAGE = (
    "서울대 통합 로그인(SSO) 세션이 없거나 만료돼서 마이스누를 열지 못했어. "
    "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003)으로 다시 로그인한 다음 `snu auth save`로 저장해 줘."
)


class SessionExpired(Exception):
    """SHINE answered that its session ended (`MSG_R002`) or sent a login page instead of JSON."""


# ---------------------------------------------------------------------------
# Session handling
# ---------------------------------------------------------------------------


def _host_of(domain: str) -> str:
    return (domain or "").strip().lstrip(".").lower()


def _is_session_cookie(c: dict[str, Any]) -> bool:
    host = _host_of(str(c.get("domain") or ""))
    return any(host == h or host.endswith("." + h) for h in _SESSION_HOSTS)


def _sso_fingerprint(state_file: Path) -> str:
    """Hash of the SSO cookies the SHINE session was opened from (a new `snu auth save` invalidates the cache)."""
    st = paths.read_private_json(state_file) or {}
    parts = []
    for c in st.get("cookies") or []:
        if not isinstance(c, dict):
            continue
        host = _host_of(str(c.get("domain") or ""))
        name = str(c.get("name") or "")
        if host in _SSO_FINGERPRINT_HOSTS or (host == "snu.ac.kr" and name in _SSO_FINGERPRINT_NAMES):
            parts.append(f"{host}|{name}|{c.get('value') or ''}")
    if not parts:
        return ""
    return hashlib.sha256("\n".join(sorted(parts)).encode("utf-8")).hexdigest()


def _wait_until(browser: Any, done: Callable[[str, str], bool], *, ticks: int = 20) -> str:
    """Poll the browser URL until `done(host, path)`; raise AuthRequiredError on an SSO login prompt."""
    wait_fn = getattr(browser, "wait", time.sleep)
    nsso_ticks = 0
    cur_url = ""
    for _ in range(ticks):
        cur_url = browser.get_url() or ""
        parsed = urllib.parse.urlparse(cur_url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        if host == "my.snu.ac.kr" and "login" in path.lower():
            raise auth.AuthRequiredError(RELOGIN_MESSAGE)
        if host == "nsso.snu.ac.kr" or host.endswith(".nsso.snu.ac.kr"):
            nsso_ticks += 1
            if auth._is_interactive_nsso_login_page(browser, cur_url, nsso_ticks=nsso_ticks):
                raise auth.AuthRequiredError(RELOGIN_MESSAGE)
            wait_fn(1.0)
            continue
        nsso_ticks = 0
        if parsed.scheme.lower() == "https" and done(host, path):
            return cur_url
        wait_fn(1.0)
    raise auth.AuthRequiredError(
        "마이스누 학사정보 화면까지 들어가지 못했어. 로그인이 풀렸을 수 있으니 "
        "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 저장해 줘."
    )


def _establish_cookies() -> list[dict[str, Any]]:
    """Open mySNU -> SHINE in a headless browser with the saved SSO cookies and return the session cookies."""
    from .adapters.browser import get_browser_adapter

    state_fp = paths.browser_state_file()
    if not state_fp.exists():
        raise auth.AuthRequiredError(
            "저장된 서울대 로그인 정보가 없어. `snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003)으로 로그인하고 `snu auth save`로 저장해 줘."
        )
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
        try:
            if not browser.load_state(state_fp):
                raise auth.AuthRequiredError(RELOGIN_MESSAGE)
            browser.open_url(SSO_ENTRY_URL, wait_sec=3.0)
            _wait_until(browser, lambda h, p: h == "my.snu.ac.kr" and p.startswith("/p/"))
            browser.open_url(SHINE_ENTRY_URL, wait_sec=2.0)
            _wait_until(browser, lambda h, p: h == "shine.snu.ac.kr")
            captured = auth.capture_browser_cookies(browser, label="mysnu", site_name="마이스누")
        finally:
            browser.close()
    cookies = [c for c in captured if _is_session_cookie(c)]
    if not any(_host_of(str(c.get("domain") or "")).endswith("shine.snu.ac.kr") for c in cookies):
        raise auth.AuthRequiredError(RELOGIN_MESSAGE)
    return cookies


def _build_opener(cookies: list[dict[str, Any]]) -> urllib.request.OpenerDirector:
    return auth.build_cookie_opener_from_cookies(cookies, require_https=True)


class ShineClient:
    """Calls SHINE JSON endpoints, reopening the session once through SSO when it has ended."""

    def __init__(
        self,
        *,
        establish: Callable[[], list[dict[str, Any]]] | None = None,
        opener_factory: Callable[[list[dict[str, Any]]], Any] | None = None,
    ) -> None:
        self._establish = establish or _establish_cookies
        self._opener_factory = opener_factory or _build_opener
        self._opener: Any = None

    # -- cache -------------------------------------------------------------
    def _load_cached(self) -> list[dict[str, Any]] | None:
        cache = paths.read_private_json(paths.mysnu_state_file())
        if not isinstance(cache, dict):
            return None
        fp = _sso_fingerprint(paths.browser_state_file())
        if not fp or cache.get("sso_fingerprint") != fp:
            return None
        cookies = [c for c in (cache.get("cookies") or []) if isinstance(c, dict) and _is_session_cookie(c)]
        return cookies or None

    def _save_cache(self, cookies: list[dict[str, Any]]) -> None:
        try:
            paths.write_private_json(
                paths.mysnu_state_file(),
                {
                    "sso_fingerprint": _sso_fingerprint(paths.browser_state_file()),
                    "saved_at": int(time.time()),
                    "cookies": cookies,
                },
            )
        except Exception:
            pass

    def _drop_cache(self) -> None:
        try:
            paths.mysnu_state_file().unlink()
        except OSError:
            pass

    def _get_opener(self, *, fresh: bool) -> Any:
        if self._opener is not None and not fresh:
            return self._opener
        cookies = None if fresh else self._load_cached()
        if cookies is None:
            cookies = [c for c in (self._establish() or []) if isinstance(c, dict) and _is_session_cookie(c)]
            self._save_cache(cookies)
        self._opener = self._opener_factory(cookies)
        return self._opener

    # -- calls -------------------------------------------------------------
    def _post(self, opener: Any, path: str, body: dict[str, Any], pgm: str) -> dict[str, Any]:
        url = f"{SHINE_ORIGIN}{path}?" + urllib.parse.urlencode({"cscLocale": "ko_KR", "strPgmCd": pgm})
        req = urllib.request.Request(
            url,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/extJs+sua; charset=utf-8",
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "X-Requested-With": "XMLHttpRequest",
                "Referer": SHINE_REFERER,
                "User-Agent": "Mozilla/5.0 (snu-skill)",
            },
        )
        try:
            with opener.open(req, timeout=25) as resp:
                final_host = (urllib.parse.urlparse(resp.geturl() or url).hostname or "").lower()
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise SessionExpired() from e
            raise RuntimeError(f"마이스누 학사정보 서버가 HTTP {e.code}로 응답했어.") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"마이스누 학사정보 서버에 연결하지 못했어: {e.reason}") from e
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("마이스누 응답이 너무 커서 읽지 않았어.")
        text = raw.decode("utf-8", "replace")
        if SESSION_EXPIRED_MARK in text or final_host != "shine.snu.ac.kr":
            raise SessionExpired()
        try:
            data = json.loads(text)
        except ValueError:
            raise SessionExpired() from None  # an HTML login page instead of JSON
        if not isinstance(data, dict):
            raise RuntimeError("마이스누 응답 형식을 알아보지 못했어.")
        if data.get("exception"):
            msg = scrub_school_message(str(data.get("exception")))[:160]
            raise RuntimeError(f"마이스누가 요청을 거절했어: {msg}")
        return data

    def call(self, path: str, body: dict[str, Any], pgm: str) -> dict[str, Any]:
        try:
            return self._post(self._get_opener(fresh=False), path, body, pgm)
        except SessionExpired:
            self._drop_cache()
        try:
            return self._post(self._get_opener(fresh=True), path, body, pgm)
        except SessionExpired:
            self._drop_cache()
            raise auth.AuthRequiredError(RELOGIN_MESSAGE) from None


    # -- file uploads --------------------------------------------------------
    def _post_multipart(
        self, opener: Any, path: str, fields: dict[str, str], files: list[dict[str, Any]], file_field: str
    ) -> str:
        import uuid

        def _q(v: str) -> str:
            return v.replace("\\", "\\\\").replace('"', "%22").replace("\r", " ").replace("\n", " ")

        boundary = "----snuskill" + uuid.uuid4().hex
        parts: list[bytes] = []
        for k, v in fields.items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{_q(k)}"\r\n\r\n{v}\r\n'.encode("utf-8"))
        for f in files:
            parts.append(
                (
                    f'--{boundary}\r\nContent-Disposition: form-data; name="{_q(file_field)}"; filename="{_q(f["name"])}"\r\n'
                    f'Content-Type: {f.get("content_type") or "application/octet-stream"}\r\n\r\n'
                ).encode("utf-8")
            )
            parts.append(f["data"])
            parts.append(b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        url = f"{SHINE_ORIGIN}{path}"
        req = urllib.request.Request(
            url,
            data=b"".join(parts),
            method="POST",
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Referer": SHINE_REFERER,
                "User-Agent": "Mozilla/5.0 (snu-skill)",
            },
        )
        try:
            with opener.open(req, timeout=120) as resp:
                final_host = (urllib.parse.urlparse(resp.geturl() or url).hostname or "").lower()
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise SessionExpired() from e
            raise RuntimeError(f"마이스누 첨부파일 서버가 HTTP {e.code}로 응답했어.") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"마이스누 첨부파일 서버에 연결하지 못했어: {e.reason}") from e
        text = raw[:MAX_RESPONSE_BYTES].decode("utf-8", "replace")
        if SESSION_EXPIRED_MARK in text or final_host != "shine.snu.ac.kr":
            raise SessionExpired()
        return text

    def upload(self, path: str, fields: dict[str, str], files: list[dict[str, Any]], *, file_field: str = "attcFile") -> str:
        """POST files as multipart/form-data (SHINE's common attachment upload); same SSO re-open as `call`."""
        try:
            return self._post_multipart(self._get_opener(fresh=False), path, fields, files, file_field)
        except SessionExpired:
            self._drop_cache()
        try:
            return self._post_multipart(self._get_opener(fresh=True), path, fields, files, file_field)
        except SessionExpired:
            self._drop_cache()
            raise auth.AuthRequiredError(RELOGIN_MESSAGE) from None

    # -- file downloads ------------------------------------------------------
    def _get_bytes(self, opener: Any, path: str, query: dict[str, str], max_bytes: int) -> tuple[bytes, str]:
        url = f"{SHINE_ORIGIN}{path}?" + urllib.parse.urlencode(query)
        req = urllib.request.Request(
            url, headers={"Accept": "*/*", "Referer": SHINE_REFERER, "User-Agent": "Mozilla/5.0 (snu-skill)"}
        )
        try:
            with opener.open(req, timeout=40) as resp:
                final_host = (urllib.parse.urlparse(resp.geturl() or url).hostname or "").lower()
                ctype = (resp.headers.get("Content-Type") or "").lower()
                raw = resp.read(max_bytes + 1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise SessionExpired() from e
            raise RuntimeError(f"마이스누 파일 서버가 HTTP {e.code}로 응답했어.") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"마이스누 파일 서버에 연결하지 못했어: {e.reason}") from e
        if len(raw) > max_bytes:
            raise RuntimeError("파일이 너무 커서 받지 않았어.")
        head = raw[:512].lstrip().lower()
        if final_host != "shine.snu.ac.kr" or (
            ("text/html" in ctype or head.startswith((b"<!doctype html", b"<html"))) and SESSION_EXPIRED_MARK.encode() in raw
        ):
            raise SessionExpired()
        return raw, ctype

    def fetch(self, path: str, query: dict[str, str], *, max_bytes: int = 20 * 1024 * 1024) -> tuple[bytes, str]:
        """GET a SHINE file (e.g. an issued e-certificate PDF); same one-time SSO re-open as `call`."""
        try:
            return self._get_bytes(self._get_opener(fresh=False), path, query, max_bytes)
        except SessionExpired:
            self._drop_cache()
        try:
            return self._get_bytes(self._get_opener(fresh=True), path, query, max_bytes)
        except SessionExpired:
            self._drop_cache()
            raise auth.AuthRequiredError(RELOGIN_MESSAGE) from None


def _client(client: Any = None) -> Any:
    return client if client is not None else ShineClient()


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _rows(data: dict[str, Any] | None, key: str) -> list[dict[str, Any]]:
    v = (data or {}).get(key)
    if isinstance(v, dict):
        return [v]
    if isinstance(v, list):
        return [r for r in v if isinstance(r, dict)]
    return []


def _first(data: dict[str, Any] | None, key: str) -> dict[str, Any]:
    rows = _rows(data, key)
    return rows[0] if rows else {}


_PII_PATTERNS = (
    re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),  # e-mail
    re.compile(r"\d{6}\s*-\s*\d{7}"),  # resident registration number
    re.compile(r"\d{4}-\d{5}"),  # student number
    re.compile(r"0\d{1,2}[-\s)]*\d{3,4}[-\s]*\d{4}"),  # phone
    re.compile(r"\d{7,}"),  # any other long number
)


def scrub_school_message(text: str) -> str:
    """A school error message with e-mails, resident/student/phone numbers and long numbers masked.

    SHINE's error text can echo the record it failed on; tool results must not carry personal data.
    """
    out = re.sub(r"\s+", " ", text)
    for pat in _PII_PATTERNS:
        out = pat.sub("***", out)
    return out


def _s(v: Any) -> str:
    if v is None:
        return ""
    return re.sub(r"\s+", " ", str(v)).strip()


def _num(v: Any, ndigits: int = 2) -> float | int | None:
    if v is None or v == "":
        return None
    try:
        f = float(str(v).replace(",", ""))
    except ValueError:
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    if f.is_integer():
        return int(f)
    return round(f, ndigits)


def _int(v: Any) -> int | None:
    n = _num(v)
    return int(n) if n is not None else None


def _date(v: Any) -> str:
    s = re.sub(r"[^0-9]", "", _s(v))
    if len(s) >= 8:
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}"
    return _s(v)


def _strip_html(v: Any, limit: int = 400) -> str:
    s = re.sub(r"<br\s*/?>|</p>|</div>|</li>", "\n", str(v or ""), flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html_lib.unescape(s)
    s = "\n".join(re.sub(r"[ \t ]+", " ", ln).strip() for ln in s.splitlines())
    s = re.sub(r"\n{2,}", "\n", s).strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def _term_of(row: dict[str, Any], *, year_key: str = "schyy") -> tuple[int, str, int]:
    year = _int(row.get(year_key)) or 0
    label, order = _TERM_CODES.get((_s(row.get("shtmFg")), _s(row.get("detaShtmFg"))), ("", 9))
    if not label:
        label = _s(row.get("shtmDetaShtm")) or _s(row.get("shtmFgNm")) or "학기 미상"
    return year, label, order


def _term_text(year: int, label: str) -> str:
    return f"{year}년 {label}" if year else label


def _normalize_term(term: str) -> str:
    t = _s(term).lower().replace(" ", "")
    if not t:
        return ""
    if t in _TERM_ALIASES:
        return _TERM_ALIASES[t]
    raise security.InputValidationError("학기는 1, 2, 여름, 겨울 중 하나로 줘.")


def _current_term(c: Any) -> dict[str, Any]:
    """Current academic term as SHINE sees it (falls back to the calendar)."""
    for code in ("F0051", "F0065"):
        try:
            row = _first(
                c.call(
                    "/uni/uni/common/base/findUniCommonDefaultSchaffSche.action",
                    {"SNU": {"strDetaBussCd": code}},
                    PGM_MY_INFO,
                ),
                "GRD_COMM000",
            )
        except auth.AuthRequiredError:
            raise
        except Exception:
            row = {}
        if row.get("schyy") and row.get("shtmFg"):
            year, label, _ = _term_of(row)
            return {"year": year, "term": label, "shtmFg": _s(row.get("shtmFg"))}
    today = clock.today()
    first = 3 <= today.month <= 8
    year = today.year if today.month >= 3 else today.year - 1
    return {"year": year, "term": "1학기" if first else "2학기", "shtmFg": "U000200001" if first else "U000200002"}


# ---------------------------------------------------------------------------
# Grades
# ---------------------------------------------------------------------------

_GRADE_PATH = "/uni/uni/scor/mrtr/"


def _course(r: dict[str, Any]) -> dict[str, Any]:
    grade = _s(r.get("mrksGrdCd"))
    out = {
        "code": _s(r.get("sbjtCd")),
        "section": _s(r.get("ltNo")),
        "name": _s(r.get("sbjtNm")),
        "credits": _num(r.get("acqPnt")),
        "grade": grade,
        "category": _s(r.get("cptnSubmattFgCdNm")),
        "earned": bool(grade) and grade.upper() not in _NOT_EARNED_GRADES,
    }
    if _s(r.get("cptnMjFgNm")):
        out["major_kind"] = _s(r.get("cptnMjFgNm"))
    if _s(r.get("sbjtSubSubhNm")) and _s(r.get("sbjtSubSubhNm")) != out["name"]:
        out["area"] = _s(r.get("sbjtSubSubhNm"))
    if _s(r.get("repeatSbjtYn")).upper() == "Y":
        out["retake"] = True
    if _s(r.get("pntDetmFgNm")) and _s(r.get("pntDetmFgNm")) not in ("일반", "정규"):
        out["credit_type"] = _s(r.get("pntDetmFgNm"))
    return out


def _outside_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in rows:
        year, label, _ = _term_of(r)
        item = {
            "term": _term_text(year, label),
            "name": _s(r.get("sbjtNm")),
            "credits": _num(r.get("acqPnt") if r.get("acqPnt") is not None else r.get("cptnPnt")),
            "grade": _s(r.get("mrksGrdCd")),
            "category": _s(r.get("cptnSubmattFgCdNm")),
        }
        if _s(r.get("pntAcqUnivsNm")):
            item["school"] = _s(r.get("pntAcqUnivsNm"))
        out.append({k: v for k, v in item.items() if v not in ("", None)})
    return out


def mysnu_grades(
    year: int = 0,
    term: str = "",
    course: str = "",
    include_courses: bool = True,
    *,
    client: Any = None,
) -> dict[str, Any]:
    """Own grades from mySNU (나의성적): overall GPA/credits, by major, per term with courses."""
    term_label = _normalize_term(term)
    if year and not (1946 <= int(year) <= 2100):
        raise security.InputValidationError("연도는 네 자리로 줘 (예: 2025).")
    q = _s(course).lower()
    c = _client(client)

    overall_row = _first(c.call(_GRADE_PATH + "findTabCumlMrksYyShtmClsfTtInq01.action", {"SNU": {}}, PGM_GRADES), "GRD_SCOR401")
    term_rows = _rows(c.call(_GRADE_PATH + "findTabCumlMrksYyShtmClsfTtInq01List1.action", {"SNU": {}}, PGM_GRADES), "GRD_SCOR401")
    major_rows = _rows(c.call(_GRADE_PATH + "findTabCumlMrksYyShtmClsfTtInq01List2.action", {"SNU": {}}, PGM_GRADES), "GRD_SCOR402")
    course_rows = _rows(
        c.call(_GRADE_PATH + "findTabCumlMrksYyShtmClsfTtInq02.action", {"SNU": {"strFlag": "all"}}, PGM_GRADES),
        "GRD_SCOR401",
    )
    partial_errors: list[str] = []
    extra: dict[str, list[dict[str, Any]]] = {}
    for key, ep in (
        ("exchange_credits", "findCumlMrksOtschCptnInqList.action"),
        ("recognized_credits", "findCumlMrksPntDetmInqList.action"),
    ):
        try:
            extra[key] = _outside_rows(_rows(c.call(_GRADE_PATH + ep, {"SNU": {}}, PGM_GRADES), "GRD_SCOR401"))
        except auth.AuthRequiredError:
            raise
        except Exception as e:  # these lists are extras; keep the main answer
            partial_errors.append(f"{key}: {security.sanitize_error_text(str(e))}")

    terms: dict[tuple[int, int, str], dict[str, Any]] = {}
    for r in term_rows:
        y, label, order = _term_of(r)
        t = {
            "term": _term_text(y, label),
            "year": y,
            "season": label,
            "credits": _num(r.get("cptnPnt")),
            "gpa": _num(r.get("avgMrks")),
            "gpa_4_0": _num(r.get("avgMrks40")),
            "gpa_4_5": _num(r.get("avgMrks45")),
            "percent": _num(r.get("pctScor")),
            "major_credits": _num(r.get("mjTtPnt")),
            "major_gpa": _num(r.get("mjAvgMrks")),
        }
        remark = " ".join(x for x in (_s(r.get("remk")), _s(r.get("bigo"))) if x)
        if remark:
            t["remark"] = remark
        t["courses"] = []
        terms[(y, order, label)] = t
    for r in course_rows:
        y, label, order = _term_of(r)
        key = (y, order, label)
        if key not in terms:
            terms[key] = {"term": _term_text(y, label), "year": y, "season": label, "courses": []}
        terms[key]["courses"].append(_course(r))

    all_courses = [co for t in terms.values() for co in t["courses"]]
    by_category: dict[str, float] = {}
    for co in all_courses:
        if co["earned"] and isinstance(co.get("credits"), (int, float)):
            cat = co.get("category") or "기타"
            by_category[cat] = by_category.get(cat, 0) + co["credits"]
    by_category = {k: _num(v) for k, v in sorted(by_category.items())}

    selected = []
    for key in sorted(terms):
        t = terms[key]
        if year and t["year"] != int(year):
            continue
        if term_label and t["season"] != term_label:
            continue
        cs = t["courses"]
        if q:
            cs = [co for co in cs if q in co["name"].lower() or q in co["code"].lower() or q in co.get("area", "").lower()]
            if not cs:
                continue
        t = dict(t)
        t["course_count"] = len(t["courses"])
        if include_courses:
            t["courses"] = cs
        else:
            t.pop("courses")
        selected.append(t)

    overall = {
        "credits": _num(overall_row.get("ttPnt")),
        "gpa": _num(overall_row.get("avgMrks")),
        "percent": _num(overall_row.get("pctScor")),
        "scale": 4.3,
    }
    result: dict[str, Any] = {
        "ok": True,
        "source": "마이스누 > 학사정보 > 성적 > 나의성적",
        "overall": overall,
        "by_major": [
            {
                "department": _s(r.get("deptNm")),
                "kind": _s(r.get("cptnMjFgNm")),
                "credits": _num(r.get("mjTtPnt")),
                "gpa": _num(r.get("mjAvgMrks")),
            }
            for r in major_rows
        ],
        "credits_by_category": by_category,
        "term_count": len(terms),
        "terms": selected,
        "not_passed_count": sum(1 for co in all_courses if not co["earned"] and co["grade"]),
        "retake_count": sum(1 for co in all_courses if co.get("retake")),
    }
    for k, v in extra.items():
        if v:
            result[k] = v
    filters = {k: v for k, v in (("year", int(year) if year else None), ("term", term_label), ("course", _s(course))) if v}
    if filters:
        result["filters"] = filters
        if not selected:
            result["note"] = "조건에 맞는 학기나 과목이 없어."
    notes = [
        "평점은 4.3 만점(마이스누 기준)이고, 4.0·4.5 환산 값은 학기별 `gpa_4_0`, `gpa_4_5`에 있어.",
        "`credits_by_category`는 과목별 학점을 F·U를 빼고 더한 계산값이야. 공식 총 이수학점은 `overall.credits`야.",
    ]
    if isinstance(overall["credits"], (int, float)) and by_category:
        summed = sum(v for v in by_category.values() if isinstance(v, (int, float)))
        if abs(summed - overall["credits"]) >= 0.5:
            notes.append("과목별 합계가 공식 총 이수학점과 달라 (재수강으로 지워진 성적, 학점 인정 과목 등 때문일 수 있어).")
    result["notes"] = notes
    if partial_errors:
        result["partial_errors"] = partial_errors
    return result


# ---------------------------------------------------------------------------
# Graduation check (졸업 시뮬레이션 결과)
# ---------------------------------------------------------------------------

_GRAD_PATH = "/uni/uni/grdt/gsim/"


def mysnu_graduation(*, client: Any = None) -> dict[str, Any]:
    """Own graduation requirement status from mySNU's graduation self-check (졸업시뮬레이션 결과조회)."""
    c = _client(client)
    info = _first(c.call(_GRAD_PATH + "findGrdtSimulSlfDiagRunInfo.action", {}, PGM_GRAD_RESULT), "GRD_SREG101")
    undergrad = _s(info.get("progCorsFg")) in ("", UNDERGRAD_PROGRAM)
    grid = "GRD_GRDT720" if undergrad else "GRD_GRDT730"
    try:
        roles = _rows(c.call("/com/com/bsns/user/findUserRepRoleList.action", {}, PGM_MY_INFO), "USER_REP_ROLE_LIST")
        role_cd = _s(roles[0].get("roleCd")) if roles else ""
    except auth.AuthRequiredError:
        raise
    except Exception:
        role_cd = ""
    summary_data = c.call(_GRAD_PATH + "findGrdtSimulSlfDiagRsltInqList01.action", {grid: {"strRoleCd": role_cd}}, PGM_GRAD_RESULT)
    summary = _first(summary_data, grid) or _first(summary_data, "GRD_GRDT720") or _first(summary_data, "GRD_GRDT730")
    majors = _rows(c.call(_GRAD_PATH + "findGrdtSimulSlfDiagRsltInqList03.action", {}, PGM_GRAD_RESULT), "GRD_GRDT710")
    unmet_rows = _rows(c.call(_GRAD_PATH + "findGrdtSimulSlfDiagRsltInqList02.action", {}, PGM_GRAD_RESULT), "GRD_GRDT770")

    result: dict[str, Any] = {
        "ok": True,
        "source": "마이스누 > 학사정보 > 졸업 > 졸업시뮬레이션 결과조회",
        "program": "학사" if undergrad else _s(info.get("progCorsFgNm")) or "대학원",
    }
    if _s(info.get("majorKorNm")) or _s(info.get("departmentKorNm")):
        result["department"] = _s(info.get("departmentKorNm"))
        result["major"] = _s(info.get("majorKorNm"))
    notes: list[str] = []
    if not summary:
        result["simulation"] = None
        notes.append("아직 졸업 시뮬레이션을 실행한 기록이 없어. 마이스누 > 졸업 > 졸업시뮬레이션 실행에서 한 번 돌려야 결과가 생겨.")
    else:
        required = _num(summary.get("cptnBasiPnt"))
        earned = _num(summary.get("cptnPnt"))
        sim: dict[str, Any] = {
            "run_on": _date(summary.get("inptDttm")),
            "graduation_year_rule": _s(summary.get("grdtSchyy")),
            "required_credits": required,
            "earned_credits": earned,
            "registered_credits_this_term": _num(summary.get("tlsnAplyPnt")),
            "earned_plus_registered": _num(summary.get("ttAcqPnt")),
            "by_area": {
                k: _num(summary.get(f))
                for k, f in (
                    ("교양", "cultPnt"),
                    ("전공필수", "mjBTtPnt"),
                    ("전공선택", "mjCTtPnt"),
                    ("일반선택", "gnesPnt"),
                    ("교직", "teachPnt"),
                    ("그 외", "othersPnt"),
                    ("논문", "thssPnt"),
                    ("학부 과목", "bdegrPnt"),
                    ("대학원 과목", "grscPnt"),
                )
                if summary.get(f) is not None
            },
            "verdict": _s(summary.get("comptrGrdtJudtFgNm")),
        }
        if not undergrad and _s(summary.get("thssScrnJudtFgNm")):
            sim["thesis_verdict"] = _s(summary.get("thssScrnJudtFgNm"))
        if isinstance(required, (int, float)) and isinstance(earned, (int, float)):
            sim["credits_short"] = _num(max(0, required - earned))
        result["simulation"] = sim
    result["majors"] = [
        {
            "kind": _s(r.get("mjFgNm")),
            "department": _s(r.get("deptKorNm")),
            "rule_year": _s(r.get("grdtBasiYy")),
            "required_courses": {"needed": _num(r.get("mjrsBasiPnt")), "done": _num(r.get("mjrsCptnPnt"))},
            "elective_courses": {"needed": _num(r.get("mjesBasiPnt")), "done": _num(r.get("mjesCptnPnt"))},
            "major_credits_total": _num(r.get("mjesTotPnt1")),
            "major_gpa": _num(r.get("mjAvgMrks")),
            "verdict": _s(r.get("judtFg")),
        }
        for r in majors
    ]
    result["unmet"] = [
        {
            "condition": _s(r.get("grdtCptnCondKorNm")),
            "area": _s(r.get("submattFgNm")),
            "detail": _s(r.get("unCptnCtnt")).strip(" ,"),
        }
        for r in sorted(unmet_rows, key=lambda r: _int(r.get("seq")) or 0)
    ]

    # Compare with live grades: the simulation is a snapshot taken whenever the student pressed "실행".
    try:
        live = mysnu_grades(include_courses=False, client=c)
        live_credits = (live.get("overall") or {}).get("credits")
        result["live_credits"] = {
            "total": live_credits,
            "by_category": live.get("credits_by_category") or {},
            "note": "지금 성적표 기준 학점이야 (F·U 제외, 이번 학기 수강 중인 과목은 빠짐).",
        }
    except auth.AuthRequiredError:
        raise
    except Exception:
        live_credits = None
    sim = result.get("simulation")
    if sim:
        reasons = []
        if isinstance(live_credits, (int, float)) and isinstance(sim.get("earned_credits"), (int, float)):
            if abs(live_credits - sim["earned_credits"]) >= 0.5:
                reasons.append(f"시뮬레이션의 취득학점({sim['earned_credits']})이 지금 성적표 총 학점({live_credits})과 달라")
        run_on = sim.get("run_on") or ""
        try:
            age = (clock.today() - dt.date.fromisoformat(run_on)).days
            if age > 200:
                reasons.append(f"{run_on}에 돌린 결과야")
        except ValueError:
            pass
        result["stale"] = bool(reasons)
        if reasons:
            result["stale_reason"] = ", ".join(reasons) + "."
            notes.append(
                "이 결과는 마지막으로 졸업 시뮬레이션을 실행했을 때 저장된 거라 지금과 다를 수 있어. "
                "새로 돌리는 건 마이스누 기록을 바꾸는 동작이라 여기서는 하지 않았어 (마이스누 > 졸업 > 졸업시뮬레이션 실행)."
            )
    notes.append("졸업 판정은 학교 시뮬레이션 결과를 그대로 옮긴 거야. 최종 판정은 학과 사무실 확인이 필요해.")
    result["notes"] = notes
    return result


# ---------------------------------------------------------------------------
# Student record (학적)
# ---------------------------------------------------------------------------


def mysnu_record(*, client: Any = None) -> dict[str, Any]:
    """Own student record: status (재학/휴학), year level, majors, advisor, leave/return history, warnings."""
    c = _client(client)
    cur = _current_term(c)
    info = _first(
        c.call(
            "/uni/uni/port/stup/findMyInfo.action",
            {"SNU": {"strSchyy": str(cur["year"]), "strShtmFg": cur["shtmFg"]}},
            PGM_MY_INFO,
        ),
        "GRD_SREG101",
    )
    if not info:
        raise RuntimeError("마이스누에서 학적 정보를 받지 못했어.")
    student = {
        "name": _s(info.get("korNm")) or _s(info.get("name")),
        "name_en": _s(info.get("engNm")),
        "student_id": _s(info.get("stuno")),
        "college": _s(info.get("univsNm")),
        "department": _s(info.get("departmentNm")),
        "major": _s(info.get("majorNm")),
        "level": _s(info.get("colgGrscFgNm")),
        "program": _s(info.get("progCorsFgNm")),
        "student_type": _s(info.get("stdFgNm")),
        "admission_type": _s(info.get("entrCorsFgNm")),
        "day_or_night": _s(info.get("dayngtFgNm")),
    }
    status = {
        "status": _s(info.get("schregFgNm")),
        "detail": _s(info.get("schregModFgNm")),
        "year_level": _int(info.get("shyr")),
        "registered_semesters": _int(info.get("regCnt")),
        "leave_count": _int(info.get("ceastCnt")),
        "max_enrolled_semesters": _int(info.get("enrollLmtShtmCnt")),
        "standard_semesters": _int(info.get("lsnLmtShtmCnt")),
    }
    result: dict[str, Any] = {
        "ok": True,
        "source": "마이스누 > 학사정보 > 학적 > 기본정보, 휴학/복학 신청, 학사경고 조회",
        "as_of_term": _term_text(cur["year"], cur["term"]),
        "student": {k: v for k, v in student.items() if v},
        "status": {k: v for k, v in status.items() if v not in ("", None)},
    }
    partial_errors: list[str] = []

    def _try(label: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except auth.AuthRequiredError:
            raise
        except Exception as e:
            partial_errors.append(f"{label}: {security.sanitize_error_text(str(e))}")
            return None

    majors = _try("majors", lambda: _rows(c.call("/uni/uni/port/stup/findMyMjInfo.action", {}, PGM_MY_INFO), "GRD_SREG524"))
    if majors is not None:
        result["majors"] = [
            {k: v for k, v in (("department", _s(r.get("deptNm"))), ("kind", _s(r.get("mjFgNm"))), ("cancelled_on", _date(r.get("cnclDt")))) if v}
            for r in majors
        ]
    tutors = _try("advisor", lambda: _rows(c.call("/uni/uni/port/stup/findTutorInfo.action", {}, PGM_MY_INFO), "GRD_STUD900"))
    if tutors:
        result["advisors"] = [_s(r.get("name")) for r in tutors if _s(r.get("name"))]

    roles = _try("role", lambda: _rows(c.call("/com/com/bsns/user/findUserRepRoleList.action", {}, PGM_MY_INFO), "USER_REP_ROLE_LIST")) or []
    role_cd = _s(roles[0].get("roleCd")) if roles else ""
    history = _try(
        "history",
        lambda: _rows(
            c.call("/uni/uni/comm/comm/findGnrAplyMngt.action", {"SNU": {"funcName": "uniSchregModAply", "roleCd": role_cd}}, PGM_SCHREG_MOD),
            "GRD_COMM330",
        ),
    )
    if history is not None:
        items = []
        for r in history:
            y, label, _ = _term_of(r)
            items.append(
                {
                    k: v
                    for k, v in (
                        ("term", _term_text(y, label) if y else ""),
                        ("kind", _s(r.get("pgmNm"))),
                        ("content", _s(r.get("aplyCtnt"))),
                        ("applied_on", _date(r.get("aplyDt"))),
                        ("progress", _s(r.get("progStFgNm"))),
                        ("cancelled", _s(r.get("cnclYn")).upper() == "Y" or None),
                    )
                    if v not in ("", None)
                }
            )
        items.sort(key=lambda x: x.get("applied_on", ""), reverse=True)
        result["status_change_history"] = items
    open_now = _try(
        "open_applications",
        lambda: _rows(
            c.call("/uni/uni/comm/comm/findGnrAplyPsbl.action", {"SNU": {"funcName": "uniSchregModAplyPosbList", "roleCd": role_cd}}, PGM_SCHREG_MOD),
            "GRD_COMM450",
        ),
    )
    if open_now is not None:
        result["open_applications"] = [
            {k: v for k, v in (("kind", _s(r.get("pgmNm"))), ("window", _s(r.get("aplyBussNm"))), ("notice", _strip_html(r.get("notiCtnt")))) if v}
            for r in open_now
        ]
    warns = _try(
        "academic_warnings",
        lambda: _rows(c.call("/uni/uni/scor/sawn/findStdAcprobShafWarnCtntInqList.action", {}, PGM_WARNINGS), "GRD_SCOR501"),
    )
    if warns is not None:
        ws = []
        for r in warns:
            y, label, _ = _term_of(r)
            ws.append(
                {
                    "term": _term_text(y, label) if y else _s(r.get("cprobShtmNm")),
                    "kind": _s(r.get("mrksPnshKndFgNm")),
                    "gpa": _num(r.get("avgMrks")),
                    "f_courses": _int(r.get("FSbjtCnt")),
                    "f_credits": _num(r.get("FTtPnt")),
                    "u_courses": _int(r.get("USbjtCnt")),
                    "u_credits": _num(r.get("UTtPnt")),
                }
            )
        result["academic_warnings"] = ws
    result["notes"] = [
        "주민등록번호, 생년월일, 성별, 국적, 교직원 번호는 일부러 돌려주지 않아.",
        "`open_applications`는 지금 마이스누에서 신청 창이 열려 있는 학적 변동(휴학·복학·자퇴 등)이야. 신청 자체는 하지 않았어.",
    ]
    if partial_errors:
        result["partial_errors"] = partial_errors
    return result
