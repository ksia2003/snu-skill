"""
Campus spaces and facilities (`snu_core.facility`).

Three sources:
- 예약하샤 (`ssims.snu.ac.kr`), SNU's space booking system: practice rooms, study rooms, seminar rooms,
  the 두레문예관 (67동) rooms and stage, lecture rooms for groups. Reads are the student's own data
  (`personal-read`); booking and cancelling are acts (`full`) with a preview by default.
- 시설고장신고 (`sfims.snu.ac.kr/voc`), the campus facility repair-report desk: my reports, the
  building/floor/room lookups, submit and cancel a report (acts, preview by default).
- Cultural and student venues that have no booking system of their own (풍산마당, 파워플랜트,
  학생회관, 두레 공연장, 문화관): a public guide of how each one is booked, read live from the official
  pages where possible.

Session: the saved SNU SSO cookies are walked through each site's own SSO relay with plain HTTP (the
headless browser is only a fallback for ssims); only that site's cookies are kept, in a `0600` file in the
data folder tied to the SSO session they came from, and reopened once automatically when the site says the
session ended.

Output is a whitelist: the student's own name, number, phone and e-mail are never copied into results,
and other people's names, phones and e-mails (other bookings on a room's calendar, booking managers) are
dropped; only times and statuses are kept.
"""

from __future__ import annotations

import datetime as dt
import html as html_lib
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import auth, clock, paths, security, sso

KST = clock.KST
MAX_RESPONSE_BYTES = 6 * 1024 * 1024


class SessionExpired(Exception):
    """The site sent its SSO relay / a login page instead of the expected answer."""


class SiteError(RuntimeError):
    """The site answered with its own error page (not a session problem)."""


# ---------------------------------------------------------------------------
# Sites
# ---------------------------------------------------------------------------

SSIMS = {
    "key": "ssims",
    "host": "ssims.snu.ac.kr",
    "origin": "https://ssims.snu.ac.kr",
    "entry": "https://ssims.snu.ac.kr/index.do",
    "name": "예약하샤(공간예약시스템)",
    "landing": ("/index.do", "/main.do", "/resvuser/"),
}
SFIMS = {
    "key": "sfims",
    "host": "sfims.snu.ac.kr",
    "origin": "https://sfims.snu.ac.kr",
    "entry": "https://sfims.snu.ac.kr/voc/voc_mylist.jsp",
    "name": "시설고장신고(sfims)",
    "landing": ("/voc/",),
    # the report pages read the SSO token cookie on .snu.ac.kr on every request, and the write page also
    # needs a session opened through the site's own SSO relay (SSOService.do), so always run the relay
    "relay_always": True,
    "extra_cookies": {"snu.ac.kr": ("pni_token",)},
}

SSIMS_URL = "https://ssims.snu.ac.kr/index.do"
SFIMS_URL = "https://sfims.snu.ac.kr/voc/voc_mylist.jsp"


def state_file() -> Path:
    return paths.get_data_dir() / "facility_state.json"


def _cookie_host(c: dict[str, Any]) -> str:
    return str(c.get("domain") or "").strip().lstrip(".").lower()


def _keep_cookie(site: dict[str, Any], c: dict[str, Any]) -> bool:
    host = _cookie_host(c)
    if host == site["host"]:
        return True
    return str(c.get("name") or "") in (site.get("extra_cookies") or {}).get(host, ())


def _logged_in_html(site: dict[str, Any], text: str) -> bool:
    if site["key"] == "ssims":
        m = re.search(r"if\(\s*'([^']*)'\s*!=\s*''\s*\)", text or "")
        return bool(m and m.group(1))
    m = re.search(r'const _USER_ID\s*=\s*"([^"]*)"', text or "")
    return bool(m and m.group(1))


def _sso_site(site: dict[str, Any]) -> sso.Site:
    """The site's SSO handoff (`references/login.md` §3). The report site needs its own relay
    (site `SSOService.do` -> SSO -> site) to have run even when its pages already show the student."""

    def relayed(w: sso.Walk) -> bool:
        return any((urllib.parse.urlsplit(u).hostname or "").lower() == sso.SSO_HOST for u in w.visited)

    def done(w: sso.Walk, p: sso.Page) -> bool:
        return _logged_in_html(site, p.text) and (not site.get("relay_always") or relayed(w))

    def step(w: sso.Walk, p: sso.Page) -> sso.Page | None:
        # the relay can end on another page of the site (e.g. the staff main page): open the entry once more
        if p.host == site["host"] and not p.forms() and not w.visited.count(site["entry"]) > 1:
            return w.fetch(site["entry"])
        return None

    return sso.Site(
        key=site["key"], name=site["name"], hosts=frozenset({site["host"]}),
        start=lambda w: w.fetch(site["entry"]), done=done, auto_forms=("loginForm",), step=step,
    )


def _establish_any(site: dict[str, Any]) -> list[dict[str, Any]]:
    """A new session on the site, handed over from the saved SSO login without a browser."""
    cookies = [c for c in sso.enter(_sso_site(site)) if _keep_cookie(site, c)]
    if not any(c.get("name") == "JSESSIONID" for c in cookies):
        sso.lost(site["name"], "세션을 받지 못했어")
    return cookies


def _build_opener(cookies: list[dict[str, Any]]) -> urllib.request.OpenerDirector:
    return auth.build_cookie_opener_from_cookies(cookies, require_https=True)


def _multipart(
    fields: dict[str, Any], files: list[tuple[str, str, bytes, str]], tail: dict[str, Any] | None = None
) -> tuple[bytes, str]:
    """multipart/form-data body: `fields`, then the files, then `tail` fields (the order the pages use)."""
    boundary = "----snuskill" + secrets.token_hex(12)
    out = bytearray()

    def field(k: str, v: Any) -> None:
        out.extend(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n".encode())
        out.extend(("" if v is None else str(v)).encode("utf-8") + b"\r\n")

    for k, v in fields.items():
        field(k, v)
    for field_name, name, data, ctype in files:
        safe = name.replace('"', "_").replace("\r", "").replace("\n", "")
        out += (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"; filename=\"{safe}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n"
        ).encode("utf-8")
        out += data + b"\r\n"
    for k, v in (tail or {}).items():
        field(k, v)
    out += f"--{boundary}--\r\n".encode()
    return bytes(out), f"multipart/form-data; boundary={boundary}"


def _looks_logged_out(site: dict[str, Any], text: str) -> bool:
    head = text[:20000]
    if re.search(r'<form\b[^>]*name="frmSSO"', head) and "nsso.snu.ac.kr" in head:
        return True
    if site["key"] == "sfims":
        m = re.search(r'const _USER_ID\s*=\s*"([^"]*)"', head)
        return bool(m and not m.group(1))
    m = re.search(r"if\(\s*'([^']*)'\s*!=\s*''\s*\)", head)
    return bool(m and not m.group(1))


def rsa_encrypt_hex(text: str, n_hex: str, e_hex: str = "10001", *, rand: Callable[[int], bytes] | None = None) -> str:
    """RSA PKCS#1 v1.5 (type 2) encryption, hex output, matching the page's JSBN `RSAKey.encrypt`.

    JSBN encodes the text as UTF-8, pads to the key size with non-zero random bytes, and prints the result as
    hex without left padding (only a leading '0' to make the length even).
    """
    n = int(n_hex, 16)
    e = int(e_hex, 16)
    k = (n.bit_length() + 7) // 8
    msg = text.encode("utf-8")
    if len(msg) > k - 11:
        raise security.InputValidationError("암호화할 값이 너무 길어.")
    rnd = rand or os.urandom
    pad = bytearray()
    while len(pad) < k - 3 - len(msg):
        pad += bytes(b for b in rnd(k) if b != 0)
    block = b"\x00\x02" + bytes(pad[: k - 3 - len(msg)]) + b"\x00" + msg
    c = pow(int.from_bytes(block, "big"), e, n)
    h = format(c, "x")
    return h if len(h) % 2 == 0 else "0" + h


class SiteClient:
    """Calls one SSO site (ssims or sfims) with its own cookies, reopening the session once when it ended."""

    def __init__(
        self,
        site: dict[str, Any],
        *,
        establish: Callable[[], list[dict[str, Any]]] | None = None,
        opener_factory: Callable[[list[dict[str, Any]]], Any] | None = None,
    ) -> None:
        self._login = sso.current()  # the login this action belongs to (shared within one command)
        self.site = site
        self._establish = establish or (lambda: _establish_any(site))
        self._opener_factory = opener_factory or _build_opener
        self._opener: Any = None
        self.cache: dict[str, Any] = {}

    # -- cookie cache --------------------------------------------------------
    def _load_cached(self, expected: str) -> list[dict[str, Any]] | None:
        cache = paths.read_private_json(state_file())
        if not isinstance(cache, dict):
            return None
        entry = cache.get(self.site["key"])
        if not isinstance(entry, dict):
            return None
        fp = expected
        if not fp or entry.get("sso_fingerprint") != fp:
            return None
        cookies = [c for c in (entry.get("cookies") or []) if isinstance(c, dict) and _keep_cookie(self.site, c)]
        return cookies or None

    def _save_cache(self, cookies: list[dict[str, Any]], opened_from: str) -> None:
        def write() -> None:
            cache = paths.read_private_json(state_file()) or {}
            if not isinstance(cache, dict):
                cache = {}
            cache[self.site["key"]] = {
                "sso_fingerprint": opened_from,
                "saved_at": int(time.time()),
                "cookies": cookies,
            }
            paths.write_private_json(state_file(), cache)

        try:
            sso.save_if_same(opened_from, write)  # not tied to a login saved while the site opened
        except Exception:
            pass

    def _drop_cache(self) -> None:
        sso.drop_if_same(state_file(), self._login.fp, key=self.site["key"])

    def _get_opener(self, *, fresh: bool) -> Any:
        if self._opener is not None and not fresh:
            return self._opener
        opened_from = self._login.hold()
        cookies = None if fresh else self._load_cached(opened_from)
        if cookies is None:
            with self._login.active():  # entered with this action's login, whatever was saved since
                cookies = [c for c in (self._establish() or []) if isinstance(c, dict) and _keep_cookie(self.site, c)]
            self._save_cache(cookies, opened_from)
        self._opener = self._opener_factory(cookies)
        return self._opener

    # -- transport -------------------------------------------------------------
    def _send(self, opener: Any, path: str, data: Any, want: str, referer: str, content_type: str = "") -> Any:
        origin = self.site["origin"]
        url = origin + path
        body: bytes | None
        if data is None:
            body = None
        elif isinstance(data, (bytes, bytearray)):
            body = bytes(data)
        else:
            body = urllib.parse.urlencode({k: "" if v is None else str(v) for k, v in data.items()}).encode("utf-8")
        headers = {
            "User-Agent": "Mozilla/5.0 (snu-skill)",
            "Referer": referer or self.site["entry"],
            "Accept": "application/json, text/javascript, */*; q=0.01" if want in ("json", "text") else "text/html,*/*;q=0.8",
        }
        if want in ("json", "text"):
            headers["X-Requested-With"] = "XMLHttpRequest"
        if body is not None:
            headers["Content-Type"] = content_type or "application/x-www-form-urlencoded; charset=UTF-8"
        req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET", headers=headers)
        try:
            with opener.open(req, timeout=30) as resp:
                final = resp.geturl() or url
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise SessionExpired() from e
            raise SiteError(f"{self.site['name']} 사이트가 HTTP {e.code}로 응답했어.") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"{self.site['name']} 사이트에 연결하지 못했어: {e.reason}") from e
        if len(raw) > MAX_RESPONSE_BYTES:
            raise SiteError(f"{self.site['name']} 응답이 너무 커서 읽지 않았어.")
        fp = urllib.parse.urlparse(final)
        final_host = (fp.hostname or "").lower()
        if final_host == "snucert.snu.ac.kr" or "/waf/" in (fp.path or ""):
            # the campus web firewall's "Server Error Occurred!!" page: the request was refused, the session is fine
            raise SiteError(f"{self.site['name']}가 요청을 거절했어 (학교 웹방화벽 오류 페이지). 값이 맞지 않거나 이 경로를 막아 둔 거야.")
        if final_host != self.site["host"] or "SSOService" in (fp.path or ""):
            raise SessionExpired()
        text = raw.decode("utf-8", "replace").lstrip("﻿")
        if _looks_logged_out(self.site, text):
            raise SessionExpired()
        if want == "json":
            stripped = text.strip()
            if not stripped.startswith(("{", "[")):
                if "Server Error" in stripped[:3000] or "<title>" in stripped[:3000].lower():
                    raise SiteError(f"{self.site['name']}가 오류 페이지를 돌려줬어 (요청이 거절됐거나 값이 맞지 않음).")
                raise SessionExpired()
            try:
                out = json.loads(stripped)
            except ValueError:
                raise SiteError(f"{self.site['name']} 응답 형식을 알아보지 못했어.") from None
            return out
        return text

    def _call(self, path: str, data: Any, want: str, referer: str = "", content_type: str = "") -> Any:
        try:
            return self._send(self._get_opener(fresh=False), path, data, want, referer, content_type)
        except SessionExpired:
            self._drop_cache()
        try:
            return self._send(self._get_opener(fresh=True), path, data, want, referer, content_type)
        except SessionExpired:
            self._drop_cache()
            sso.lost(self.site["name"], "새로 들어가도 세션이 바로 끊겼어")

    def json(self, path: str, data: dict[str, Any] | None = None, *, referer: str = "") -> Any:
        return self._call(path, data or {}, "json", referer)

    def text(self, path: str, data: dict[str, Any] | None = None, *, referer: str = "") -> str:
        """POST form data (or GET when `data` is None) and return the body as text."""
        return self._call(path, data, "text", referer)

    def page(self, path: str, data: dict[str, Any] | None = None, *, referer: str = "") -> str:
        return self._call(path, data, "html", referer)

    def upload(
        self, path: str, fields: dict[str, Any], files: list[tuple[str, str, bytes, str]], *,
        tail: dict[str, Any] | None = None, want: str = "text", referer: str = "",
    ) -> Any:
        body, ctype = _multipart(fields, files, tail)
        return self._call(path, body, want, referer, ctype)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\d)(01[016789]|0\d{1,2})[-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d)")
_BASE64_IMG_RE = re.compile(r"data:image/[^\"')\s]+", re.I)

UNVERIFIED_NOTE = (
    "이 요청은 사이트 화면의 스크립트를 그대로 재현했지만 실제로 보내 본 적은 아직 없어. "
    "보낸 뒤에는 사이트에서 결과를 꼭 다시 확인해 줘."
)


def _s(v: Any) -> str:
    return "" if v is None else str(v).strip()


def _now() -> dt.datetime:
    return clock.now()


def _html_text(raw: Any, limit: int = 4000) -> str:
    """Plain text of an HTML fragment (embedded images dropped)."""
    t = _BASE64_IMG_RE.sub("", _s(raw))
    t = re.sub(r"<(script|style)\b.*?</\1>", " ", t, flags=re.S | re.I)
    t = re.sub(r"<br\s*/?>|</(p|div|li|tr|h\d)>", "\n", t, flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = html_lib.unescape(t).replace("\xa0", " ")
    lines = [" ".join(x.split()) for x in t.split("\n")]
    out = "\n".join(x for x in lines if x)
    if len(out) > limit:
        out = out[:limit].rstrip() + " …"
    return out


def _scrub(text: str) -> str:
    """Drop e-mail addresses and phone numbers (other people's contact data)."""
    return _PHONE_RE.sub("[전화번호 생략]", _EMAIL_RE.sub("[이메일 생략]", text or ""))


def _parse_date(v: Any, *, field: str = "date") -> dt.date:
    s = _s(v).lower()
    today = _now().date()
    if s in ("", "today", "오늘"):
        return today
    if s in ("tomorrow", "내일"):
        return today + dt.timedelta(days=1)
    if s in ("모레",):
        return today + dt.timedelta(days=2)
    m = re.fullmatch(r"(\d{4})[-./]?(\d{1,2})[-./]?(\d{1,2})", s)
    if not m:
        raise security.InputValidationError(f"{field}는 YYYY-MM-DD 형식으로 줘.")
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise security.InputValidationError(f"{field} 날짜가 올바르지 않아.") from None


def _parse_time(v: Any, *, field: str = "time") -> tuple[str, str]:
    s = _s(v)
    m = re.fullmatch(r"(\d{1,2})(?::?(\d{2}))?(?:시)?", s)
    if not m:
        raise security.InputValidationError(f"{field}는 HH:MM 형식으로 줘 (예: 19:00).")
    h, mi = int(m.group(1)), int(m.group(2) or 0)
    if not (0 <= h <= 24 and 0 <= mi < 60) or (h == 24 and mi):
        raise security.InputValidationError(f"{field} 시각이 올바르지 않아.")
    return f"{h:02d}", f"{mi:02d}"


def _hm_to_min(v: Any) -> int | None:
    m = re.match(r"\s*(\d{1,2}):?(\d{2})", _s(v))
    if not m:
        return None
    return int(m.group(1)) * 60 + int(m.group(2))


def _min_to_hm(m: int) -> str:
    return f"{m // 60:02d}:{m % 60:02d}"


def _int(v: Any, default: int | None = None) -> int | None:
    try:
        return int(float(_s(v)))
    except (TypeError, ValueError):
        return default


def _data(resp: Any) -> list[dict[str, Any]]:
    d = resp.get("data") if isinstance(resp, dict) else None
    return [x for x in d if isinstance(x, dict)] if isinstance(d, list) else []


def _options(combo: Any) -> list[dict[str, str]]:
    """`<option value=… data-x=…>label</option>` list of a site combo string."""
    out = []
    for m in re.finditer(r"<option\b([^>]*)>(.*?)</option>", _s(combo), re.S | re.I):
        attrs: dict[str, str] = {}
        for name, sq, dq in re.findall(r"([\w-]+)\s*=\s*(?:'([^']*)'|\"([^\"]*)\")", m.group(1)):
            attrs[name.lower()] = html_lib.unescape(sq if sq else dq)
        val = attrs.get("value", "")
        if not val:
            continue
        attrs["label"] = _html_text(m.group(2), 200)
        out.append(attrs)
    return out


# ---------------------------------------------------------------------------
# 예약하샤 (ssims)
# ---------------------------------------------------------------------------

CAMPUS = {"campFg": "C010500001", "campFgNm": "관악", "ORG_EV_FLAG": "false"}
P_COM = {
    "P_com_rv21_use": "USE", "P_com_rv21_aply": "APLY", "P_com_rv12_m": "RV12000002", "P_com_rv12_d": "RV12000001",
    "P_com_rv11_aply": "RV11000001", "P_com_cm10_etc_09": "CM10000002", "P_com_cm10_etc_08": "CM10000001",
    "P_com_rv03_all": "RV03000006", "P_com_rv03_out": "RV03000005", "P_com_rv03_snu": "RV03000004",
    "P_com_rv03_othr": "RV03000003", "P_com_rv03_posi": "RV03000002", "P_com_rv03_rspy": "RV03000001",
    "resv_respr_role": "C01ES01D", "P_com_rv16_02": "RV16000002",
}
SEARCH_FILTERS = {
    "breuCd": "", "bdCd": "", "reserInstClsfCd": "", "gdCdArr": "", "bdSlantYn": "", "bdAutoDoorYn": "",
    "bdElevtrYn": "", "dspsnToiletOfcuseYn": "", "dspsnToiletMaleYn": "", "dspsnToiletFemaleYn": "",
    "autoDoorYn": "", "rmEntrcSlantYn": "", "rmInsdStairsYn": "", "perhrAmtYn": "",
}
MY_LIST_CODES = {
    "P_com_rv21_use": "USE", "P_com_rv21_aply": "APLY",
    "P_com_rv15_00": "RV15000001", "P_com_rv15_01": "RV15000002", "P_com_rv15_02": "RV15000003",
    "P_com_rv15_03": "RV15000004", "P_com_rv15_05": "RV15000006",
    "P_com_rv16_01": "RV16000001", "P_com_rv16_02": "RV16000002", "P_com_rv16_03": "RV16000003",
    "P_com_rv16_04": "RV16000004", "P_com_rv16_05": "RV16000005", "P_com_rv17_cd": "RV17000001",
}
ACCP_STATUS = {
    "RV16000001": "신청(승인 대기)", "RV16000002": "승인(확정)", "RV16000003": "반려",
    "RV16000004": "담당자 취소", "RV16000005": "사용자 취소",
}
PAY_STATUS = {
    "RV15000001": "금액 미확정", "RV15000002": "완납", "RV15000003": "미납", "RV15000004": "무료",
    "RV15000006": "정산 대기",
}
REJECT_REASONS = {
    "A1_1": "예약 가능한 요일이 아니야",
    "A2_1": "휴일이라 예약할 수 없어",
    "A3_1": "운영 시간 밖이야",
    "A4_1": "사용 인원이 기준에 맞지 않아",
    "A5_1": "예약 가능한 시간 범위(최소·최대 시간)를 벗어났어",
    "A6_1": "그 시간에 이미 다른 예약이 있어",
    "A7_1": "그 시간에 수업이 있어",
    "A8": "예약이 제한된 사용자야",
}
# every `fn_ajax` call of the student pages appends these (no `.tab-pane.active` there -> 'adm')
PGM_IDS = {"INPT_PGM_ID": "adm", "MOD_PGM_ID": "adm"}
# the booking form's own fields (every id'd input/select/textarea in #bodyContentArea-RESV of resv.do, in page
# order), read by its 예약신청하기 handler; text as typed, dates digits only, selects '' at the placeholder,
# checkboxes Y/N
BOOK_FORM_FIELDS = (
    "ACCP_RECA_RESN", "DRWUPR_PERS_NO", "APLYT_STTS_FG", "POSI_BREU_CD", "POSI_DEPT_CD", "RESER_INST_CLSF_CD",
    "SPACE_CD", "APLY_GRP_NO", "APLYT_NM", "POSI_NMS", "APLYT_CNTINFO", "APLYT_EMAIL", "ROOM_NM",
    "RESER_APLY_TYPE_CD", "SPACE_RESER_GRP_NM", "SPACE_RESER_USE_DT", "SPACE_RESER_FR_T", "SPACE_RESER_FR_M",
    "SPACE_RESER_TO_T", "SPACE_RESER_TO_M", "SPACE_RESER_TTL", "SPACE_RESER_CTNT", "SPACE_FILE_GRP_NO",
    "SPACE_FILE_FG", "USE_OUTSID_RCNT", "PERS_INFO_UTILIZ_CONSNT_YN", "ATTNT_CTNT_CONSNT_YN", "INUS_CONSNT_YN",
    "AMT_AGREE_YN",
)
# fn_getUserParam's keys, merged into the save body after the form fields
USER_PARAM_KEYS = (
    "S_PERS_NO", "STORG_PERS_GRP_GBN", "STORG_BIZTP_FG", "STORG_PERS_NO", "STORG_POSI_BREU", "STORG_POSI_DEPT",
    "STORG_GRP_NO", "STORG_GRP_NM", "spaceBiztpFg", "posiBreuCd",
)
LECTURE_ROOM_CLSF = "RC01000001"
STAGE_67_CLSF = "RC04000004"
CONSENT_ITEMS = (
    # (confirm id, form field, rules flag, notice code, label)
    ("privacy", "PERS_INFO_UTILIZ_CONSNT_YN", "PERS_INFO_CONSNT_NECE_YN", "SY04000008", "개인정보 수집·이용 동의"),
    ("usage_guide", "INUS_CONSNT_YN", "INUS_CONSNT_NECE_YN", "SY04000009", "이용안내(이용약관) 확인·동의"),
    ("rules_pledge", "ATTNT_CTNT_CONSNT_YN", "ATTNT_CTNT_CONSNT_NECE_YN", "SY04000010", "공간 사용 수칙 준수 서약(주의사항)"),
)


class Ssims:
    """예약하샤 calls with the student's identity parameters (read from the site, kept in memory only)."""

    def __init__(self, client: Any = None) -> None:
        self.c = client or SiteClient(SSIMS)
        self._ident: dict[str, Any] | None = None
        self._rooms: list[dict[str, Any]] | None = None
        self.group: dict[str, Any] | None = None  # booking as one of the student's groups

    # identity -----------------------------------------------------------------
    def identity(self) -> dict[str, Any]:
        if self._ident is not None:
            return self._ident
        page = self.c.page("/resvuser/mypage.do", {})
        m = re.search(r"if\(\s*'([^']*)'\s*!=\s*''\s*\)", page)
        persno = m.group(1) if m else ""
        if not persno:
            # Only a signed-out page means a new login; a page we can't read is a site change.
            if _looks_logged_out(SSIMS, page):
                sso.lost(SSIMS["name"], "내 정보 화면이 로그인 전 화면으로 나왔어")
            raise SiteError("예약하샤 내 정보 화면에서 본인 번호를 찾지 못했어. 사이트 화면이 바뀐 것 같아.")
        opts = _data(self.c.json("/resvuser/main/getBiztpFgList.do", {"S_PERS_NO": persno}))
        if not opts:
            raise SiteError("예약하샤에서 예약 자격(신분) 정보를 받지 못했어.")
        dm = re.search(r"fn_setResvBasiBiztpFg\([^)]*?'(CM\d{8})'", page)
        pick = next((o for o in opts if dm and o.get("value") == dm.group(1)), opts[0])
        groups = []
        try:
            g = self.c.json("/resvuser/main/getGrpNoList.do", {"S_PERS_NO": persno})
            for o in _options(g.get("rComboStr")):
                groups.append({
                    "group_no": o.get("value", ""), "name": o.get("label", ""),
                    "can_book_as_group": o.get("data-posbyn", "") == "Y",
                    "outside_group": o.get("data-outyn", "") == "Y",
                })
        except SiteError:
            pass
        ident = {
            "S_PERS_NO": persno, "STORG_PERS_GRP_GBN": "P", "STORG_BIZTP_FG": _s(pick.get("value")),
            "STORG_PERS_NO": persno, "STORG_POSI_BREU": _s(pick.get("posibreu")),
            "STORG_POSI_DEPT": _s(pick.get("posidept")), "STORG_GRP_NO": "", "STORG_GRP_NM": "",
            "spaceBiztpFg": _s(pick.get("value")), "posiBreuCd": _s(pick.get("posibreu")),
        }
        self._ident = {
            "params": ident,
            "persno": persno,
            "status_label": _s(pick.get("text")),
            "options": [{"code": _s(o.get("value")), "label": _s(o.get("text"))} for o in opts],
            "groups": groups,
        }
        return self._ident

    def params(self, *, camp: bool = True, group_no: str = "") -> dict[str, Any]:
        """The page's `fn_getUserParam` keys (its sessionStorage). A booking as a group (`self.group`, chosen
        like the site's right-hand panel) sends G, the group's number and name and an empty identity code,
        exactly as `fn_setResvBasiBiztpFg` stores them."""
        ident = self.identity()
        p = dict(ident["params"])
        grp = self.group or ({"group_no": group_no, "name": ""} if group_no else None)
        if grp:
            p.update(STORG_PERS_GRP_GBN="G", STORG_BIZTP_FG="", STORG_GRP_NO=grp["group_no"],
                     STORG_GRP_NM=grp.get("name", ""), spaceBiztpFg="")
        if camp:
            p.update(CAMPUS, LMT_PSN_NO=(grp or {}).get("group_no") or ident["persno"])
        return p

    # rooms ----------------------------------------------------------------------
    def posi_rooms(self) -> list[dict[str, Any]]:
        if self._rooms is None:
            self._rooms = _data(self.c.json("/resvuser/posipage/getPosiPageRmList.do", self.params()))
        return self._rooms

    def search(self, day: dt.date, *, fr: str = "", to: str = "", people: int | None = None, space_cd: str = "", rows: int = 100) -> dict[str, Any]:
        p = self.params()
        p.update(P_COM)
        p.update(SEARCH_FILTERS)
        p.update(
            listCall_FR_gbn="MAIN", S_SPACE_CD=space_cd, S_BD_CD="", reserUseDt=day.strftime("%Y%m%d"),
            S_SPACE_RESER_FR_TM=fr, S_SPACE_RESER_TO_TM=to, S_ACCEPT_RCNT="" if not people else str(people),
            S_FR_NO=1, S_TO_NO=rows,
        )
        return self.c.json("/space/searchEngine.do", p)

    def resolve_room(self, room: Any, *, day: dt.date | None = None) -> dict[str, Any]:
        """A room the student may book, by its space code (from `facility_rooms`) or a unique part of its name."""
        q = _s(room)
        if not q:
            raise security.InputValidationError("room에 공간 코드(space_cd)나 방 이름을 줘.")
        rooms = self.posi_rooms()
        exact = [r for r in rooms if _s(r.get("SPACE_CD")) == q]
        if exact:
            return exact[0]
        if re.fullmatch(r"[0-9A-Z]{8,20}", q) and day is not None:
            found = _data(self.search(day, space_cd=q, rows=5))
            if found:
                return found[0]
        ql = q.replace(" ", "").lower()
        hits = [r for r in rooms if ql in (_s(r.get("BD_NM")) + _s(r.get("ROOM_NM")) + _s(r.get("ROOM_CD"))).replace(" ", "").lower()]
        if len(hits) == 1:
            return hits[0]
        if not hits:
            raise security.InputValidationError(f"'{q}'에 맞는 예약 가능 공간을 찾지 못했어. \ue000facility_rooms\ue001로 space_cd를 먼저 확인해 줘.")
        names = ", ".join(f"{_s(r.get('BD_NM'))} {_s(r.get('ROOM_NM'))}({_s(r.get('SPACE_CD'))})" for r in hits[:8])
        raise security.InputValidationError(f"'{q}'에 맞는 공간이 여러 개야: {names}. space_cd로 골라 줘.")

    @staticmethod
    def room_keys(r: dict[str, Any]) -> dict[str, str]:
        return {
            "SPACE_CD": _s(r.get("SPACE_CD")), "RESER_BASI_CD": _s(r.get("RESER_BASI_CD")),
            "BUSS_BASI_SEQ": _s(r.get("BUSS_BASI_SEQ")), "RM_BREU_CD": _s(r.get("RM_BREU_CD")),
        }

    def basi(self, keys: dict[str, str], day: dt.date, fr: tuple[str, str], to: tuple[str, str]) -> dict[str, Any]:
        p = self.params()
        p.update(P_COM)
        p.update({k: keys[k] for k in ("RESER_BASI_CD", "SPACE_CD", "BUSS_BASI_SEQ")})
        p.update(
            SPACE_RESER_USE_DT=day.isoformat(), reserUseDt=day.strftime("%Y%m%d"),
            SPACE_RESER_FR_T=fr[0], SPACE_RESER_FR_M=fr[1], SPACE_RESER_FR_TM=fr[0] + fr[1],
            SPACE_RESER_TO_T=to[0], SPACE_RESER_TO_M=to[1], SPACE_RESER_TO_TM=to[0] + to[1],
        )
        r = self.c.json("/resvuser/resv/getReserBasiInfo.do", p)
        return r.get("dtlMap") if isinstance(r.get("dtlMap"), dict) else {}

    def day_params(self, keys: dict[str, str], day: dt.date, fr: tuple[str, str], to: tuple[str, str]) -> dict[str, Any]:
        p = self.params(camp=False)
        p.update(keys, reserUseDt=day.strftime("%Y%m%d"), SPACE_RESER_FR_T=fr[0], SPACE_RESER_TO_T=to[0],
                 SPACE_RESER_FR_M=fr[1], SPACE_RESER_TO_M=to[1])
        return p

    def calendar_params(self, keys: dict[str, str], day: dt.date, end: dt.date) -> dict[str, Any]:
        return {
            "RESER_BASI_CD": keys["RESER_BASI_CD"], "SPACE_CD": keys["SPACE_CD"], "BUSS_BASI_SEQ": keys["BUSS_BASI_SEQ"],
            "SPACE_RESER_USE_DT": day.isoformat(), "reserUseDt": day.strftime("%Y%m%d"),
            "spaceBiztpFg": self.identity()["params"]["spaceBiztpFg"], "RM_BREU_CD": keys["RM_BREU_CD"],
            "STORG_GRP_NO": "", "FILE_11": "CM06000001", "S_FR_DT": day.strftime("%Y%m%d"), "S_TO_DT": end.strftime("%Y%m%d"),
        }

    def room_dtl(self, keys: dict[str, str], day: dt.date) -> dict[str, Any]:
        """The booking page's own first read (`/resvuser/detail/getRmDtl`, its `Dtlmap`), sent with the page's
        parameters: the room's full name (ROOM_NM), its managing office and the participant-count options."""
        p: dict[str, Any] = {
            "RESER_BASI_CD": keys["RESER_BASI_CD"], "SPACE_CD": keys["SPACE_CD"], "BUSS_BASI_SEQ": keys["BUSS_BASI_SEQ"],
            "SPACE_RESER_NO": "", "reserUseDt": day.strftime("%Y%m%d"), "SPACE_RESER_USE_DT": day.isoformat(),
            "P_com_rv16_01": "RV16000001", "P_com_rv16_03": "RV16000003", "P_com_rv15_00": "RV15000001", "FILE_11": "CM06000001",
        }
        p.update(self.params(camp=False))
        p.update(PGM_IDS)
        r = self.c.json("/resvuser/detail/getRmDtl.do", p)
        dtl = r.get("dtlMap") if isinstance(r, dict) and isinstance(r.get("dtlMap"), dict) else {}
        return {"dtl": dtl, "outside_options": [o["value"] for o in _options((r or {}).get("rComboStr"))]}

    def purposes(self) -> list[dict[str, str]]:
        r = self.c.json("/comboMake/getCmCdCombo.do", {"flag": "false", "up_cd": "RV14"})
        return [{"code": o["value"], "label": o["label"]} for o in _options(r.get("rComboStr"))]

    def my_list(self, rows: int = 50) -> list[dict[str, Any]]:
        p = self.params(camp=False)
        p.update(MY_LIST_CODES, S_FR_NO=1, S_TO_NO=rows)
        return _data(self.c.json("/resvuser/mypage/getReserList.do", p))


def _room_public(r: dict[str, Any]) -> dict[str, Any]:
    """Whitelisted room fields (search results, the bookable list or a room detail)."""
    exps = _s(r.get("RESER_EXPS_OCCR_YN"))
    accp = _s(r.get("RESER_ACCP_ND_YN"))
    out: dict[str, Any] = {
        "space_cd": _s(r.get("SPACE_CD")),
        "building": _s(r.get("BD_NM")),
        "room": _s(r.get("ROOM_NM")),
        "room_no": _s(r.get("ROOM_CD")),
    }
    kind = _s(r.get("RESER_INST_CLSF_NM"))
    if kind:
        up = _s(r.get("UP_RESER_INST_CLSF_NM"))
        out["type"] = f"{up} > {kind}" if up and up != kind else kind
    cap = _int(r.get("ROOM_ACCEPT_RCNT"))
    if cap is not None:
        out["capacity"] = cap
    lo, hi = _int(r.get("MIN_ACCEPT_RCNT")), _int(r.get("MAX_ACCEPT_RCNT"))
    if lo is not None or hi is not None:
        out["people"] = {"min": lo, "max": hi}
    ilo, ihi = _int(r.get("MIN_INCAMP_NECE_RCNT")), _int(r.get("MAX_INCAMP_NECE_RCNT"))
    if ilo is not None or ihi is not None:
        out["campus_members"] = {"min": ilo, "max": ihi}
    if _s(r.get("SPACE_MNGT_FR_TM")):
        out["hours"] = f"{_s(r.get('SPACE_MNGT_FR_TM'))}~{_s(r.get('SPACE_MNGT_TO_TM'))}"
    if _s(r.get("POSB_DAY_NM_ARR")):
        out["days"] = _s(r.get("POSB_DAY_NM_ARR"))
    mn, mx = _int(r.get("RESER_POSB_MIN_TM")), _int(r.get("RESER_POSB_MAX_TM"))
    if mn is not None or mx is not None:
        out["hours_per_booking"] = {"min": mn, "max": mx}
    dd, mm = _int(r.get("DD_LMT_CNT")), _int(r.get("MM_LMT_CNT"))
    if dd is not None or mm is not None:
        out["limit"] = {"per_day": dd, "per_month": mm}
    if accp:
        out["approval_needed"] = accp == "Y"
    if exps:
        out["paid"] = exps == "Y"
        if exps == "Y":
            out["fee"] = {
                "base": _int(r.get("BASE_FEE"), 0), "extra": _int(r.get("SPACE_USE_ADD_FEE"), 0),
                "when": _s(r.get("STTL_MOMENT_FG_NM")) or ("선불" if _s(r.get("STTL_MOMENT_FG")) == "RV07000001" else "후불"),
            }
    if _s(r.get("OFCDOC_ATTC_ND_YN")) == "Y":
        out["official_letter_required"] = True
    if _s(r.get("GRP_RESER_POSB_YN")):
        out["group_booking"] = _s(r.get("GRP_RESER_POSB_YN")) == "Y"
    if _s(r.get("RESER_POSB_YN")):
        out["bookable"] = _s(r.get("RESER_POSB_YN")) == "Y"
    if _s(r.get("SPACE_GD_NM_ARR")):
        out["equipment"] = _s(r.get("SPACE_GD_NM_ARR"))[:300]
    return {k: v for k, v in out.items() if v not in ("", None)}


def _search_explain(chk: Any) -> list[str]:
    if not isinstance(chk, dict):
        return []
    out = []
    if _int(chk.get("CM120_CNT"), 0):
        out.append("그 시간에 수업이 잡혀 있어.")
    if _int(chk.get("RV032_CNT"), 0):
        t = _s(chk.get("RV032_TIME_CTNT"))
        out.append("예약 차단 기간이야" + (f" ({t})" if t else "") + ".")
    if "RV061_CNT" in chk and _int(chk.get("RV061_CNT"), 1) == 0:
        msg = _html_text(chk.get("APLY_POSB_MSG"), 300)
        out.append("지금 자격으로는 예약할 수 없어" + (f": {msg}" if msg else "") + ".")
    if _int(chk.get("RV080A_CNT"), 0):
        out.append("그 시간에 이미 예약이 있어.")
    if _s(chk.get("DVRS_YN")) == "Y" or _s(chk.get("CHK_DVRS_YN")) == "Y":
        out.append("기숙사생 전용 공간이야.")
    return out


def _next_weekday(d: dt.date) -> dt.date:
    while d.weekday() >= 5:
        d += dt.timedelta(days=1)
    return d


def facility_status(*, client: Any = None) -> dict[str, Any]:
    """예약하샤: my booking eligibility, the identity used, my groups, restrictions."""
    s = client if isinstance(client, Ssims) else Ssims(client)
    ident = s.identity()
    r = s.c.json("/resvuser/resv/getReservationUserYn.do", s.params())
    ok = _s(r.get("resultAddData")) != "N"
    out: dict[str, Any] = {
        "ok": True,
        "site": SSIMS_URL,
        "can_book": ok,
        "booking_as": ident["status_label"],
        "statuses": [o["label"] for o in ident["options"]],
        "groups": ident["groups"],
    }
    if not ok:
        reason = _html_text(r.get("resultAddCtnt") or r.get("resultMsg"), 500)
        out["restriction"] = reason or "예약이 제한된 상태야."
    try:
        mine = s.my_list(rows=50)
        active = [x for x in mine if _s(x.get("ACCP_ST_FG")) in ("RV16000001", "RV16000002")]
        out["my_reservations"] = {"total": len(mine), "active": len(active)}
    except SiteError:
        pass
    out["message"] = (
        f"예약하샤에 '{ident['status_label']}' 신분으로 예약할 수 있어." if ok
        else f"지금은 예약하샤 예약이 제한돼 있어: {out['restriction']}"
    )
    if not ident["groups"]:
        out["note"] = "단체(동아리) ID가 없어서 개인 자격으로만 예약할 수 있어. 강의실·공연장 같은 단체 전용 공간은 단체 ID가 필요해."
    return out


def facility_rooms(
    *,
    date: Any = None,
    start: Any = None,
    end: Any = None,
    people: Any = None,
    query: Any = None,
    limit: Any = 50,
    client: Any = None,
) -> dict[str, Any]:
    """Rooms I can book on 예약하샤, optionally only those free on a date/time for a number of people."""
    s = client if isinstance(client, Ssims) else Ssims(client)
    lim = max(1, min(_int(limit, 50) or 50, 200))
    ppl = _int(people)
    if ppl is not None and not (1 <= ppl <= 1000):
        raise security.InputValidationError("people는 1~1000 사이로 줘.")
    q = _s(query).replace(" ", "").lower()[:50]
    fr = to = ""
    if start or end:
        if not (start and end):
            raise security.InputValidationError("시간으로 찾으려면 start와 end를 함께 줘.")
        fh, fm = _parse_time(start, field="start")
        th, tm = _parse_time(end, field="end")
        fr, to = fh + fm, th + tm
        if to <= fr:
            raise security.InputValidationError("end는 start보다 늦어야 해.")
        if date is None:
            date = "today"
    out: dict[str, Any] = {"ok": True, "site": SSIMS_URL}
    if date is not None:
        day = _parse_date(date)
        resp = s.search(day, fr=fr, to=to, people=ppl)
        rooms = [_room_public(r) for r in _data(resp)]
        out.update(date=day.isoformat(), filtered_by={"start": fr and f"{fr[:2]}:{fr[2:]}", "end": to and f"{to[:2]}:{to[2:]}", "people": ppl})
        out["filtered_by"] = {k: v for k, v in out["filtered_by"].items() if v}
        if not rooms:
            why = _search_explain(resp.get("chkMap"))
            if day.weekday() >= 5:
                why.append("주말에는 대부분의 공간이 예약을 받지 않아.")
            if why:
                out["why_empty"] = why
    else:
        # details (type, capacity, approval, fee) come from the search, which only lists rooms open that day:
        # merge the next two weekdays (same-day bookings are mostly closed)
        day = _next_weekday(_now().date() + dt.timedelta(days=1))
        day2 = _next_weekday(day + dt.timedelta(days=1))
        base = s.posi_rooms()
        detail: dict[str, dict[str, Any]] = {}
        for d in (day2, day):
            try:
                detail.update({_s(r.get("SPACE_CD")): r for r in _data(s.search(d))})
            except SiteError:
                pass
        rooms = []
        for r in base:
            merged = dict(r)
            merged.update(detail.get(_s(r.get("SPACE_CD")), {}))
            rooms.append(_room_public(merged))
        out["details_from"] = [day.isoformat(), day2.isoformat()]
        out["note"] = (f"종류·정원·승인·요금은 {day.isoformat()}, {day2.isoformat()} 검색 결과에서 가져왔어. 그날 예약을 받지 않는 방은 기본 정보만 있어. "
                       "날짜·시간으로 빈 방을 찾으려면 date/start/end를 줘.")
    if q:
        rooms = [r for r in rooms if q in (r.get("building", "") + r.get("room", "") + r.get("room_no", "") + r.get("type", "")).replace(" ", "").lower()]
    out["count"] = len(rooms)
    out["rooms"] = rooms[:lim]
    if len(rooms) > lim:
        out["truncated"] = True
    return out


def _slots(day: dt.date, open_fr: int | None, open_to: int | None, busy: list[tuple[int, int]], min_h: int) -> list[str]:
    if open_fr is None or open_to is None or open_to <= open_fr:
        return []
    free = []
    cur = open_fr
    for b0, b1 in sorted(busy):
        if b1 <= cur or b0 >= open_to:
            continue
        if b0 > cur:
            free.append((cur, min(b0, open_to)))
        cur = max(cur, b1)
    if cur < open_to:
        free.append((cur, open_to))
    out = []
    for a, b in free:
        a2 = -(-a // 60) * 60  # whole hours
        b2 = (b // 60) * 60
        if b2 - a2 >= max(1, min_h) * 60:
            out.append(f"{_min_to_hm(a2)}-{_min_to_hm(b2)}")
    return out


def _iso_parts(v: Any) -> tuple[dt.date | None, int | None]:
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}))?", _s(v))
    if not m:
        return None, None
    d = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    t = int(m.group(4)) * 60 + int(m.group(5)) if m.group(4) else None
    return d, t


_DAY_NAMES = "월화수목금토일"


def facility_room_detail(*, room: Any, date: Any = None, days: Any = 7, client: Any = None) -> dict[str, Any]:
    """One room: rules, staffed and approval hours, holidays, blocked periods, classes, bookings (times only), free slots."""
    s = client if isinstance(client, Ssims) else Ssims(client)
    day = _parse_date(date)
    n = max(1, min(_int(days, 7) or 7, 31))
    last = day + dt.timedelta(days=n - 1)
    r = s.resolve_room(room, day=day)
    keys = s.room_keys(r)
    cal = s.calendar_params(keys, day, last)
    dtl = s.c.json("/resvuser/detail/getRmDtl.do", cal).get("dtlMap") or {}
    merged = dict(r)
    merged.update(dtl if isinstance(dtl, dict) else {})
    out: dict[str, Any] = {"ok": True, "site": SSIMS_URL, "room": _room_public(merged)}
    desc = _html_text(merged.get("RESER_SPACE_DESCT"), 3000)
    if desc:
        out["rules_text"] = desc

    def rows(path: str, extra: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        try:
            return _data(s.c.json(path, dict(cal, **(extra or {}))))
        except SiteError:
            return []

    staffed = rows("/resvuser/status/getMngrTmList.do")
    if staffed:
        out["staffed_hours"] = {"weekend_or_first": _s(staffed[0].get("MNGR_TMS")), "weekday": _s(staffed[-1].get("MNGR_TMS"))}
    accp = rows("/resvuser/status/getAccpTmList.do")
    if accp:
        out["approval_hours"] = _s(accp[-1].get("ACCP_TMS"))
    holidays = []
    for h in rows("/resvuser/status/getCalendarMngList.do"):
        hd, _ = _iso_parts(h.get("start"))
        if hd and day <= hd <= last:
            holidays.append({"date": hd.isoformat(), "name": _s(h.get("title"))[:40]})
    blocks, classes, bookings = [], [], []
    busy: dict[dt.date, list[tuple[int, int]]] = {}

    def add_busy(a: Any, b: Any) -> tuple[str, str] | None:
        d0, t0 = _iso_parts(a)
        d1, t1 = _iso_parts(b)
        if not d0 or not (day <= d0 <= last):
            return None
        t0 = t0 or 0
        t1 = t1 if (t1 is not None and d1 == d0) else 24 * 60
        busy.setdefault(d0, []).append((t0, t1))
        return d0.isoformat(), f"{_min_to_hm(t0)}-{_min_to_hm(t1)}"

    for b in rows("/resvuser/status/getCalendarReserBlockList.do"):
        span = add_busy(b.get("start"), b.get("end"))
        if span:
            item = {"date": span[0], "time": span[1]}
            why = _scrub(_s(b.get("ETC_REMK")))[:60]
            if why:
                item["reason"] = why
            blocks.append(item)
    for c in rows("/resvuser/status/getCalendarLtList.do"):
        span = add_busy(c.get("start"), c.get("end"))
        if span:
            item = {"date": span[0], "time": span[1]}
            if _s(c.get("SBJT_NM")):
                item["class"] = _s(c.get("SBJT_NM"))[:60]
            classes.append(item)
    for b in rows("/resvuser/status/getCalendarReserList.do", {"YET_YN": "Y"}):
        st = _s(b.get("ACCP_ST_FG"))
        if st in ("RV16000003", "RV16000004", "RV16000005"):
            continue
        span = add_busy(b.get("start"), b.get("end"))
        if span:
            bookings.append({"date": span[0], "time": span[1], "status": ACCP_STATUS.get(st, st)})
    out.update(holidays=holidays, blocked=blocks, classes=classes, bookings=sorted(bookings, key=lambda x: (x["date"], x["time"])))
    open_fr, open_to = _hm_to_min(merged.get("SPACE_MNGT_FR_TM")), _hm_to_min(merged.get("SPACE_MNGT_TO_TM"))
    open_days = _s(merged.get("POSB_DAY_NM_ARR"))
    min_h = _int(merged.get("RESER_POSB_MIN_TM"), 1) or 1
    hol = {h["date"] for h in holidays}
    free = []
    for i in range(n):
        d = day + dt.timedelta(days=i)
        if open_days and _DAY_NAMES[d.weekday()] not in open_days:
            continue
        if d.isoformat() in hol and _s(merged.get("HLDY_EXCP_YN")) != "N":
            continue
        free.append({"date": d.isoformat(), "free": _slots(d, open_fr, open_to, busy.get(d, []), min_h)})
    out["free_slots"] = free
    # booking window and per-user rules for the first day
    try:
        fr = (_min_to_hm(open_fr or 540)[:2], "00")
        to = (f"{min(24, int(fr[0]) + max(1, min_h)):02d}", "00")
        b = s.basi(keys, day, fr, to)
        if b:
            out["booking_rules"] = _rules_public(b)
    except SiteError as e:
        out.setdefault("warnings", []).append(str(e))
    out["message"] = f"{out['room'].get('building', '')} {out['room'].get('room', '')}: {day.isoformat()}부터 {n}일 동안의 예약 현황이야. 다른 사람 예약은 시간과 상태만 보여 줘."
    return out


def _rules_public(b: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if _s(b.get("POSB_FR_DT")) or _s(b.get("POSB_TO_DT")):
        # the period in which this date may be applied for (e.g. from 15 days before until the day before)
        out["apply_window"] = f"{_s(b.get('POSB_FR_DT'))}~{_s(b.get('POSB_TO_DT'))}"
    for key, name in (("RESER_POSB_MIN_TM", "min_hours"), ("RESER_POSB_MAX_TM", "max_hours"),
                      ("DD_LMT_CNT", "max_per_day"), ("MM_LMT_CNT", "max_per_month"),
                      ("RESER_DD_CNT", "used_today"), ("RESER_MM_CNT", "used_this_month")):
        v = _int(b.get(key))
        if v is not None:
            out[name] = v
    out["approval_needed"] = _s(b.get("RESER_ACCP_ND_YN")) == "Y"
    if _s(b.get("ACCP_POSB_TM")):
        out["approval_hours"] = _s(b.get("ACCP_POSB_TM"))
    out["paid"] = _s(b.get("RESER_EXPS_OCCR_YN")) == "Y"
    if out["paid"]:
        out["fee"] = {"base": _int(b.get("BASE_FEE"), 0), "extra": _int(b.get("SPACE_USE_ADD_FEE"), 0),
                      "when": "선불" if _s(b.get("STTL_MOMENT_FG")) == "RV07000001" else "후불",
                      "pay_within_days": _int(b.get("STTL_TERM_DCNT"))}
    out["official_letter_required"] = _s(b.get("OFCDOC_ATTC_ND_YN")) == "Y"
    out["consents"] = [cid for cid, _f, flag, _c, _l in CONSENT_ITEMS if _s(b.get(flag)) == "Y" or cid == "privacy"]
    if _s(b.get("LMT_YN")) == "Y":
        out["restricted"] = f"{_s(b.get('LMT_FR_DT'))}~{_s(b.get('LMT_TO_DT'))}"
    if _s(b.get("APLY_POSB_YN")) == "N" or _s(b.get("IMPOSB_YN")) == "Y":
        out["can_apply"] = False
    return out


def facility_purposes(*, client: Any = None) -> dict[str, Any]:
    """Purpose codes (사용목적) for a booking."""
    s = client if isinstance(client, Ssims) else Ssims(client)
    return {"ok": True, "purposes": s.purposes()}


def _my_row(x: dict[str, Any]) -> dict[str, Any]:
    st = _s(x.get("ACCP_ST_FG"))
    gv = _s(x.get("GV_ST_FG"))
    row: dict[str, Any] = {
        "reservation_no": _s(x.get("SPACE_RESER_NO")),
        "room": _s(x.get("SPACE_KOR_NMS")),
        "space_cd": _s(x.get("SPACE_CD")),
        "date": _s(x.get("SPACE_RESER_USE_DT"))[:10],
        "time": _s(x.get("RESER_DTTMS")) or f"{_s(x.get('SPACE_RESER_FR_T'))}~{_s(x.get('SPACE_RESER_TO_T'))}",
        "status": _s(x.get("APLY_ST_FG_NM")) or ACCP_STATUS.get(st, st),
        "payment": _s(x.get("GV_ST_FG_NM")) or PAY_STATUS.get(gv, gv),
    }
    if _s(x.get("RESER_APLY_TYPE_NM")):
        row["purpose"] = _s(x.get("RESER_APLY_TYPE_NM"))
    if _s(x.get("SPACE_RESER_GRP_NM")):
        row["group"] = _s(x.get("SPACE_RESER_GRP_NM"))[:60]
    for k, name in (("USE_INSD_RCNT", "campus_people"), ("USE_OUTSID_RCNT", "outside_people"), ("STTL_AMT", "amount")):
        v = _int(x.get(k))
        if v is not None:
            row[name] = v
    can, why = _cancel_rule(x)
    row["can_cancel"] = can
    if why:
        row["cancel_note"] = why
    return {k: v for k, v in row.items() if v not in ("", None)}


def _cancel_rule(x: dict[str, Any]) -> tuple[bool, str]:
    st = _s(x.get("ACCP_ST_FG"))
    if st in ("RV16000003", "RV16000004", "RV16000005"):
        return False, "이미 반려·취소된 예약이야."
    if _s(x.get("SPACE_CD")).startswith("11B0670") and _s(x.get("RESER_INST_CLSF_CD")) == STAGE_67_CLSF and st == "RV16000002":
        return False, "승인된 두레문예관(67동) 공연장 예약은 사이트에서 취소할 수 없어. student@snu.ac.kr로 취소 요청 메일을 보내야 해."
    if _s(x.get("MNGR_YN")) == "Y":
        return False, "관리자가 등록한 예약이라 직접 취소할 수 없어. 담당 부서에 문의해 줘."
    if _s(x.get("GV_ST_FG")) == "RV15000002":
        return False, "이미 결제(완납)한 예약이라 결제 취소를 먼저 사이트에서 해야 해."
    if _s(x.get("POSB_CNCL_YN")) != "Y":
        return False, "사이트가 지금은 취소를 허용하지 않는 예약이야 (사용 시간이 지났거나 취소 기한이 지남)."
    return True, ""


def facility_my_reservations(*, limit: Any = 20, client: Any = None) -> dict[str, Any]:
    """My 예약하샤 reservations."""
    s = client if isinstance(client, Ssims) else Ssims(client)
    lim = max(1, min(_int(limit, 20) or 20, 100))
    rows = [_my_row(x) for x in s.my_list(rows=lim)]
    return {
        "ok": True, "site": SSIMS_URL, "count": len(rows), "reservations": rows,
        "message": f"예약하샤 예약 {len(rows)}건이야." if rows else "예약하샤에 내 예약이 없어.",
    }


# -- booking -----------------------------------------------------------------

def _page_private(page: str) -> dict[str, str]:
    """The applicant's own prefilled values and the RSA key of the booking form page. Never output."""
    def grab(pat: str) -> str:
        m = re.search(pat, page)
        return html_lib.unescape(m.group(1)) if m else ""
    key = re.search(r"RSA\.setPublic\(\s*'([0-9a-fA-F]{64,})'\s*,\s*'([0-9a-fA-F]+)'\s*\)", page)
    lang = r"NEW_FLAG\s*\?\s*\(\s*LANGUAGE_EN_FLAG\s*\?\s*'[^']*'\s*:\s*'([^']*)'\s*\)"
    out = {
        "n": key.group(1) if key else "",
        "e": key.group(2) if key else "",
        "name": grab(r"\$\('#APLYT_NM'\)\.val\(\s*" + lang),
        "dept": grab(r"\$\('#POSI_NMS'\)\.val\(\s*" + lang),
        "phone": grab(r"\$\('#APLYT_CNTINFO'\)\.val\(\s*NEW_FLAG\s*\?\s*'([^']*)'"),
        "email": grab(r"\$\('#APLYT_EMAIL'\)\.val\(\s*NEW_FLAG\s*\?\s*'([^']*)'"),
        "self_name": grab(r"PERS_NM\"\]'\)\.val\(\s*LANGUAGE_EN_FLAG\s*\?\s*'[^']*'\s*:\s*'([^']*)'"),
        # the first user row the page fills with the applicant (`input[name="PERS_NO"]').val('…')`)
        "self_no": grab(r"CHK_NEW\"\]'\)\.val\(\s*'Y'\s*\);[^;]{0,400}?;\s*[^;]{0,200}?PERS_NO\"\]'\)\.val\(\s*'([^'*]+)'\s*\)"),
    }
    if not out["self_name"]:
        out["self_name"] = out["name"]
    return out


def _ts() -> str:
    return _now().strftime("%Y%m%d%H%M%S")


def _norm_companions(v: Any) -> list[dict[str, str]]:
    if not v:
        return []
    if not isinstance(v, list):
        raise security.InputValidationError("companions는 [{name, student_no}] 목록으로 줘.")
    out = []
    for x in v:
        if not isinstance(x, dict):
            raise security.InputValidationError("companions 항목은 {name, student_no}로 줘.")
        name = _s(x.get("name"))
        no = re.sub(r"[\s-]", "", _s(x.get("student_no") or x.get("id")))
        if not name or not no:
            raise security.InputValidationError("함께 쓰는 사람마다 이름(name)과 학번/사번(student_no)을 줘.")
        if len(name) > 40 or not re.fullmatch(r"[0-9A-Za-z]{5,15}", no):
            raise security.InputValidationError("함께 쓰는 사람의 이름이나 학번 형식이 이상해.")
        out.append({"name": name, "no": re.sub(r"(\d{4})(\d+)", r"\1-\2", no) if re.fullmatch(r"\d{9,10}", no) else no})
    if len(out) > 60:
        raise security.InputValidationError("함께 쓰는 사람은 60명까지만 넣을 수 있어.")
    return out


def _mask_no(no: str) -> str:
    return no[:4] + "*" * max(0, len(no) - 4) if len(no) > 4 else "*" * len(no)


def _person_check_params(key: dict[str, str], name: str, no: str, chk_new: str) -> dict[str, Any]:
    """The row's 인증 button: every input of the user row (CHK_NEW, PERS_NM, PERS_NO; the phone and department
    columns are commented out of the page) RSA-encrypted with value + `fn_getTimestamp()` (YYYYMMDDhhmmss, taken
    per field), the plain name/number as A_PERS_NM / A_PERS_NO right after their field, then fn_ajax's ids."""
    enc = lambda v: rsa_encrypt_hex(v + _ts(), key["n"], key["e"])  # noqa: E731
    p: dict[str, Any] = {"CHK_NEW": enc(chk_new), "PERS_NM": enc(name), "A_PERS_NM": name, "PERS_NO": enc(no), "A_PERS_NO": no}
    p.update(PGM_IDS)
    return p


def _check_person(s: Ssims, key: dict[str, str], name: str, no: str, chk_new: str) -> tuple[bool, str]:
    r = s.c.json("/resvuser/resv/isExistPers.do", _person_check_params(key, name, no, chk_new))
    ok = bool(r.get("isExistPers")) and bool(_s(r.get("encrypStr")))
    return ok, _s(r.get("encrypStr")) if ok else ""


def _phone_dashed(digits: str) -> str:
    """The applicant phone as the form holds it (placeholder 010-0000-0000, pattern ddd-ddd(d)-dddd)."""
    m = re.fullmatch(r"(01\d)(\d{3,4})(\d{4})", digits) or re.fullmatch(r"(0\d{1,2})(\d{3,4})(\d{4})", digits)
    return "-".join(m.groups()) if m else digits


def _file_name_36(name: str) -> str:
    if len(name) <= 36:
        return name
    stem, dot, ext = name.rpartition(".")
    if not dot or len(ext) > 8:
        return name[:36]
    return stem[: 35 - len(ext)] + "." + ext


def _js_json(v: Any) -> str:
    """`JSON.stringify` output: no spaces, non-ASCII kept."""
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _book_body(
    s: Ssims, priv: dict[str, str], b: dict[str, Any], keys: dict[str, str], dtl: dict[str, Any], *,
    day: dt.date, fr: tuple[str, str], to: tuple[str, str], self_no: str, phone: str, email: str, room_nm: str,
    purpose_code: str, title: str, content: str, outside: str, flags: dict[str, str],
    people_rows: list[dict[str, str]], keys_list: list[str],
) -> dict[str, Any]:
    """The body resv.do's 예약신청하기 handler posts to `/resvuser/resv/insert.do`, key by key in its order:
    the form's id'd fields, the dates/times it derives, CRUD_GBN, `fn_getUserParam`, the encrypted writer
    number, the room keys from `Dtlmap`, the user list, the approval/payment states from `Basimap`, then
    `fn_ajax`'s INPT_PGM_ID/MOD_PGM_ID."""
    up = s.params(camp=False)
    grp = s.group or {}
    ymd = day.strftime("%Y%m%d")
    form: dict[str, Any] = {
        "ACCP_RECA_RESN": "", "DRWUPR_PERS_NO": up["S_PERS_NO"], "APLYT_STTS_FG": up["STORG_BIZTP_FG"],
        "POSI_BREU_CD": up["STORG_POSI_BREU"], "POSI_DEPT_CD": up["STORG_POSI_DEPT"], "RESER_INST_CLSF_CD": "",
        "SPACE_CD": _s(dtl.get("SPACE_CD")) or keys["SPACE_CD"], "APLY_GRP_NO": grp.get("group_no", ""),
        "APLYT_NM": priv["name"], "POSI_NMS": priv["dept"], "APLYT_CNTINFO": phone, "APLYT_EMAIL": email,
        "ROOM_NM": room_nm, "RESER_APLY_TYPE_CD": purpose_code, "SPACE_RESER_GRP_NM": grp.get("name", ""),
        "SPACE_RESER_USE_DT": ymd, "SPACE_RESER_FR_T": fr[0], "SPACE_RESER_FR_M": fr[1],
        "SPACE_RESER_TO_T": to[0], "SPACE_RESER_TO_M": to[1], "SPACE_RESER_TTL": title, "SPACE_RESER_CTNT": content,
        "SPACE_FILE_GRP_NO": _s(dtl.get("UR_SPACE_FILE_GRP_NO")), "SPACE_FILE_FG": "CM06000003",
        "USE_OUTSID_RCNT": outside,
        "PERS_INFO_UTILIZ_CONSNT_YN": flags.get("PERS_INFO_UTILIZ_CONSNT_YN", "N"),
        "ATTNT_CTNT_CONSNT_YN": flags.get("ATTNT_CTNT_CONSNT_YN", "N"),
        "INUS_CONSNT_YN": flags.get("INUS_CONSNT_YN", "N"), "AMT_AGREE_YN": flags.get("AMT_AGREE_YN", "N"),
    }
    assert tuple(form) == BOOK_FORM_FIELDS
    p = dict(form)
    p.update(SPACE_RESER_USE_FR_DT=ymd, SPACE_RESER_USE_TO_DT=ymd, SPACE_RESER_FR_TM=fr[0] + fr[1],
             SPACE_RESER_TO_TM=to[0] + to[1], CRUD_GBN="INSERT")
    p.update({k: up[k] for k in USER_PARAM_KEYS})
    p["DRWUPR_PERS_NO"] = rsa_encrypt_hex(up["S_PERS_NO"] + _ts(), priv["n"], priv["e"])
    exps = _s(b.get("RESER_EXPS_OCCR_YN"))
    p.update(
        SPACE_RESER_NO="", RESER_BASI_CD=_s(dtl.get("RESER_BASI_CD")) or keys["RESER_BASI_CD"],
        BUSS_BASI_SEQ=_s(dtl.get("BUSS_BASI_SEQ")) or keys["BUSS_BASI_SEQ"],
        RM_BREU_CD=_s(dtl.get("RM_BREU_CD")) or keys["RM_BREU_CD"],
        SUBST_DRWUP_YN="N" if any(r["PERS_NO"] == up["S_PERS_NO"] for r in people_rows) else "Y",
        USE_INSD_RCNT=str(len(people_rows)), USER_GRID=_js_json(people_rows), USERKEY_LIST=_js_json(keys_list),
        FEE_GRID="[]",
        ACCP_ST_FG="RV16000001" if _s(b.get("RESER_ACCP_ND_YN")) == "Y" else "RV16000002",
        RESER_EXPS_OCCR_YN=exps, STTL_AMT="0",
        GV_ST_FG=("RV15000003" if _s(b.get("STTL_MOMENT_FG")) == "RV07000001" else "RV15000001") if exps == "Y" else "RV15000004",
        RESER_ACCP_ND_YN=_s(b.get("RESER_ACCP_ND_YN")), STTL_MOMENT_FG=_s(b.get("STTL_MOMENT_FG")),
        RESER_INST_CLSF_CD=_s(b.get("RESER_INST_CLSF_CD")), CallToInstBtn="true",
    )
    p.update(PGM_IDS)
    return p


def facility_book(
    *,
    room: Any,
    date: Any,
    start: Any,
    end: Any,
    purpose: Any = "",
    title: Any = "",
    content: Any = "",
    companions: Any = None,
    include_self: bool = True,
    outside_people: Any = 0,
    group_name: Any = "",
    phone: Any = None,
    email: Any = None,
    attachments: Any = None,
    confirmations: Any = None,
    execute: bool = False,
    allow_arbitrary_local: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Book a 예약하샤 room. Preview by default; `execute=True` sends the application."""
    from . import shine_forms as sf

    s = client if isinstance(client, Ssims) else Ssims(client)
    day = _parse_date(date)
    fr = _parse_time(start, field="start")
    to = _parse_time(end, field="end")
    if to[0] + to[1] <= fr[0] + fr[1]:
        raise security.InputValidationError("end는 start보다 늦어야 해.")
    if day < _now().date():
        raise security.InputValidationError("지난 날짜는 예약할 수 없어.")
    title_s, content_s = _s(title)[:100], _s(content)[:2000]
    grp_s = _s(group_name)[:100]
    outside = _int(outside_people, 0) or 0
    if outside < 0 or outside > 1000:
        raise security.InputValidationError("outside_people는 0 이상으로 줘.")
    comps = _norm_companions(companions)
    given = sf.norm_confirmations(confirmations)
    files = sf.load_attachments(attachments, allow_arbitrary_local=allow_arbitrary_local)

    blockers: list[str] = []
    missing: list[str] = []
    warnings: list[str] = []
    if grp_s:
        # 단체 예약: the site books as a group only when the student picks one of their own groups that may book
        # (the right-hand panel); there is no free-text group name on the form
        groups = s.identity()["groups"]
        hit = [g for g in groups if grp_s in (g["group_no"], g["name"])]
        if not hit:
            names = ", ".join(f"{g['name']}({g['group_no']})" for g in groups if g["can_book_as_group"]) or "없음"
            raise security.InputValidationError(
                f"group_name은 예약하샤에 등록된 내 단체 이름이나 번호로 줘. 단체 자격으로 예약할 수 있는 단체: {names}")
        if not hit[0]["can_book_as_group"]:
            raise security.InputValidationError(f"'{hit[0]['name']}' 단체는 단체 자격 예약 권한이 없어 (예약하샤에서 단체 자격 예약 권한이 필요해).")
        s.group = {"group_no": hit[0]["group_no"], "name": hit[0]["name"]}
        s._rooms = None

    r = s.resolve_room(room, day=day)
    keys = s.room_keys(r)
    b = s.basi(keys, day, fr, to)
    if not b:
        raise SiteError("예약하샤에서 이 공간의 예약 기준을 받지 못했어.")
    rd = s.room_dtl(keys, day)
    dtl = rd["dtl"]
    rules = _rules_public(b)
    merged = dict(r)
    merged.update(dtl)
    merged.update(b)
    room_pub = _room_public(merged)
    label = f"{room_pub.get('building', '')} {room_pub.get('room', '')}".strip()
    room_nm = _s(dtl.get("SPACE_KOR_NMS")) or label
    summary = {
        "room": room_nm, "space_cd": keys["SPACE_CD"], "date": day.isoformat(),
        "time": f"{fr[0]}:{fr[1]}-{to[0]}:{to[1]}",
    }
    if s.group:
        summary["group"] = s.group["name"]
    out: dict[str, Any] = {"ok": True, "executed": False, "action": "book", "summary": summary, "rules": rules,
                           "verified": False}

    if rules.get("can_apply") is False:
        blockers.append("이 날짜·시간에는 신청할 수 없는 공간이야 (예약 기준상 신청 불가).")
    if rules.get("restricted"):
        blockers.append(f"예약 제한 기간이야 ({rules['restricted']}).")
    try:
        chk = s.c.json("/resvuser/resv/getReservationUserYnChk.do", s.day_params(keys, day, fr, to))
        if _s(chk.get("resultAddData")) == "N":
            blockers.append(_html_text(chk.get("resultMsg") or chk.get("resultAddCtnt"), 300) or "예약하샤가 이 예약을 받지 않는대.")
    except SiteError as e:
        warnings.append(f"예약 가능 여부 사전 확인을 못 했어: {e}")
    try:
        days_ok = _data(s.c.json("/resvuser/resv/getReserImPosbDaysList.do", s.day_params(keys, day, fr, to)))
        if days_ok and "TODAY_CNT" in days_ok[0] and _int(days_ok[0].get("TODAY_CNT"), 1) == 0:
            blockers.append(f"{day.isoformat()}는 지금 이 공간을 예약할 수 없는 날이야 (이 날짜 신청 가능 기간 {rules.get('apply_window', '?')}).")
    except SiteError:
        pass
    if "650" in (_s(b.get("BASI_BREU_CD")), _s(b.get("RESER_USE_BREU_CD"))):
        # 음악대학 rooms: the page refuses a booking that leaves a gap under an hour next to another booking
        try:
            gp = s.params(camp=False)
            gp.update(P_COM, RESER_BASI_CD=keys["RESER_BASI_CD"], SPACE_CD=keys["SPACE_CD"], BUSS_BASI_SEQ=keys["BUSS_BASI_SEQ"],
                      RM_BREU_CD=keys["RM_BREU_CD"], reserUseDt=day.strftime("%Y%m%d"), SPACE_RESER_USE_DT=day.isoformat(),
                      SPACE_RESER_FR_T=fr[0], SPACE_RESER_FR_M=fr[1], SPACE_RESER_FR_TM=fr[0] + fr[1],
                      SPACE_RESER_TO_T=to[0], SPACE_RESER_TO_M=to[1], SPACE_RESER_TO_TM=to[0] + to[1])
            gp.update(PGM_IDS)
            gap = s.c.json("/resvuser/resv/getCheckInvalidGapResvMap.do", gp)
            if (_int((gap.get("chkMap") or {}).get("CNT"), 0) or 0) > 0:
                blockers.append("예약 사이에 1시간 이내 공백이 생기는 예약은 안 돼. 이전 예약에 바로 이어서 하거나 1시간 이상 띄워 줘.")
        except SiteError as e:
            warnings.append(f"연속 예약 공백 확인을 못 했어: {e}")
    hours = int(to[0]) - int(fr[0])
    mn, mx = rules.get("min_hours"), rules.get("max_hours")
    if mn is not None and hours < mn:
        blockers.append(f"한 번에 최소 {mn}시간 이상 예약해야 해.")
    if mx is not None and hours > mx:
        blockers.append(f"한 번에 최대 {mx}시간까지만 예약할 수 있어.")

    purposes = s.purposes()
    pcode = _s(purpose)
    pmatch = [p for p in purposes if pcode and (p["code"] == pcode or p["label"] == pcode)]
    if not pmatch:
        missing.append("purpose: 사용목적 코드 (" + ", ".join(f"{p['code']}={p['label']}" for p in purposes) + ")")
    else:
        summary["purpose"] = pmatch[0]["label"]
    if not title_s:
        missing.append("title: 예약 제목")
    if not content_s:
        missing.append("content: 예약 내용(무엇을 하는지)")
    if title_s:
        summary["title"] = title_s

    page = s.c.page("/resvuser/resv.do", dict(
        s.params(), listCall_FR_gbn="", reserCall_FR_gbn="MAIN", SPACE_CD=keys["SPACE_CD"],
        RESER_BASI_CD=keys["RESER_BASI_CD"], BUSS_BASI_SEQ=keys["BUSS_BASI_SEQ"], SPACE_RESER_USE_DT=day.isoformat(),
        SPACE_RESER_FR_T=fr[0], SPACE_RESER_TO_T=to[0], SPACE_RESER_FR_M=fr[1], SPACE_RESER_TO_M=to[1],
        SPACE_KOR_NMS=room_nm, pageindex="0", NOT_EXIST_CAMP_FLAG="true", LANGUAGE_FG="ko",
    ))
    priv = _page_private(page)
    if not priv["n"]:
        raise SiteError("예약 신청서 화면에서 암호화 키를 찾지 못했어. 사이트가 바뀌었을 수 있어.")
    self_no = priv.get("self_no") or s.identity()["persno"]
    # the phone goes as the form holds it: the site's prefilled value unchanged, or the given number as ddd-dddd-dddd
    ph = _phone_dashed(re.sub(r"[^0-9]", "", _s(phone))) if phone else priv["phone"]
    em = _s(email) if email else priv["email"]
    if not re.fullmatch(r"01\d{8,9}|0\d{8,10}", re.sub(r"[^0-9]", "", ph or "")):
        missing.append("phone: 신청자 휴대전화 (사이트에 저장된 번호가 없어)")
    if not _EMAIL_RE.fullmatch(em or ""):
        missing.append("email: 신청자 이메일 (사이트에 저장된 주소가 없어)")
    summary["contact"] = "직접 준 연락처" if (phone or email) else "예약하샤에 등록된 내 연락처"

    # people: the applicant plus companions, each checked by the site (isExistPers)
    people_rows: list[dict[str, str]] = []
    keys_list: list[str] = []
    bad: list[str] = []
    if include_self:
        # the page's first row: CHK_NEW 'Y', the applicant's name and number, authenticated automatically
        ok, k = _check_person(s, priv, priv["self_name"], self_no, "Y")
        if ok:
            people_rows.append({"CHK_NEW": "Y", "PERS_NM": priv["self_name"], "PERS_NO": self_no})
            keys_list.append(k)
        else:
            blockers.append("예약하샤가 신청자 본인 확인을 통과시키지 않았어.")
    for cp in comps:
        if any(cp["no"] == row["PERS_NO"] for row in people_rows) or cp["no"] == self_no:
            continue  # the page refuses a number already in the list ("이미 등록된 사용자입니다")
        ok, k = _check_person(s, priv, cp["name"], cp["no"], "")
        if ok:
            people_rows.append({"CHK_NEW": "Y", "PERS_NM": cp["name"], "PERS_NO": cp["no"]})
            keys_list.append(k)
        else:
            bad.append(f"{cp['name']}({_mask_no(cp['no'])})")
    if bad:
        blockers.append("학교 구성원 확인에 실패한 사람이 있어 (이름·학번이 맞는지 확인해 줘): " + ", ".join(bad))
    n_in = len(people_rows)
    if not people_rows and not bad and not any(blockers):
        missing.append("companions: 사용자 정보 목록은 필수야 (본인을 빼면 함께 쓰는 교내 사용자를 한 명 이상 줘)")
    summary["campus_people"] = n_in
    summary["outside_people"] = outside
    if comps:
        summary["companions"] = [f"{c['name']}({_mask_no(c['no'])})" for c in comps]
    lo, hi = _int(b.get("MIN_INCAMP_NECE_RCNT")), _int(b.get("MAX_INCAMP_NECE_RCNT"))
    if lo is not None and n_in < lo:
        missing.append(f"companions: 교내 사용자가 최소 {lo}명 필요해 (지금 {n_in}명)")
    if hi is not None and n_in > hi:
        blockers.append(f"교내 사용자는 최대 {hi}명까지야 (지금 {n_in}명).")
    tlo, thi = _int(b.get("MIN_ACCEPT_RCNT")), _int(b.get("MAX_ACCEPT_RCNT"))
    if tlo is not None and n_in + outside < tlo:
        missing.append(f"인원: 전체 최소 {tlo}명이 필요해")
    if thi is not None and n_in + outside > thi:
        blockers.append(f"전체 인원은 최대 {thi}명까지야.")
    # 참여자 수 is a select of the room's own options ('' 선택, then 1..N): 0 outsiders stays at the placeholder
    outside_val = str(outside) if outside else ""
    if outside and rd["outside_options"] and outside_val not in rd["outside_options"]:
        blockers.append(f"참여자(외부인) 수는 이 공간에서 {rd['outside_options'][0]}~{rd['outside_options'][-1]}명 중에서만 고를 수 있어.")

    if rules.get("official_letter_required") and not files:
        missing.append("attachments: 공문(이 공간은 공문 첨부가 필수야)")
    upload = []
    for f in files:
        nm = _file_name_36(f["name"])
        if nm != f["name"]:
            warnings.append(f"파일 이름이 36자를 넘어서 '{nm}'로 줄여서 올릴게.")
        upload.append(dict(f, name=nm))
    if upload:
        out["attachments"] = [f["name"] for f in upload]

    # what happens after sending
    if rules.get("approval_needed"):
        out["after"] = "승인이 필요한 공간이야. 보내면 '신청' 상태로 접수되고, 담당자가 승인/반려하면 결과가 이메일로 와 (보통 1~3일)."
        if day == _now().date():
            warnings.append("사용 당일 신청은 승인되지 않는 공간이 많아.")
    else:
        out["after"] = "자동 승인 공간이야. 보내면 바로 예약이 확정돼."
    if rules.get("paid"):
        fee = rules.get("fee") or {}
        warnings.append(
            f"유료 공간이야 (기본 {fee.get('base', 0)}원, {fee.get('when', '')}). 결제는 이 도구가 하지 않아: "
            "예약 뒤 예약하샤 마이페이지에서 직접 결제해야 해."
        )
    clsf = _s(b.get("RESER_INST_CLSF_CD"))
    if clsf == LECTURE_ROOM_CLSF:
        warnings.append("강의실 예약은 승인 뒤에도 정규 수업이 배정되면 취소될 수 있어.")

    # statements the student makes
    confirm = []
    texts: dict[str, str] = {}
    try:
        nr = s.c.json("/resvuser/resv/getReserNotiPhraseList.do", {
            "RESER_BASI_CD": keys["RESER_BASI_CD"], "SPACE_CD": keys["SPACE_CD"], "BUSS_BASI_SEQ": keys["BUSS_BASI_SEQ"],
            "P_com_sy04_14": "SY04000008", "P_com_sy04_15": "SY04000009", "P_com_sy04_16": "SY04000010",
            "P_com_sy04_20": "SY04000014", "aplyFlag": "true",
        })
        for x in _data(nr):
            code = _s(x.get("NOTI_PHRASE_FG"))
            if code and code not in texts:
                texts[code] = _html_text(x.get("EMAIL_PHRASE_CTNT"), 1500)
    except SiteError:
        pass
    flags: dict[str, str] = {}
    for cid, field, flag, code, lab in CONSENT_ITEMS:
        need = cid == "privacy" or _s(b.get(flag)) == "Y"
        flags[field] = "N"
        if need:
            confirm.append({"id": cid, "label": lab, "text": texts.get(code, "") or f"{lab}: 사이트 문구가 그림으로만 되어 있거나 비어 있어서 글로 옮기지 못했어. 예약하샤 신청서 화면에서 직접 확인해야 해.", "required": True})
    if rules.get("paid"):
        confirm.append({"id": "fee", "label": "사용료 확인서", "text": "이 공간 사용료를 확인했고 예약 뒤 직접 결제할 것을 확인해.", "required": True})
    out["needs_confirmation"] = confirm
    if warnings:
        out["warnings"] = warnings
    if blockers:
        out.update(ok=False, status="blocked", blockers=blockers, message="지금은 이 예약을 보낼 수 없어. " + " ".join(blockers))
        return out
    if missing:
        out.update(ok=False, status="needs_input", missing=missing, message="예약 신청에 아래 값을 더 받아야 해.")
        return out
    lacking = sf.missing_confirmations(confirm, given)
    if not execute:
        msg = f"{room_nm} {day.isoformat()} {summary['time']} 예약 신청 준비가 됐어. 아직 아무것도 보내지 않았어."
        if lacking:
            msg += " 학생 본인이 읽고 확인해야 하는 항목이 있어: 학생이 확인한 항목 id만 confirmations로 넘겨."
        msg += " \ue000execute=true\ue001로 부르면 실제로 신청해."
        out.update(status="preview", message=msg, note=UNVERIFIED_NOTE)
        return out
    if lacking:
        out.update(ok=False, status="needs_confirmation", missing_confirmations=[x["id"] for x in lacking],
                   message="학생 본인이 확인해야 하는 항목이 남아서 보내지 않았어. 문구를 보여 주고 확인한 항목 id를 confirmations로 넘겨.")
        return out

    needed = {x["id"] for x in confirm}
    for cid, field, _flag, _code, _lab in CONSENT_ITEMS:
        # a box the page hides (not needed for this room) can't be ticked there: it stays N
        flags[field] = "Y" if cid in given and cid in needed else "N"
    flags["AMT_AGREE_YN"] = "Y" if "fee" in given and "fee" in needed else "N"
    params = _book_body(
        s, priv, b, keys, dtl, day=day, fr=fr, to=to, self_no=self_no, phone=ph, email=em, room_nm=room_nm,
        purpose_code=pmatch[0]["code"], title=title_s, content=content_s, outside=outside_val, flags=flags,
        people_rows=people_rows, keys_list=keys_list,
    )
    resp = s.c.json("/resvuser/resv/insert.do", params)
    out["executed"] = True
    chk = resp.get("chkMap") if isinstance(resp.get("chkMap"), dict) else {}
    dtl = resp.get("dtlMap") if isinstance(resp.get("dtlMap"), dict) else {}
    if _s(resp.get("result")) != "success" or (chk and not chk.get("PASS_FLAG")) or not _s(dtl.get("SPACE_RESER_NO")):
        reasons = [txt for code, txt in REJECT_REASONS.items() if chk.get(code) not in (None, "", 0, "0", False, "N")]
        msg = _html_text(resp.get("resultMsg") or resp.get("err_msg"), 300)
        if msg:
            reasons.append(msg)
        out.update(ok=False, status="refused", reasons=reasons or ["사이트가 이유 없이 신청을 받지 않았어."],
                   message="예약하샤가 이 신청을 받지 않았어: " + " / ".join(reasons or ["이유 없음"]))
        return out
    resno = _s(dtl.get("SPACE_RESER_NO"))
    out.update(status="done", reservation_no=resno)
    if upload:
        files_mp = [(f"uploadFile_{i}", f["name"], f["data"], f["content_type"]) for i, f in enumerate(upload)]
        try:
            # same order as the page: element id, the files, then the reservation's file group and kind
            s.c.upload("/attachFile/fileUpload.do", {"targetElementId": "gyro_dropzone"}, files_mp,
                       tail={"space_file_grp_no": resno, "space_file_fg": "CM06000003"}, want="text")
            out["attachments_uploaded"] = [f["name"] for f in upload]
        except sso.SESSION_ERRORS:
            raise
        except Exception as e:  # the booking itself already went through
            out.setdefault("problems", []).append(f"첨부파일을 올리지 못했어: {e}. 예약하샤 마이페이지에서 직접 올려 줘.")
    out["message"] = (
        f"{room_nm} {day.isoformat()} {summary['time']} 예약을 신청했어 (예약번호 {resno}). "
        + ("담당자 승인을 기다리는 중이야. 결과는 이메일로 와." if rules.get("approval_needed") else "자동 승인 공간이라 바로 확정이야.")
        + (" 결제는 예약하샤에서 직접 해야 해." if rules.get("paid") else "")
    )
    return out


def _cancel_body(s: Ssims, no: str, row: dict[str, Any]) -> dict[str, Any]:
    """mypage.html's 취소 button: `fn_ajax('/resvuser/resv/insertAccp', {...})` with the storage's group number
    ('' when booking as myself), the row's payment state, the button's REQ text, the list's page (1) and page
    size (the viewno input, 10), then fn_ajax's INPT_PGM_ID/MOD_PGM_ID."""
    p: dict[str, Any] = {
        "SPACE_RESER_NO": no, "ACCP_ST_FG": "RV16000005", "STORG_GRP_NO": _s(s.params(camp=False).get("STORG_GRP_NO")),
        "GV_ST_FG": _s(row.get("GV_ST_FG")), "REQ": "마이페이지 나의 예약현황 취소버튼", "ACTIVENO": "1", "VIEWNO": "10",
    }
    p.update(PGM_IDS)
    return p


def facility_cancel(*, reservation_no: Any, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Cancel one of my 예약하샤 reservations (only when the site allows it). Preview by default."""
    s = client if isinstance(client, Ssims) else Ssims(client)
    no = _s(reservation_no)
    if not re.fullmatch(r"[A-Za-z0-9_-]{4,40}", no):
        raise security.InputValidationError("reservation_no는 \ue000facility_my_reservations\ue001의 예약번호로 줘.")
    rows = s.my_list(rows=100)
    row = next((x for x in rows if _s(x.get("SPACE_RESER_NO")) == no), None)
    if row is None:
        raise security.InputValidationError("내 예약 목록에서 그 예약번호를 찾지 못했어.")
    pub = _my_row(row)
    out: dict[str, Any] = {"ok": True, "executed": False, "action": "cancel", "reservation": pub, "verified": False}
    can, why = _cancel_rule(row)
    if not can:
        out.update(ok=False, status="blocked", blockers=[why], message=f"이 예약은 여기서 취소할 수 없어: {why}")
        return out
    if not execute:
        out.update(status="preview", note=UNVERIFIED_NOTE,
                   message=f"{pub.get('room', '')} {pub.get('date', '')} {pub.get('time', '')} 예약을 취소할 준비가 됐어. 아직 보내지 않았어. \ue000execute=true\ue001로 부르면 취소해.")
        return out
    resp = s.c.json("/resvuser/resv/insertAccp.do", _cancel_body(s, no, row))
    out["executed"] = True
    if _s(resp.get("result")) != "success":
        msg = _html_text(resp.get("resultMsg") or resp.get("err_msg"), 300) or "사이트가 취소를 받지 않았어."
        out.update(ok=False, status="refused", message=msg)
        return out
    after = next((x for x in s.my_list(rows=100) if _s(x.get("SPACE_RESER_NO")) == no), None)
    if after is not None and _s(after.get("ACCP_ST_FG")) != "RV16000005":
        out.update(status="done", problems=["취소 요청은 받았는데 목록 상태가 아직 바뀌지 않았어. 사이트에서 확인해 줘."])
    else:
        out["status"] = "done"
    out["message"] = f"{pub.get('room', '')} {pub.get('date', '')} 예약을 취소했어."
    return out


def facility_empty_classrooms(
    *,
    date: Any = None,
    start: Any = "09:00",
    end: Any = "10:00",
    query: Any = None,
    min_capacity: Any = None,
    limit: Any = 50,
    client: Any = None,
) -> dict[str, Any]:
    """빈 강의실 찾기: lecture rooms with no class or booking at a date/time (look-up only)."""
    s = client if isinstance(client, Ssims) else Ssims(client)
    day = _parse_date(date)
    fh, fm = _parse_time(start, field="start")
    th, tm = _parse_time(end, field="end")
    if th + tm <= fh + fm:
        raise security.InputValidationError("end는 start보다 늦어야 해.")
    lim = max(1, min(_int(limit, 50) or 50, 300))
    cap = _int(min_capacity)
    q = _s(query).replace(" ", "").lower()[:50]
    p = s.params(camp=False)
    p.update(
        ALL_EMPTY_ROOM_CHECK="Y", S_BD_CD="", S_SPACE_CD="", reserUseDt=day.strftime("%Y%m%d"),
        S_SPACE_RESER_USE_DT=day.isoformat(), S_SPACE_RESER_FR_TM=fh + fm, S_SPACE_RESER_TO_TM=th + tm,
        S_FR_NO=1, S_TO_NO=1000 if (q or cap) else lim,
    )
    rows = _data(s.c.json("/resvuser/emptyroom/getMainList.do", p))
    total = _int(rows[0].get("TOTAL_COUNT")) if rows else 0
    out_rows = []
    for r in rows:
        item = {
            "building": _s(r.get("BD_NM")), "room": _s(r.get("ROOM_NM")), "room_no": _s(r.get("ROOM_CD")),
            "type": _s(r.get("RESER_INST_CLSF_NM")), "capacity": _int(r.get("ROOM_ACCEPT_RCNT")),
            "hours": _s(r.get("SPACE_MNGT_TMS")),
        }
        item = {k: v for k, v in item.items() if v not in ("", None)}
        if q and q not in (item.get("building", "") + item.get("room", "") + item.get("room_no", "")).replace(" ", "").lower():
            continue
        if cap and (item.get("capacity") or 0) < cap:
            continue
        out_rows.append(item)
    return {
        "ok": True, "site": SSIMS_URL, "date": day.isoformat(), "time": f"{fh}:{fm}-{th}:{tm}",
        "total_empty": total, "count": len(out_rows), "rooms": out_rows[:lim], "truncated": len(out_rows) > lim,
        "note": "그 시간에 수업·예약이 없는 강의실 목록이야 (조회 전용). 강의실 예약은 학생 단체·학과 자격이 있어야 예약하샤에서 신청할 수 있어.",
    }


# ---------------------------------------------------------------------------
# 시설고장신고 (sfims)
# ---------------------------------------------------------------------------

VOC_AJAX = "/voc/voc_ajax.jsp"
_VOC_SPLIT = "˛"


def _voc_json(text: str) -> list[dict[str, Any]]:
    t = (text or "").replace("\r", "").replace("\n", "").strip()
    out: list[dict[str, Any]] = []
    if not t or t == "[]":
        return out
    for part in t.split(_VOC_SPLIT):
        part = part.strip()
        if not part:
            continue
        try:
            v = json.loads(part)
        except ValueError:
            raise SiteError("시설고장신고 사이트 응답을 알아보지 못했어.") from None
        out.extend(x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict))
    return out


class Sfims:
    def __init__(self, client: Any = None) -> None:
        self.c = client or SiteClient(SFIMS)

    def lookup(self, div: str, *, camp: str = "", dong: str = "", flr: str = "", fld: str = "") -> list[dict[str, Any]]:
        return _voc_json(self.c.text(VOC_AJAX, {"job_div": div, "camp_cd": camp, "flr_sch": flr, "dong_sch": dong, "fld_cd": fld}))


def facility_repair_options(
    *,
    campus: Any = None,
    building: Any = None,
    floor: Any = None,
    query: Any = None,
    limit: Any = 60,
    client: Any = None,
) -> dict[str, Any]:
    """Codes for a repair report: campuses, fault categories, buildings (by campus), floors and rooms."""
    sf = client if isinstance(client, Sfims) else Sfims(client)
    lim = max(1, min(_int(limit, 60) or 60, 500))
    q = _s(query).replace(" ", "").lower()[:50]
    out: dict[str, Any] = {"ok": True, "site": SFIMS_URL}
    out["campuses"] = [{"code": _s(x.get("CODE")), "name": _s(x.get("LABEL"))} for x in sf.lookup("camp")]
    out["categories"] = [{"code": _s(x.get("CODE")), "name": _s(x.get("LABEL"))} for x in sf.lookup("fld")]
    camp = _s(campus)
    if camp and not any(c["code"] == camp for c in out["campuses"]):
        hit = [c for c in out["campuses"] if c["name"] == camp]
        if not hit:
            raise security.InputValidationError("campus는 campuses의 code(관악=11)로 줘.")
        camp = hit[0]["code"]
    if camp:
        bl = [{"code": _s(x.get("DONG_CD")), "name": _s(x.get("DONG_NM"))} for x in sf.lookup("dong", camp=camp)]
        if q and not building:
            bl = [b for b in bl if q in (b["name"] + b["code"]).replace(" ", "").lower()]
        out["campus"] = camp
        out["buildings_count"] = len(bl)
        if not building:
            out["buildings"] = bl[:lim]
            if len(bl) > lim:
                out["note"] = "건물이 많아서 앞부분만 보여 줬어. query로 동 번호나 이름을 줘 (예: 301)."
    bcode = _s(building)
    if bcode:
        if not camp:
            raise security.InputValidationError("building을 보려면 campus도 줘.")
        out["building"] = bcode
        out["floors"] = [{"code": _s(x.get("FLR_CD")), "name": _s(x.get("FLR_NM"))} for x in sf.lookup("flr", camp=camp, dong=bcode)]
    fcode = _s(floor)
    if fcode:
        if not bcode:
            raise security.InputValidationError("floor를 보려면 building도 줘.")
        rooms = [{"code": _s(x.get("ROOM_CD")), "name": _s(x.get("ROOM_NM"))} for x in sf.lookup("room", camp=camp, dong=bcode, flr=fcode)]
        if q:
            rooms = [r for r in rooms if q in (r["name"] + r["code"]).replace(" ", "").lower()]
        out["floor"] = fcode
        out["rooms"] = rooms[:lim]
    return out


_MY_LABELS = re.compile(r"(신청인|신고인|성명|이름|연락처|전화|휴대|이메일|e-?mail|포털|아이디)", re.I)


def _parse_voc_list(page: str) -> list[dict[str, Any]]:
    i = page.find('class="voc-list')
    if i < 0:
        raise SiteError("시설고장신고 목록 화면을 알아보지 못했어.")
    j = page.find("<!-- //content -->", i)
    seg = page[i: j if j > 0 else i + 200000]
    if "데이터가 없습니다" in seg and "voc-cancel" not in seg and seg.count('class="card') <= 1:
        return []
    cards = re.split(r'<div\s+class="card(?:\s|")', seg)[1:]
    out = []
    for c in cards:
        if c.lstrip().startswith("space") or "데이터가 없습니다" in c:
            continue
        seq = re.search(r'voc-cancel[^>]*target-seq="([^"]+)"|target-seq="([^"]+)"[^>]*voc-cancel', c)
        c = c[c.find(">") + 1:]  # the rest of the card's own opening tag
        lines = []
        for line in _html_text(c, 3000).split("\n"):
            if _MY_LABELS.search(line.split(":")[0].split("：")[0]) and len(line) < 120:
                continue
            line = _scrub(line).strip()
            if line and line not in ("취소", "신고 취소"):
                lines.append(line)
        if not lines and not seq:
            continue
        no = re.search(r"접수\s*번호\s*[:：]\s*([A-Za-z0-9_-]{1,40})", "\n".join(lines))
        out.append({
            "report_id": (seq.group(1) or seq.group(2)) if seq else (no.group(1) if no else ""),
            "can_cancel": bool(seq),
            "details": lines[:20],
        })
    return out


def facility_repair_reports(*, client: Any = None) -> dict[str, Any]:
    """My facility repair reports (시설고장신고)."""
    sf = client if isinstance(client, Sfims) else Sfims(client)
    page = sf.c.page("/voc/voc_mylist.jsp")
    rows = _parse_voc_list(page)
    return {
        "ok": True, "site": SFIMS_URL, "count": len(rows), "reports": rows,
        "message": f"시설고장신고 {len(rows)}건이야." if rows else "시설고장신고 내역이 없어.",
        "note": "접수 전인 신고만 취소할 수 있어 (취소 가능하면 can_cancel=true). 접수 뒤에는 시설 콜센터 02-880-2000으로 연락해야 해.",
    }


def _voc_clean(text: str) -> str:
    """The site's own XSS filter for the report text (removes < > \" ' % ; ( ) & + -)."""
    return re.sub(r"[<>\"'%;()&+\-]", "", text)


def _voc_page_private(page: str) -> dict[str, str]:
    def inp(name: str) -> str:
        m = re.search(r'<input\b[^>]*\bname="' + re.escape(name) + r'"[^>]*>', page)
        if not m:
            return ""
        v = re.search(r"""\bvalue=(?:"([^"]*)"|'([^']*)')""", m.group(0))
        return html_lib.unescape((v.group(1) if v.group(1) is not None else v.group(2)) if v else "")
    uid = re.search(r'const _USER_ID\s*=\s*"([^"]*)"', page)
    return {
        "portal_id": inp("TRUST_PORTAL_ID"), "name": inp("TRUST_PSN_NM"), "tel1": inp("tel_no1"), "tel2": inp("tel_no2"),
        "email": inp("TRUST_PSN_EMAIL"), "comp": inp("COMP_CD") or "100", "user_id": uid.group(1) if uid else "",
    }


def _voc_consents(page: str) -> list[dict[str, Any]]:
    pi = ""
    i = page.find('id="chk_piagree_yn"')
    if i >= 0:
        j = page.find("TRUST_CTNT", i)
        seg = page[page.find(">", i) + 1: j if j > 0 else i + 4000]
        seg = seg[: seg.rfind("<label")] if "<label" in seg else seg
        pi = _html_text(seg, 1500)
    return [
        {"id": "privacy", "label": "[필수] 개인정보 수집 및 이용 동의", "required": True,
         "text": pi or "시설고장 신고를 위한 개인정보(성명·학번·연락처) 수집·이용에 동의 (거부하면 신고 불가)"},
        {"id": "absent_entry", "label": "부재중 출입 동의 (선택)", "required": False,
         "text": ("부재중 출입에 동의하면 작업자가 마스터키 등을 통해 신고자가 없을 때도 방문할 수 있어. "
                  "동의하지 않으면 방문 시간 조율 등으로 처리가 늦어질 수 있어.")},
    ]


VOC_TEL1 = ("010", "011", "02", "031")  # the 국번 picker's only choices (modalTelNo)
VOC_CTNT_MAX_BYTES = 500  # voc_write.js: the insert cuts TRUST_CTNT at 500 MS949 bytes


def _ms949_len(text: str) -> int:
    """voc_write.js getMs949ByteLength: ASCII 1 byte, anything else 2."""
    return sum(1 if ord(ch) < 128 else 2 for ch in text)


def _voc_phone(phone: Any, priv: dict[str, str]) -> tuple[str, str]:
    """(tel_no1, tel_no2) as the form sends them. With no phone given, the page's prefilled inputs go unchanged
    (as the page sends them) if they pass its checks; a given number must start with a 국번 the picker offers."""
    if not phone:
        t1, t2 = priv.get("tel1", ""), priv.get("tel2", "")
        return (t1, t2) if t1 and re.fullmatch(r"\d{7,8}", t2) else ("", "")
    digits = re.sub(r"[^0-9]", "", _s(phone))
    for t1 in sorted(VOC_TEL1, key=len, reverse=True):
        if digits.startswith(t1) and re.fullmatch(r"\d{7,8}", digits[len(t1):]):
            return t1, digits[len(t1):]
    return "", ""


def facility_repair_submit(
    *,
    campus: Any = "11",
    building: Any,
    content: Any,
    floor: Any = "",
    room: Any = "",
    category: Any = "",
    visit_date: Any = None,
    visit_time: Any = None,
    phone: Any = None,
    email: Any = None,
    photos: Any = None,
    confirmations: Any = None,
    execute: bool = False,
    allow_arbitrary_local: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Submit a facility repair report (시설고장신고). Preview by default; `execute=True` sends it."""
    from . import shine_forms as sfm

    sf = client if isinstance(client, Sfims) else Sfims(client)
    given = sfm.norm_confirmations(confirmations)
    text = _voc_clean(_s(content))[:2000]
    files = sfm.load_attachments(photos, allow_arbitrary_local=allow_arbitrary_local)
    missing: list[str] = []
    warnings: list[str] = []
    blockers: list[str] = []
    if not text.replace(" ", ""):
        missing.append("content: 고장 내용(어디가 어떻게 고장났는지)")
    elif text != _s(content)[:2000]:
        warnings.append("사이트가 허용하지 않는 기호(< > \" ' % ; ( ) & + -)는 빼고 보낼게.")
    for f in files:
        if not f["content_type"].startswith("image/"):
            raise security.InputValidationError(f"{f['name']}: 사진(이미지 파일)만 올릴 수 있어.")
        if f["size"] >= int(1.5 * 1024 * 1024):
            # voc.js resizeImage sends a photo under 1.5MB as it is and redraws a bigger one at 1024px
            raise security.InputValidationError(f"{f['name']}: 사진은 1.5MB 미만으로 줄여서 줘 (사이트도 그보다 큰 사진은 긴 변 1024px로 줄여서 올려).")
    camp = _s(campus) or "11"
    camps = {_s(x.get("CODE")): _s(x.get("LABEL")) for x in sf.lookup("camp")}
    if camp not in camps:
        raise security.InputValidationError("campus는 \ue000facility_repair_options\ue001의 campuses code로 줘 (관악=11).")
    bcode = _s(building)
    blds = {_s(x.get("DONG_CD")): _s(x.get("DONG_NM")) for x in sf.lookup("dong", camp=camp, dong=bcode)}
    if bcode not in blds:
        raise security.InputValidationError("building은 \ue000facility_repair_options\ue001의 buildings code로 줘 (예: 301).")
    summary: dict[str, Any] = {"campus": camps[camp], "building": blds[bcode]}
    fcode, rcode = _s(floor), _s(room)
    if fcode:
        fl = {_s(x.get("FLR_CD")): _s(x.get("FLR_NM")) for x in sf.lookup("flr", camp=camp, dong=bcode)}
        if fcode not in fl:
            raise security.InputValidationError("floor는 \ue000facility_repair_options\ue001의 floors code로 줘.")
        summary["floor"] = fl[fcode]
    if rcode:
        if not fcode:
            raise security.InputValidationError("room을 고르려면 floor도 줘.")
        rm = {_s(x.get("ROOM_CD")): _s(x.get("ROOM_NM")) for x in sf.lookup("room", camp=camp, dong=bcode, flr=fcode)}
        if rcode not in rm:
            raise security.InputValidationError("room은 \ue000facility_repair_options\ue001의 rooms code로 줘.")
        summary["room"] = rm[rcode]
    ccode = _s(category)
    if ccode:
        cats = {_s(x.get("CODE")): _s(x.get("LABEL")) for x in sf.lookup("fld")}
        if ccode not in cats:
            raise security.InputValidationError("category는 \ue000facility_repair_options\ue001의 categories code로 줘.")
        summary["category"] = cats[ccode]
    resv_dt = resv_tm = ""
    if visit_date or visit_time:
        d = _parse_date(visit_date, field="visit_date")
        h, mi = _parse_time(visit_time or "10:00", field="visit_time")
        if int(mi) % 10:
            raise security.InputValidationError("visit_time 분은 10분 단위로 줘 (사이트 선택지가 00,10,…,50이야).")
        when = dt.datetime(d.year, d.month, d.day, int(h) % 24, int(mi), tzinfo=KST)
        if when <= _now():
            blockers.append("방문 희망 일시는 지금보다 나중이어야 해.")
        if not (9 <= int(h) < 18):
            warnings.append("방문 희망 시간이 일과시간(9~18시) 밖이면 다른 시간에 처리될 수 있어.")
        resv_dt, resv_tm = d.isoformat(), f"{h}{mi}"
        summary["visit"] = f"{resv_dt} {h}:{mi}"
    summary["content"] = text
    if files:
        summary["photos"] = [f["name"] for f in files]

    page = sf.c.page("/voc/voc_write.jsp")
    if 'id="form_voc"' not in page:
        raise SiteError("시설고장신고 작성 화면을 열지 못했어.")
    priv = _voc_page_private(page)
    tel1, tel2 = _voc_phone(phone, priv)
    if not tel1:
        missing.append("phone: 연락처 (국번은 사이트 선택지 010·011·02·031 중 하나, 뒷자리는 숫자 7~8자리여야 해. "
                       "사이트에 저장된 번호가 없거나 형식이 맞지 않아)")
    if _ms949_len(text) > VOC_CTNT_MAX_BYTES:
        missing.append(f"content: 고장 내용은 {VOC_CTNT_MAX_BYTES}바이트(한글 약 250자) 이내로 줄여 줘. "
                       f"넘는 부분은 학교 DB에 넣을 때 잘려 (지금 {_ms949_len(text)}바이트)")
    em = _s(email) if email else priv["email"]
    if not re.fullmatch(r"[0-9a-zA-Z]([-_.]?[0-9a-zA-Z])*@[0-9a-zA-Z]([-_.]?[0-9a-zA-Z])*\.[a-zA-Z]{2,3}", em or ""):
        missing.append("email: 이메일 (사이트에 저장된 주소가 없거나 형식이 맞지 않아)")
    if not priv["name"]:
        missing.append("신청인 이름이 사이트에 없어. 사이트에서 직접 신고해 줘.")
    summary["contact"] = "직접 준 연락처" if (phone or email) else "포털에 등록된 내 연락처"
    confirm = _voc_consents(page)
    out: dict[str, Any] = {"ok": True, "executed": False, "action": "repair_report", "summary": summary,
                           "needs_confirmation": confirm, "verified": False}
    if warnings:
        out["warnings"] = warnings
    if blockers:
        out.update(ok=False, status="blocked", blockers=blockers, message=" ".join(blockers))
        return out
    if missing:
        out.update(ok=False, status="needs_input", missing=missing, message="시설고장신고에 아래 값을 더 받아야 해.")
        return out
    lacking = sfm.missing_confirmations(confirm, given)
    if not execute:
        msg = f"{blds[bcode]} 시설고장신고 준비가 됐어. 아직 보내지 않았어."
        if lacking:
            msg += " 개인정보 수집·이용 동의는 학생 본인이 읽고 확인해야 해 (confirmations에 privacy). 부재중 출입 동의는 선택(absent_entry)이야."
        msg += " \ue000execute=true\ue001로 부르면 실제로 접수해."
        out.update(status="preview", message=msg, note=UNVERIFIED_NOTE)
        return out
    if lacking:
        out.update(ok=False, status="needs_confirmation", missing_confirmations=[x["id"] for x in lacking],
                   message="개인정보 수집·이용 동의(privacy)를 학생이 확인해야 보낼 수 있어.")
        return out
    file_id = ""
    if files:
        mp = [("file", f["name"], f["data"], f["content_type"]) for f in files]
        # voc_write.js photoUpload: FormData(#form_photo) = subdir, fileid, then each added <input type=file name=file>
        # (the form's second fileid input is inside an HTML comment, so nothing follows the files)
        resp = sf.c.upload("/file/upload2.do", {"subdir": "DS", "fileid": ""}, mp, want="text",
                           referer=SFIMS["origin"] + "/voc/voc_write.jsp")
        file_id = _s(resp)
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,80}", file_id):
            out.update(ok=False, status="refused", executed=True, message="사진을 올리지 못해서 신고를 보내지 않았어. 사진 없이 다시 시도하거나 사이트에서 직접 해 줘.")
            return out
    form = [
        ("COMP_CD", priv["comp"]), ("TRUST_PORTAL_ID", priv["portal_id"]), ("DONG_CD", bcode), ("FLR_CD", fcode),
        ("ROOM_CD", rcode), ("FLD_CD", ccode), ("RESER_DT", resv_dt), ("RESER_TM", resv_tm), ("RECV_FG_CD", "05"),
        ("IO_AGREE_YN", "Y" if "absent_entry" in given else "N"), ("PI_AGREE_YN", "Y"), ("FILE_ID_USER", file_id),
        ("TRUST_PSN_NM", priv["name"]), ("tel_no1", tel1), ("tel_no2", tel2), ("TRUST_PSN_EMAIL", em),
        ("CAMP_CD", camp), ("TRUST_CTNT", text),
    ]
    resp = sf.c.text("/voc/voc_input.jsp", dict(form), referer=SFIMS["origin"] + "/voc/voc_write.jsp")
    out["executed"] = True
    if _s(resp) != "OK":
        out.update(ok=False, status="refused", message="시설고장신고 사이트가 신고를 받지 않았어: " + _scrub(_html_text(resp, 200)))
        return out
    out.update(status="done", message=f"{blds[bcode]} 시설고장신고를 접수했어. \ue000facility_repair_reports\ue001로 처리 상태를 볼 수 있어.")
    return out


def facility_repair_cancel(*, report_id: Any, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Cancel (delete) one of my repair reports while it has not been taken in yet. Preview by default."""
    sf = client if isinstance(client, Sfims) else Sfims(client)
    rid = _s(report_id)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", rid):
        raise security.InputValidationError("report_id는 \ue000facility_repair_reports\ue001의 report_id로 줘.")
    page = sf.c.page("/voc/voc_mylist.jsp")
    rows = _parse_voc_list(page)
    row = next((r for r in rows if r["report_id"] == rid and r["can_cancel"]), None)
    out: dict[str, Any] = {"ok": True, "executed": False, "action": "repair_cancel", "verified": False}
    if row is None:
        out.update(ok=False, status="blocked", blockers=["취소 가능한 신고 목록에 그 번호가 없어 (이미 접수됐으면 02-880-2000으로 연락해야 해)."],
                   message="그 신고는 여기서 취소할 수 없어.")
        return out
    out["report"] = row
    if not execute:
        out.update(status="preview", note=UNVERIFIED_NOTE, message="이 시설고장신고를 취소(삭제)할 준비가 됐어. 취소하면 등록한 내용이 지워져. \ue000execute=true\ue001로 부르면 취소해.")
        return out
    uid = _voc_page_private(page)["user_id"]
    if not uid:
        if _looks_logged_out(SFIMS, page):
            sso.lost(SFIMS["name"], "신고 화면이 로그인 전 화면으로 나왔어")
        raise SiteError("시설고장신고 화면에서 본인 아이디를 찾지 못했어. 사이트 화면이 바뀐 것 같아.")
    resp = _s(sf.c.text(VOC_AJAX, {"job_div": "delUserVoc", "recv_seq": rid, "user_id": uid}))
    out["executed"] = True
    if resp != "OK":
        out.update(ok=False, status="refused", message="취소하지 못했어: " + (_scrub(_html_text(resp, 200)) or "사이트가 거절했어") + " (이미 접수된 신고는 02-880-2000).")
        return out
    out.update(status="done", message="시설고장신고를 취소했어.")
    return out


# ---------------------------------------------------------------------------
# Cultural and student venues (public guide)
# ---------------------------------------------------------------------------

STUDENT_CULTURE = "https://student.snu.ac.kr/%eb%8c%80%ed%95%99%ec%83%9d%ed%99%9c/%eb%ac%b8%ed%99%94%c2%b7%ec%98%88%ec%88%a0/"
VENUE_PAGES = {
    "student_practice": STUDENT_CULTURE + "%ec%97%b0%ec%8a%b5%ec%8b%a4/",
    "student_stage": STUDENT_CULTURE + "%ea%b3%b5%ec%97%b0%ec%9e%a5/",
    "student_other": STUDENT_CULTURE + "%ea%b8%b0%ed%83%80%ec%8b%9c%ec%84%a4/",
    "culture_spaces": "https://culture.snu.ac.kr/spaces/",
}
_LINK_HOSTS = ("docs.google.com", "forms.gle", "ssims.snu.ac.kr", "culture.snu.ac.kr", "student.snu.ac.kr", "dongari.snu.ac.kr", "cafe.naver.com", "www.instagram.com")

VENUES: list[dict[str, Any]] = [
    {
        "id": "dure_practice", "name": "NH농협두레문예관(67동) 연습실 (7실)", "keys": ("두레문예관(67동) 연습실", "두레 연습실"),
        "who": "학내 학생단체(두레 단체ID) 또는 재학생 개인",
        "how": "예약하샤(ssims.snu.ac.kr)에서 예약 → 두레운영실 검토 후 승인/반려(1~3일) → 결과 이메일. 사용 당일 예약은 승인 불가.",
        "rules": "단체ID: 30일 이내 예약, 1회 6시간까지 / 개인: 15일 이내 예약, 1회 3시간까지 (월 최대 5회).",
        "booking": "ssims", "contacts": ["student@snu.ac.kr (학생지원과, 단체ID 발급 문의)"],
        "source": "student_practice",
    },
    {
        "id": "dure_stage", "name": "NH농협두레문예관(67동) 공연장", "keys": ("두레문예관(67동) 공연장",),
        "who": "두레 단체ID를 발급받은 학내 학생단체",
        "how": ("예약하샤에서 일정 확인·예약 신청 + 신청서·교육이수증 등록 → student@snu.ac.kr로 서류 검토 요청 → 두레운영실 승인 후 서류 제출(5영업일 이내) "
                "→ 문화예술원 운영실 신청서 검토 → 최종 제출·확정 → 기술지원 협의(2주 전까지)."),
        "rules": "최소 2일(연극 4일), 평일 기준 최대 5일, 공연 당일 외 준비기간 최대 3일. 승인된 예약 취소는 student@snu.ac.kr로 메일.",
        "booking": "ssims+email", "contacts": ["student@snu.ac.kr (학생지원과)", "culture.snu@snu.ac.kr, 02-880-5564 (문화예술원 운영실, 방문 전 연락)"],
        "source": "student_stage",
    },
    {
        "id": "pungsan", "name": "풍산마당 야외공연장(100동)", "keys": ("풍산마당 야외공연장", "풍산마당"),
        "who": "학내 단체·기관 (학생 단체는 지도교수 서명 + 단과대학/총동아리연합회 명의 공문 필요)",
        "how": ("문화예술원에 예약 가능 여부를 이메일(culture.snu@snu.ac.kr)로 문의 → 기본 정보를 구글폼으로 제출 → 가예약 확정 뒤 신청서·안전교육 이수증을 "
                "기관장 명의 공문으로 발송."),
        "rules": "행사일 6개월 전 1일부터 1개월 전까지 선착순. 공연장 안전교육(출연자·스탭 2종) 수료 필수, 무대·설비는 2주 전까지 협의. 영리·상업 행사 불가.",
        "booking": "email+google_form+official_letter", "contacts": ["culture.snu@snu.ac.kr (문화예술원)", "02-880-5228 (캠퍼스관리과, 버들골 비탈잔디)"],
        "source": "student_stage",
    },
    {
        "id": "powerplant", "name": "파워플랜트(68동)", "keys": ("파워플랜트",),
        "who": "문화예술 행사·전시 기획 (문화예술원 심사)",
        "how": "문화예술원 홈페이지(culture.snu.ac.kr/spaces)의 대관신청 구글폼으로 신청.",
        "rules": "사용공간 약 107평 + 부속공간 약 15평.",
        "booking": "google_form", "contacts": ["culture.snu@snu.ac.kr, 02-880-5891 (문화예술원)"],
        "source": "culture_spaces",
    },
    {
        "id": "student_union", "name": "학생회관(63동)·풍산마당 2층 연습실", "keys": ("학생회관(63동)",),
        "who": "총동아리연합회 단체ID를 받은 동아리",
        "how": "총동아리연합회에 문의해서 예약 (dongari.snu.ac.kr FAQ).",
        "rules": "", "booking": "club_union", "contacts": ["dongarisnu@gmail.com (총동아리연합회)"],
        "source": "student_practice",
    },
    {
        "id": "munhwagwan", "name": "문화관(73동, 뉴하우스)", "keys": ("문화관(73동)", "뉴하우스"),
        "who": "-", "how": "증개축 공사로 대관하지 않아. 2028년에 대관을 다시 시작할 예정이야.",
        "rules": "", "booking": "closed", "closed_until": "2028", "contacts": ["culture.snu@snu.ac.kr (문화예술원)"],
        "source": "student_stage",
    },
    {
        "id": "jahayeon_deck", "name": "자하연 나무데크·학생회관 앞", "keys": ("자하연 나무데크",),
        "who": "학생 동아리·단체(홍보 목적), 학내 기관",
        "how": "기획서(자유양식: 일시·장소·목적·대표자·참석자 명단)를 student@snu.ac.kr로 제출. 학내 기관은 사전 협의 후 공문.",
        "rules": "외부기관·음식 조리·정치 행사·판매·모금·과도한 소음은 제한될 수 있어.",
        "booking": "email", "contacts": ["student@snu.ac.kr (학생지원과)"], "source": "student_other",
    },
    {
        "id": "movie_room", "name": "영화감상실(67동 401호)", "keys": ("영화감상실",),
        "who": "학내 구성원", "how": "상영실 예약 구글폼 작성 → 예약 확정 문자 → 예약 시간에 방문.",
        "rules": "", "booking": "google_form", "contacts": ["cafe.naver.com/cinecom"], "source": "student_other",
    },
    {
        "id": "music_room", "name": "음악감상실", "keys": ("음악감상실",),
        "who": "누구나", "how": "예약 없이 운영 시간에 방문 (정규학기 주중 9:30~17:40, 방학 중 미운영).",
        "rules": "", "booking": "walk_in", "contacts": ["sorijigisnu@gmail.com"], "source": "student_other",
    },
]


def _fetch_public(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (snu-skill)"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")


def _venue_sections(page: str) -> list[dict[str, Any]]:
    """`[기관] 제목` sections of the student/culture pages with their text and booking links."""
    out = []
    heads = list(re.finditer(r'<h[23][^>]*elementor-heading-title[^>]*>(.*?)</h[23]>', page, re.S))
    for k, h in enumerate(heads):
        title = _html_text(h.group(1), 200)
        if not title.startswith("["):
            continue
        stops = [x for x in (page.find("<footer", h.end()), page.find('id="footer"', h.end()), page.find("<script", h.end()),
                             page.find("개인정보처리방침", h.end())) if x > 0]
        if k + 1 < len(heads):
            stops.append(heads[k + 1].start())
        body = page[h.end(): min(stops) if stops else h.end() + 20000]
        body = re.sub(r"<[^>]*$", "", body)
        links = []
        for href, label in re.findall(r'<a\b[^>]*href="([^"]+)"[^>]*>(.*?)</a>', body, re.S):
            href = html_lib.unescape(href).split(";jsessionid")[0]
            host = (urllib.parse.urlparse(href).hostname or "").lower()
            if href.startswith("/wp-content/"):
                href = "https://student.snu.ac.kr" + href
                host = "student.snu.ac.kr"
            if host in _LINK_HOSTS and href.startswith("https://"):
                links.append({"label": _html_text(label, 80) or "링크", "url": href})
        out.append({"title": title, "text": _html_text(body, 1500), "links": links[:6]})
    return out


def _culture_links(page: str) -> dict[str, str]:
    """대관신청 Google Form link per venue on culture.snu.ac.kr/spaces."""
    out: dict[str, str] = {}
    txt = re.sub(r"<script.*?</script>|<style.*?</style>", "", page, flags=re.S)
    for key, name in (("powerplant", "파워플랜트"), ("pungsan", "풍산마당")):
        for m in re.finditer(re.escape(name), txt):
            seg = txt[m.start(): m.start() + 6000]
            f = re.search(r'href="(https://docs\.google\.com/forms/[^"]+)"', seg)
            if f:
                out[key] = html_lib.unescape(f.group(1))
                break
    return out


def facility_venues(*, venue: Any = None, live: bool = True, fetch: Callable[[str], str] | None = None) -> dict[str, Any]:
    """How each cultural/student venue is booked (email, Google Form, official letter, 예약하샤), with contacts."""
    want = _s(venue).replace(" ", "").lower()
    items = [dict(v) for v in VENUES]
    if want:
        exact = [v for v in items if v["id"] == want]
        items = exact or [v for v in items if want in (v["id"] + v["name"]).replace(" ", "").lower()]
        if not items:
            raise security.InputValidationError("venue는 " + ", ".join(v["id"] for v in VENUES) + " 중 하나로 줘.")
    problems: list[str] = []
    live_ok = False
    if live:
        get = fetch or _fetch_public
        sections: dict[str, list[dict[str, Any]]] = {}
        forms: dict[str, str] = {}
        for src in {v["source"] for v in items} | ({"culture_spaces"} if any(v["id"] in ("powerplant", "pungsan") for v in items) else set()):
            try:
                page = get(VENUE_PAGES[src])
                if src == "culture_spaces":
                    forms = _culture_links(page)
                else:
                    sections[src] = _venue_sections(page)
                live_ok = True
            except Exception as e:  # network or layout change: keep the built-in guide
                problems.append(f"{VENUE_PAGES[src]} 를 읽지 못했어 ({type(e).__name__}). 내장 안내로 대신했어.")
        for v in items:
            for sec in sections.get(v["source"], []):
                if any(k.replace(" ", "") in sec["title"].replace(" ", "") for k in v["keys"]):
                    v["official_text"] = sec["text"]
                    if sec["links"]:
                        v["links"] = sec["links"]
                    break
            if v["id"] in forms:
                v.setdefault("links", []).insert(0, {"label": "대관신청 구글폼", "url": forms[v["id"]]})
    for v in items:
        v.pop("keys", None)
        v["source_page"] = VENUE_PAGES[v.pop("source")]
    out: dict[str, Any] = {
        "ok": True, "venues": items, "live": live_ok,
        "note": ("이 공간들은 예약하샤 외에는 온라인 예약 시스템이 없어 (이메일·구글폼·공문). 이 도구는 메일이나 폼을 대신 보내지 않아: "
                 "필요하면 메일 초안을 만들어서 학생이 직접 보내게 해. 두레 연습실·공연장 예약은 \ue000facility_book\ue001으로 할 수 있어."),
    }
    if problems:
        out["problems"] = problems
    return out
