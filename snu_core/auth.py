"""
Universal SNU Authentication Service (`snu_core.auth`).

Hardened through Round 4:
- Uses DNS-pinned `security.build_safe_opener()` to prevent DNS-rebinding TOCTOU and strip
  credentials across cross-origin redirects.
- Enforces `https://` scheme and trusted SNU/Primo domains on all login URLs.
- Validates candidate user JWTs against Primo's live `myaccount/counters` endpoint BEFORE
  overwriting `auth.json`.
- Uses `browser.wait(...)` instead of `time.sleep(...)` in `refresh_user_jwt()` so CDP
  `Fetch.requestPaused` events are actively pumped during automatic SSO redirects.
"""

from __future__ import annotations

import base64
import html
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import paths, security
from .adapters.browser import get_browser_adapter

PRIMO_HOST = "https://snu-primo.hosted.exlibrisgroup.com"
PRIMO_REST = f"{PRIMO_HOST}/primo_library/libweb/webservices/rest"
PRIMO_ACCOUNT_URL = (
    f"{PRIMO_HOST}/primo-explore/account?vid=82SNU&section=overview&lang=ko_KR"
)
MYETL_HOST = "https://myetl.snu.ac.kr"
ETL_PORTAL_HOST = "https://etl.snu.ac.kr"
TRUSTED_AUTH_HOSTS = (
    "snu.ac.kr",
    ".snu.ac.kr",
    "snu-primo.hosted.exlibrisgroup.com",
)

_SAFE_OPENER = security.build_safe_opener(require_https=True)
# Every Primo REST call (and the token check) stays on Primo, redirects included.
_PRIMO_OPENER = security.build_safe_opener(
    require_https=True, allowed_hosts={urllib.parse.urlparse(PRIMO_HOST).hostname or ""}
)


class AuthRequiredError(RuntimeError):
    """Raised when interactive SNU SSO login is required."""


class BrowserUnavailableError(AuthRequiredError):
    """The login browser did not answer in time; the saved login itself is fine.

    A subclass on purpose: many readers pass login errors up and turn every other error into an
    empty result, so this one must travel the same way. Only the outer layers (CLI, MCP, doctor,
    auth status) tell it apart, so the student is not sent through a new phone login for nothing.
    """


def browser_unavailable_message() -> str:
    return (
        "로그인용 브라우저가 응답하지 않아서 저장된 로그인 상태를 제때 넘겨주지 못했어"
        "(컴퓨터가 바쁘거나 브라우저가 멈췄을 때 생겨). 로그인이 풀린 건 아니니 잠시 뒤에 같은 명령을 다시 해 줘."
    )


def capture_failed_message(site_name: str) -> str:
    return (
        f"브라우저가 {site_name} 로그인 상태를 제때 넘겨주지 못했어(서버가 바쁠 때 생겨). "
        "로그인이 풀린 건 아니니 잠시 뒤에 다시 해 줘."
    )


def capture_browser_cookies(browser: Any, *, label: str, site_name: str) -> list[dict[str, Any]]:
    """All cookies of `browser`, through a private temp state dump in the data directory (never /tmp).

    `label` names the temp file and must be one of paths.CAPTURE_LABELS, so leftovers are found.
    Raises AuthRequiredError with a "try again shortly" message when the browser never hands the
    cookies over, since the login itself is not lost then.
    """
    if label not in paths.CAPTURE_LABELS:
        raise ValueError(f"unregistered capture label: {label}")
    data_dir = paths.get_data_dir()
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(data_dir), prefix=f".{label}_capture.", suffix=".tmp")
    os.close(fd)
    tmp_fp = Path(tmp_name)
    try:
        st = None
        if paths.save_browser_state(browser, tmp_fp):
            try:
                st = json.loads(tmp_fp.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                st = None
    finally:
        tmp_fp.unlink(missing_ok=True)
    if not isinstance(st, dict):
        raise BrowserUnavailableError(capture_failed_message(site_name))
    return [c for c in (st.get("cookies") or []) if isinstance(c, dict)]


def _validate_trusted_auth_url(url: str) -> str:
    clean = security.validate_external_url(url)
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https":
        raise security.SecurityPolicyError("인증 브라우저는 https:// 보안 연결 주소만 허용돼.")
    host = (parsed.hostname or "").lower()
    if not any(
        host == h.lstrip(".") or (h.startswith(".") and host.endswith(h))
        for h in TRUSTED_AUTH_HOSTS
    ):
        raise security.SecurityPolicyError(
            f"인증 브라우저는 서울대학교 공식 도메인만 열 수 있어: {host}"
        )
    return clean


def decode_jwt_payload(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        b64 = parts[1].replace("-", "+").replace("_", "/")
        b64 += "=" * ((4 - len(b64) % 4) % 4)
        data = json.loads(base64.b64decode(b64).decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def is_jwt_valid(token: str | None, require_user: bool = False, skew: int = 120) -> bool:
    if not token or not isinstance(token, str):
        return False
    payload = decode_jwt_payload(token)
    try:
        exp_i = int(payload.get("exp") or 0)
    except (TypeError, ValueError):
        return False
    if exp_i <= int(time.time()) + skew:
        return False
    if require_user:
        user = str(payload.get("user") or "")
        user_name = str(payload.get("userName") or "")
        if not user or user.lower() == "guest" or not user_name:
            return False
    return True


def http_json(
    url: str,
    *,
    token: str | None = None,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    timeout: int = 15,
    uncached: bool = False,
) -> Any:
    security.validate_external_url(url)
    if urllib.parse.urlparse(url).hostname != urllib.parse.urlparse(PRIMO_HOST).hostname:
        raise security.SecurityPolicyError("도서관 조회는 도서관 사이트로만 보내.")
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Accept": "application/json, text/plain, */*",
        "Referer": f"{PRIMO_HOST}/primo-explore/search?vid=82SNU&lang=ko_KR",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if uncached and method.upper() == "GET":
        # Primo's CloudFront caches error answers by URL alone: one expired token's 401 (anyone's) is
        # then served to every account read of that URL for a while. A one-time value per read
        # keeps the student's account reads out of that cache (Primo ignores the extra parameter).
        url = f"{url}{'&' if '?' in url else '?'}snu_nonce={secrets.token_hex(6)}"
    data_bytes = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json;charset=UTF-8"
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    with _PRIMO_OPENER.open(req, timeout=timeout) as resp:
        text = resp.read(5_000_000).decode("utf-8", "replace").strip()
        if text.startswith('"') and text.endswith('"') and text.count(".") == 2:
            return text.strip('"')
        return json.loads(text) if text else {}


def verify_candidate_user_jwt(token: str | None) -> dict[str, Any] | None:
    """Verify JWT structure, expiry, AND live server acceptance before persisting to disk."""
    if not is_jwt_valid(token, require_user=True):
        return None
    assert token is not None
    try:
        res = http_json(f"{PRIMO_REST}/v1/myaccount/counters?lang=ko_KR", token=token, uncached=True)
    except Exception:
        return None
    if not isinstance(res, dict):
        return None
    status_ok = str(res.get("status") or "").lower() == "ok" or res.get("reply-code") == "0000"
    if not status_ok or not isinstance(res.get("data"), dict):
        return None
    return decode_jwt_payload(token)


def get_guest_jwt(force_new: bool = False) -> str:
    gf = paths.guest_jwt_file()
    if not force_new:
        cached = paths.read_private_json(gf)
        if cached and is_jwt_valid(cached.get("jwt"), require_user=False):
            return cached["jwt"]
    url = f"{PRIMO_REST}/v1/guestJwt/82SNU?isGuest=true&lang=ko_KR&viewId=82SNU"
    jwt_str = http_json(url)
    if not isinstance(jwt_str, str) or "." not in jwt_str:
        raise RuntimeError("중앙도서관 게스트 검색 토큰 발급에 실패했어.")
    paths.write_private_json(gf, {"jwt": jwt_str, "saved_at": int(time.time())})
    return jwt_str


def guest_primo_call(url: str) -> Any:
    token = get_guest_jwt(force_new=False)
    try:
        return http_json(url, token=token)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            token = get_guest_jwt(force_new=True)
            return http_json(url, token=token)
        raise


def _extract_jwt_from_adapter(browser: Any) -> str | None:
    cur = browser.get_url()
    parsed = urllib.parse.urlparse(cur)
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() != "snu-primo.hosted.exlibrisgroup.com":
        return None
    raw = browser.eval_js('sessionStorage.getItem("primoExploreJwt")')
    if not raw or not isinstance(raw, str):
        return None
    if raw.startswith('"'):
        try:
            raw = json.loads(raw)
        except Exception:
            pass
    return raw if isinstance(raw, str) and "." in raw else None


def _is_interactive_nsso_login_page(browser: Any, cur_url: str, *, nsso_ticks: int) -> bool:
    """Return True only when `nsso.snu.ac.kr` has settled on an interactive login prompt rather than an auto-POST SSO relay."""
    parsed = urllib.parse.urlparse(cur_url or "")
    host = (parsed.hostname or "").lower()
    if host != "nsso.snu.ac.kr" and not host.endswith(".nsso.snu.ac.kr"):
        return False
    path = (parsed.path or "").lower()
    if "/login/view" in path:
        return True
    # `/sso/usr/login/link` (and similar Pass-Ni auto-POST relays) execute `frmSSO.submit()` during
    # valid silent SSO refreshes. Give transient relays up to 3 checks unless login inputs are present.
    if nsso_ticks < 3:
        try:
            has_prompt = browser.eval_js(
                'Boolean(document.querySelector("input[name=\\"login_id\\"], input[name=\\"push_login_id\\"], input[name=\\"fido2_login_id\\"], input[type=\\"password\\"]"))'
            )
            if has_prompt is True:
                return True
        except security.SecurityPolicyError:
            raise
        except Exception:
            pass
        return False
    return True


def _is_verified_same_snu_account(
    primo_payload: dict[str, Any], etl_profile: dict[str, Any]
) -> bool:
    """Return True only when an existing valid Primo JWT and refreshed eTL profile share a verified unique user ID."""
    if not isinstance(primo_payload, dict) or not isinstance(etl_profile, dict):
        return False
    p_uid = str(primo_payload.get("user") or "").strip()
    p_name = str(primo_payload.get("userName") or "").strip()
    e_name = str(etl_profile.get("name") or "").strip()
    if not p_uid or p_uid.lower() == "guest" or not p_name or not e_name:
        return False

    etl_ids = [
        str(etl_profile.get(k) or "").strip()
        for k in ("sis_user_id", "login_id", "integration_id")
        if str(etl_profile.get(k) or "").strip()
    ]
    # Fail closed when Canvas profile lacks a comparable unique identifier (prevents homonym collisions).
    if not etl_ids or p_uid not in etl_ids:
        return False
    return p_name == e_name or e_name.startswith(f"{p_name} (") or e_name.startswith(f"{p_name}(")


_PRIMO_HOSTNAME = "snu-primo.hosted.exlibrisgroup.com"
_PDS_HOSTNAME = "apac-pds.hosted.exlibrisgroup.com"
_LIB_HOSTNAMES = ("lib.snu.ac.kr", "library.snu.ac.kr")
_SSO_HOSTNAME = "nsso.snu.ac.kr"
_LIBRARY_LOGIN_HOSTS = frozenset({_PRIMO_HOSTNAME, _PDS_HOSTNAME, *_LIB_HOSTNAMES, _SSO_HOSTNAME})
_RELAY_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
_LIBRARY_RELOGIN = (
    "서울대 통합 로그인 세션이 없거나 만료됐어. "
    "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘."
)
# Primo's own silent login, done over plain HTTP. Three sessions can answer it, tried in this order
# by the sites themselves:
#   1. the Ex Libris PDS session (PDS_HANDLE): PDS returns straight to Primo with a one-time loginId;
#   2. the library homepage's own login (lib.snu.ac.kr): its login page carries the PDS hand-off URL;
#   3. the SNU SSO: the homepage's "통합 로그인" link relays through nsso and back.
# loginJwtCache then trades the loginId for the 24-hour token. Only when all three have ended does
# the SSO show its login page, and that really needs the phone-approval login.


def _primo_silent_login_url() -> str:
    # Primo sits behind CloudFront, which caches the pdsLogin redirect. Its URL is otherwise the
    # same every time (the PDS handle doesn't change), so a repeat gets the first, already used
    # loginId back and the token cache answers `null`. A one-time value in the target URL is
    # carried into the pdsLogin URL and makes every renewal a cache miss.
    target = f"{PRIMO_ACCOUNT_URL}&snu_nonce={secrets.token_hex(8)}"
    return (
        f"{PRIMO_HOST}/primo_library/libweb/primoExploreLogin?institution=82SNU&lang=ko_KR"
        f"&target-url={urllib.parse.quote(target, safe='')}"
        "&authenticationProfile=Profile%201&auth=PDS&isSilent=false"
    )


_SCRIPT_REDIRECT_RE = re.compile(r"""location(?:\.href)?\s*=\s*['"]([^'"]+)['"]""")
_GOURL_RE = re.compile(r'var\s+gourl\s*=\s*"([^"]+)"')
_SP_LOGIN_RE = re.compile(r'href="([^"]*/passni/sso/spLogin\.php\?[^"]*returl=[^"]*)"')
_SSO_ERR_RE = re.compile(r"var\s+err_code\s*=\s*'([^']*)'")
_SSO_DONE_RE = re.compile(r"document\.location\.href\s*=\s*'([^']+)'")
_LOGIN_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,200}")


def _unescape_url(value: str) -> str:
    """Decode only `;`-terminated character references (`&amp;` -> `&`). `html.unescape` also
    decodes legacy names without the `;`, so a raw `&section=` in a URL would become `§ion=`;
    browsers leave those alone in URLs and attributes."""
    return re.sub(r"&(?:#\d+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);", lambda m: html.unescape(m.group(0)), value)


def _attr(tag: str, name: str) -> str | None:
    m = re.search(rf"""(?<![\w-]){name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", tag, re.I)
    if not m:
        return None
    return next(g for g in m.groups() if g is not None)


# The self-submitting forms of the login chain, as (page host, path prefix) -> (target host, path
# prefix, method). Any other form is left to the browser path, so nothing else is ever submitted.
_RELAY_FORMS = (
    ((_PDS_HOSTNAME, "/pds"), ("library.snu.ac.kr", "/user/login", "get")),
    (("lib.snu.ac.kr", "/passni/sso/spLogin.php"), (_SSO_HOSTNAME, "/sso/usr/login/link", "post")),
    ((_SSO_HOSTNAME, "/sso/usr/login/link"), ("lib.snu.ac.kr", "/passni/sso/spLoginData.php", "post")),
)


def _relay_form(text: str, page_url: str = "") -> tuple[str, str, dict[str, str]] | None:
    """The page's self-submitting form, only for the known hand-offs of the library login chain."""
    if not re.search(r"onload\s*=|\.submit\(\)", text or "", re.I):
        return None
    m = re.search(r"<form\b([^>]*)>(.*?)</form>", text or "", re.S | re.I)
    if not m:
        return None
    raw_act = _attr(m.group(1), "action")
    raw_method = _attr(m.group(1), "method")
    if page_url:
        pu = urllib.parse.urlparse(page_url)
        target = urllib.parse.urlparse(urllib.parse.urljoin(page_url, _unescape_url(raw_act or "")))
        method_now = (raw_method or "get").strip().lower()
        allowed = any(
            (pu.hostname or "").lower() == src_host and (pu.path or "") == src_path
            and target.scheme == "https" and (target.hostname or "").lower() == dst_host
            and (target.path or "") == dst_path and method_now == dst_method
            for (src_host, src_path), (dst_host, dst_path, dst_method) in _RELAY_FORMS
        )
        if not allowed:
            return None
    act = raw_act
    method = raw_method
    fields: dict[str, str] = {}
    for inp in re.findall(r"<input\b[^>]*>", m.group(2), re.I):
        n = _attr(inp, "name")
        v = _attr(inp, "value")
        if n:
            fields[_unescape_url(n)] = _unescape_url(v) if v is not None else ""
    return _unescape_url(act or ""), (method or "get").strip().lower(), fields


def _relay_referer(source: str, target: str) -> str:
    """What a browser sends by default: the path without its query on the same site, the bare
    origin across sites (login values in a query never travel to the next site)."""
    same = security.safe_same_origin_referer(source, target)
    if same:
        return same
    p = urllib.parse.urlsplit(source or "")
    if p.scheme.lower() == "https" and p.hostname:
        return f"https://{p.hostname.lower()}/"
    return ""


def _sso_login_page(path: str, text: str) -> bool:
    return "/login/view" in path or 'type="password"' in text or 'id="push_login_id"' in text


def _primo_jwt_over_http(state_file: Path) -> tuple[str, list[dict[str, Any]]] | None:
    """Renew the library token without a browser; None means "use the browser path".

    Returns the verified token and the saved cookies as the sites left them. Raises AuthRequiredError
    when the walk reaches the SSO login page (every session has ended). Only the library, PDS,
    library homepage and SSO hosts are contacted; anything unexpected is left to the browser path.
    """
    st = paths.read_private_json(state_file)
    raw_cookies = st.get("cookies") if isinstance(st, dict) else None
    if not isinstance(raw_cookies, list):
        return None
    cookies = [c for c in raw_cookies if isinstance(c, dict)]
    got = _primo_jwt_attempt(cookies)
    if got is None:
        # The homepage remembers having handed this session over to PDS and then skips the hand-off,
        # which ends in a guest token once the PDS session itself has ended. Without the homepage's
        # cookies it signs in again through the SSO and hands over properly.
        fresh = [c for c in cookies if str(c.get("domain") or "").lower().lstrip(".") not in _LIB_HOSTNAMES]
        if len(fresh) != len(cookies):
            got = _primo_jwt_attempt(fresh)
    return got


def _primo_jwt_attempt(cookies: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]] | None:
    jar = _cookie_jar_from_cookies(cookies)
    opener = security.build_safe_opener(
        urllib.request.HTTPCookieProcessor(jar), require_https=True, allowed_hosts=set(_LIBRARY_LOGIN_HOSTS)
    )

    def go(url: str, data: dict[str, str] | None = None, referer: str = "") -> tuple[str, str]:
        p = urllib.parse.urlparse(url)
        if p.scheme != "https" or (p.hostname or "").lower() not in _LIBRARY_LOGIN_HOSTS:
            raise security.SecurityPolicyError("unexpected host in the library login relay")
        headers = {"User-Agent": _RELAY_UA}
        ref = _relay_referer(referer, url)
        if ref:
            headers["Referer"] = ref
        body = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET", headers=headers)
        with opener.open(req, timeout=20) as resp:
            return resp.geturl() or url, resp.read(1_000_000).decode("utf-8", "replace")

    # If the fresh token's check is refused anyway, one more pass with the same jar (a login through
    # the SSO has left a PDS session in it by then) gets another token in well under a second.
    for _pass in range(2):
        try:
            final = _walk_library_login(go)
            if final is None:
                return None
            login_id = (urllib.parse.parse_qs(urllib.parse.urlparse(final).query).get("loginId") or [""])[0]
            if not _LOGIN_ID_RE.fullmatch(login_id):
                return None
            _, raw = go(f"{PRIMO_REST}/v1/loginJwtCache/{urllib.parse.quote(login_id, safe='')}?vid=82SNU")
        except security.SecurityPolicyError:
            return None  # a hop off the login hosts was refused before it was sent; the browser path decides
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
            return None
        token = raw.strip().strip('"')
        if token.count(".") != 2:
            return None
        if verify_candidate_user_jwt(token) is not None:
            return token, _merge_jar_cookies(cookies, jar)
        if str(decode_jwt_payload(token).get("userGroup") or "").upper() == "GUEST":
            return None  # a lost hand-off; the caller retries through the SSO
    return None


def _walk_library_login(go: Any) -> str | None:
    """Follow the silent login to Primo's `/primo-explore/...?loginId=` URL, or None when lost."""
    cur, text = go(_primo_silent_login_url())
    for _ in range(16):
        p = urllib.parse.urlparse(cur)
        host = (p.hostname or "").lower()
        path = p.path or ""
        if host == _PRIMO_HOSTNAME and path.startswith("/primo-explore/") and "loginId=" in (p.query or ""):
            return cur
        if host == _SSO_HOSTNAME and _sso_login_page(path, text):
            raise AuthRequiredError(_LIBRARY_RELOGIN)
        nxt = ""
        if host in _LIB_HOSTNAMES:
            if "spLoginData" in path:
                # the SSO's answer: an error code, or the homepage login to continue with
                err = _SSO_ERR_RE.search(text)
                done = _SSO_DONE_RE.search(text)
                if not (err and done) or err.group(1):
                    return None  # an SSO error code may be a passing server fault: the browser path decides
                nxt = done.group(1)
            elif (g := _GOURL_RE.search(text)):
                nxt = g.group(1)  # signed in at the homepage: its page hands over to PDS
            elif path.startswith("/login") and "logintype=sso" not in (p.query or ""):
                link = _SP_LOGIN_RE.search(text)  # not signed in there: its "통합 로그인" link
                if not link:
                    return None
                nxt = link.group(1)
        if nxt:
            cur, text = go(urllib.parse.urljoin(cur, _unescape_url(nxt)), None, cur)
            continue
        form = _relay_form(text, cur)
        if form is not None:
            action, method, fields = form
            target = urllib.parse.urljoin(cur, action)
            if method == "post":
                cur, text = go(target, fields, cur)
            else:
                sep = "&" if "?" in target else "?"
                cur, text = go(f"{target}{sep}{urllib.parse.urlencode(fields)}", None, cur)
            continue
        # PDS pages, also served under Primo's own host at /pds (the homepage's remote-login hand-off)
        pds_page = host == _PDS_HOSTNAME or (host == _PRIMO_HOSTNAME and path.startswith("/pds"))
        if pds_page and (m := _SCRIPT_REDIRECT_RE.search(text)):
            cur, text = go(urllib.parse.urljoin(cur, _unescape_url(m.group(1))), None, cur)
            continue
        return None
    return None


def _merge_jar_cookies(saved: list[dict[str, Any]], jar: http.cookiejar.CookieJar) -> list[dict[str, Any]]:
    """The cookies as they stand after the relay: the jar started as the saved cookies, so cookies the
    servers deleted are gone, and new values, expiry and flags are the servers' own. Fields the jar
    doesn't carry (anything else the browser saved) are kept from the saved entry."""
    saved_by_key = {
        (str(c.get("domain") or "").lower(), str(c.get("name") or ""), str(c.get("path") or "/")): c for c in saved
    }
    out = []
    for jc in jar:
        if jc.is_expired():
            continue
        entry = dict(saved_by_key.get(((jc.domain or "").lower(), jc.name, jc.path or "/"), {}))
        rest = {str(k).lower(): v for k, v in (getattr(jc, "_rest", None) or {}).items()}
        entry.update({
            "name": jc.name, "value": jc.value or "", "domain": jc.domain, "path": jc.path or "/",
            "secure": bool(jc.secure), "httpOnly": "httponly" in rest,
            "expires": jc.expires if jc.expires else -1,
        })
        # the jar holds the saved SameSite for cookies it loaded, the server's for ones it set
        entry.pop("sameSite", None)
        if rest.get("samesite"):
            entry["sameSite"] = str(rest["samesite"]).capitalize()
        out.append(entry)
    return out


def _previous_library_user() -> str:
    prev = paths.read_private_json(paths.auth_file()) or {}
    user = str(decode_jwt_payload(str(prev.get("jwt") or "")).get("user") or "").strip()
    return "" if user.lower() == "guest" else user


def _same_library_user(token: str) -> bool:
    prev_user = _previous_library_user()
    return bool(prev_user) and prev_user == str(decode_jwt_payload(token).get("user") or "").strip()


def refresh_user_jwt(*, state_file: Path | None = None, browser: bool = False) -> str:
    source_state = state_file if state_file is not None else paths.browser_state_file()
    if not source_state.exists():
        raise AuthRequiredError(
            "서울대 통합 로그인 세션이 없거나 만료됐어. "
            "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘."
        )
    with paths.browser_operation_lock():
        # A state handed in (auth save right after a login) goes the browser way as before; a routine
        # renewal takes the relay's token only for the student whose token it renews, since the
        # relay session could still be someone else's on a shared computer.
        # a state handed in is a fresh login (any student); a routine renewal keeps to the student
        expect_user = _previous_library_user() if state_file is None else ""
        fast = _primo_jwt_over_http(source_state) if state_file is None and not browser else None
        if fast is not None and not _same_library_user(fast[0]):
            fast = None
        if fast is not None:
            token, cookies = fast
            try:
                paths.commit_primo_state_pair(cookies, token)
            except OSError:
                pass  # unsaved, the next call just renews again (well under a second)
            return token
        browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
        wait_fn = getattr(browser, "wait", time.sleep)
        try:
            loaded = browser.load_state(source_state)
            if not loaded:
                raise AuthRequiredError("저장된 브라우저 로그인 세션을 복원하지 못했어. `snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘.")
            browser.open_url(PRIMO_ACCOUNT_URL, wait_sec=3.0)

            clicked_sso = False
            post_click_login_stays = 0
            nsso_ticks = 0
            for _ in range(16):
                cur_url = browser.get_url()
                parsed_cur = urllib.parse.urlparse(cur_url)
                cur_host = (parsed_cur.hostname or "").lower()

                if "lib.snu.ac.kr/login" in cur_url:
                    if not clicked_sso:
                        clicked = browser.eval_js(
                            '(() => { const a = document.querySelector("a[href*=\\"spLogin.php\\"][href*=\\"returl=\\"]") || document.querySelector("a[href*=\\"spLogin.php\\"]"); if (a) { a.click(); return true; } return false; })()',
                            mutating=True,
                        )
                        if clicked:
                            clicked_sso = True
                            post_click_login_stays = 0
                            wait_fn(2.5)
                            continue
                        wait_fn(1.0)
                        continue
                    post_click_login_stays += 1
                    if post_click_login_stays >= 2:
                        raise AuthRequiredError(
                            "서울대 통합 로그인 세션이 없거나 만료됐어. "
                            "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘."
                        )
                    wait_fn(1.2)
                    continue

                if cur_host == "nsso.snu.ac.kr" or cur_host.endswith(".nsso.snu.ac.kr"):
                    nsso_ticks += 1
                    if _is_interactive_nsso_login_page(browser, cur_url, nsso_ticks=nsso_ticks):
                        raise AuthRequiredError(
                            "서울대 통합 로그인 세션이 없거나 만료됐어. "
                            "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘."
                        )
                    wait_fn(1.2)
                    continue

                nsso_ticks = 0
                token = _extract_jwt_from_adapter(browser)
                if token and verify_candidate_user_jwt(token) is not None:
                    if expect_user and str(decode_jwt_payload(token).get("user") or "").strip() != expect_user:
                        # a routine renewal produced someone else's token (another student's
                        # session left in the same browser or cookies): never save it
                        raise AuthRequiredError(
                            "저장된 도서관 로그인이 다른 계정의 것과 섞였어. "
                            "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘."
                        )
                    if not paths.commit_primo_session_pair(browser, token):
                        # the library just issued a fresh token, so the login is fine; only the save failed
                        raise BrowserUnavailableError(browser_unavailable_message())
                    return token
                wait_fn(1.2)

            raise AuthRequiredError(
                "서울대 로그인 세션을 자동 갱신하지 못했어. `snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인해 줘."
            )
        finally:
            browser.close()


def get_user_jwt(force_refresh: bool = False, *, browser: bool = False) -> str:
    if not force_refresh:
        cached = paths.read_private_json(paths.auth_file())
        if cached and is_jwt_valid(cached.get("jwt"), require_user=True):
            return cached["jwt"]
    return refresh_user_jwt(browser=browser)


def authed_primo_call(
    path_and_query: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    token = get_user_jwt(force_refresh=False)
    student = str(decode_jwt_payload(token).get("user") or "")
    url = f"{PRIMO_REST}/v1/{path_and_query.lstrip('/')}"
    try:
        return http_json(url, token=token, method=method, body=body, uncached=True)
    except urllib.error.HTTPError as e:
        if e.code not in (401, 403):
            raise
    # A refused token: renew it (the browserless way first) and try again, then once more with a
    # browser-issued token. Every retry is for the student the request started for: if the saved
    # login has become someone else's meanwhile, nothing is sent (a renew-all carries no user id).
    for browser in (False, True):
        token = get_user_jwt(force_refresh=True, browser=browser)
        if str(decode_jwt_payload(token).get("user") or "") != student:
            raise AuthRequiredError(
                "요청하는 사이에 저장된 도서관 로그인이 다른 계정으로 바뀌어서 보내지 않았어. "
                "본인 계정으로 `snu auth login --mobile` 후 `snu auth save`를 하고 다시 해 줘."
            )
        try:
            return http_json(url, token=token, method=method, body=body, uncached=True)
        except urllib.error.HTTPError as e:
            if e.code not in (401, 403):
                raise
    raise RuntimeError(
        "도서관 서버가 새로 받은 로그인으로도 이 요청을 거절했어(권한이 없는 요청이거나 학교 쪽의 일시적인 문제). "
        "잠시 뒤 다시 해 보고, 계속되면 `snu auth login --mobile` 후 `snu auth save`로 다시 로그인해 줘."
    )


def auth_status() -> dict[str, Any]:
    has_state = paths.browser_state_file().exists()
    etl_tok, etl_src = get_configured_etl_token()
    saved_etl = paths.read_private_json(paths.etl_auth_file()) or {}

    primo_ok = False
    primo_name: str | None = None
    primo_group: str | None = None
    primo_err = ""
    browser_busy = False
    try:
        res = authed_primo_call("myaccount/counters?lang=ko_KR")
        status_ok = isinstance(res, dict) and (
            str(res.get("status") or "").lower() == "ok" or res.get("reply-code") == "0000"
        )
        if not status_ok:
            raise AuthRequiredError("도서관 계정 응답 검증에 실패했어. 다시 로그인해 줘.")
        cached = paths.read_private_json(paths.auth_file()) or {}
        payload = decode_jwt_payload(cached.get("jwt", ""))
        primo_ok = True
        primo_name = payload.get("userName")
        primo_group = payload.get("userGroup")
    except Exception as e:
        primo_err = str(e)
        browser_busy = isinstance(e, BrowserUnavailableError)

    etl_ok = False
    etl_name: str | None = saved_etl.get("user_name") if etl_src == "file" else None
    effective_etl_src = etl_src
    if etl_tok:
        verified_etl = verify_etl_token(etl_tok)
        if verified_etl is not None:
            etl_ok = True
            etl_name = str(verified_etl.get("name") or etl_name or "")
    elif has_state:
        verified_cookie_etl = verify_etl_cookie_opener(
            build_cookie_opener_from_state(require_https=True)
        )
        if verified_cookie_etl is not None:
            etl_ok = True
            effective_etl_src = "sso_cookie"
            etl_name = str(verified_cookie_etl.get("name") or "")

    overall_ok = primo_ok or etl_ok
    out: dict[str, Any] = {
        "ok": overall_ok,
        "authenticated": overall_ok,
        "primo_authenticated": primo_ok,
        "etl_authenticated": etl_ok,
        "user_name": primo_name if primo_ok else etl_name,
        "user_group": primo_group,
        "browser_state_saved": has_state,
        "data_dir": str(paths.get_data_dir()),
        "etl_token_configured": bool(etl_tok),
        "etl_token_source": effective_etl_src,
        "etl_user_name": etl_name,
    }
    if not overall_ok:
        if browser_busy:
            out["browser_unavailable"] = True
        clean_err = security.sanitize_error_text(primo_err) if primo_err else ""
        out["message"] = clean_err or "서울대 통합 로그인 또는 eTL 액세스 토큰 설정이 필요해."
    sanitized_out = security.deep_sanitize_output(out, redact_error_paths=True)
    assert isinstance(sanitized_out, dict)
    return sanitized_out


class StrictHostCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """RFC 6265 cookie policy isolating host-only cookies and blocking plaintext HTTP transmission."""

    def __init__(self) -> None:
        super().__init__(
            rfc2965=False,
            strict_ns_domain=http.cookiejar.DefaultCookiePolicy.DomainStrictNonDomain,
        )

    def return_ok(self, cookie: http.cookiejar.Cookie, request: urllib.request.Request) -> bool:
        if urllib.parse.urlparse(request.full_url).scheme.lower() != "https":
            return False
        return super().return_ok(cookie, request)

    def return_ok_domain(self, cookie: http.cookiejar.Cookie, request: urllib.request.Request) -> bool:
        req_host = (urllib.parse.urlparse(request.full_url).hostname or "").lower().rstrip(".")
        c_dom = (cookie.domain or "").lower().rstrip(".")
        if not req_host or not c_dom:
            return False
        if not cookie.domain_specified:
            return req_host == c_dom.lstrip(".")
        base_dom = c_dom.lstrip(".")
        return req_host == base_dom or req_host.endswith("." + base_dom)


def build_cookie_opener_from_state(
    state_file: Path | None = None,
    *,
    require_https: bool = False,
) -> urllib.request.OpenerDirector:
    sf = state_file if state_file is not None else paths.browser_state_file()
    cookies: list[Any] = []
    if sf.exists() and not paths._is_link_or_junction(sf):
        try:
            cookies = list(json.loads(sf.read_text(encoding="utf-8")).get("cookies") or [])
        except Exception:
            cookies = []
    return build_cookie_opener_from_cookies(cookies, require_https=require_https)


def build_cookie_opener_from_cookies(
    cookies: list[Any],
    *,
    require_https: bool = False,
) -> urllib.request.OpenerDirector:
    """Build a DNS-pinned opener holding storage-state style cookie dicts (`domain`, `name`, `value`, ...)."""
    return security.build_safe_opener(
        urllib.request.HTTPCookieProcessor(_cookie_jar_from_cookies(cookies)), require_https=require_https
    )


def _cookie_jar_from_cookies(cookies: list[Any]) -> http.cookiejar.CookieJar:
    jar = http.cookiejar.CookieJar(policy=StrictHostCookiePolicy())
    for c in cookies or []:
        try:
            if not isinstance(c, dict):
                continue
            domain = str(c.get("domain") or "").strip()
            name = str(c.get("name") or "").strip()
            value = str(c.get("value") or "")
            if not domain or not name:
                continue
            is_wildcard = domain.startswith(".")
            exp = c.get("expires")
            expires = int(exp) if isinstance(exp, (int, float)) and exp > 0 else None
            jar.set_cookie(
                http.cookiejar.Cookie(
                    version=0,
                    name=name,
                    value=value,
                    port=None,
                    port_specified=False,
                    domain=domain.lower(),
                    domain_specified=is_wildcard,
                    domain_initial_dot=is_wildcard,
                    path=c.get("path") or "/",
                    path_specified=True,
                    secure=bool(c.get("secure")),
                    expires=expires,
                    discard=expires is None,
                    comment=None,
                    comment_url=None,
                    rest={
                        **({"HttpOnly": None} if c.get("httpOnly") else {}),
                        **({"SameSite": str(c.get("sameSite"))} if c.get("sameSite") else {}),
                    },
                    rfc2109=False,
                )
            )
        except Exception:
            continue
    return jar


def parse_canvas_json(raw_text: str) -> Any:
    """Parse non-empty Canvas LMS JSON while stripping `while(1);` / `for(;;);` CSRF hijack prefixes."""
    txt = (raw_text or "").lstrip("\ufeff \t\r\n")
    txt = re.sub(r"^(?:while\s*\(\s*1\s*\)\s*;|for\s*\(\s*;\s*;\s*\)\s*;)\s*", "", txt).strip()
    if not txt:
        raise ValueError("eTL(Canvas) 서버가 빈 JSON 본문을 반환했어.")
    return json.loads(txt)


def _is_exact_myetl_self_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit((url or "").strip())
    return (
        parsed.scheme.lower() == "https"
        and (parsed.hostname or "").lower() == "myetl.snu.ac.kr"
        and parsed.port in (None, 443)
        and parsed.path == "/api/v1/users/self"
        and not parsed.query
        and not parsed.fragment
    )


def get_configured_etl_token() -> tuple[str | None, str]:
    """Return `(token, source)` from `SNU_ETL_TOKEN` env var or `etl_auth.json` (`'env'|'file'|'none'`)."""
    env_tok = os.environ.get("SNU_ETL_TOKEN", "").strip()
    if env_tok:
        if any(ch in env_tok for ch in ("\r", "\n", "\x00", " ")):
            raise security.InputValidationError("`SNU_ETL_TOKEN` 환경변수에 공백이나 줄바꿈이 포함되어 있어.")
        return env_tok, "env"
    saved = paths.read_private_json(paths.etl_auth_file())
    if saved and isinstance(saved.get("token"), str):
        tok = saved["token"].strip()
        if tok and not any(ch in tok for ch in ("\r", "\n", "\x00", " ")):
            return tok, "file"
    return None, "none"


def verify_etl_token(token: str | None) -> dict[str, Any] | None:
    """Validate a Canvas access token live against `https://myetl.snu.ac.kr/api/v1/users/self`."""
    if not token or not isinstance(token, str):
        return None
    clean = token.strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\x00", " ")):
        return None
    req = urllib.request.Request(
        f"{MYETL_HOST}/api/v1/users/self",
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
            "Accept": "application/json",
            "Authorization": f"Bearer {clean}",
        },
    )
    try:
        with _SAFE_OPENER.open(req, timeout=15) as resp:
            if not _is_exact_myetl_self_url(resp.geturl()):
                return None
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "html" in ctype:
                return None
            data = parse_canvas_json(resp.read(1_000_000).decode("utf-8", "replace"))
    except Exception:
        return None
    if isinstance(data, dict) and data.get("id") and data.get("name"):
        return data
    return None


def set_etl_token(token: str) -> dict[str, Any]:
    """Validate a personal Canvas access token live BEFORE persisting to `0600` `etl_auth.json`."""
    clean = (token or "").strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\x00", " ")):
        raise security.InputValidationError("유효한 eTL(Canvas) 액세스 토큰 문자열을 입력해 줘.")
    profile = verify_etl_token(clean)
    if profile is None:
        raise AuthRequiredError(
            "eTL(Canvas) 액세스 토큰 검증에 실패했어. "
            "`myetl.snu.ac.kr -> 계정 -> 설정 -> 새 액세스 토큰`에서 발급한 유효한 토큰인지 확인해 줘."
        )
    paths.write_private_json(
        paths.etl_auth_file(),
        {
            "token": clean,
            "user_id": profile.get("id"),
            "user_name": profile.get("name"),
            "saved_at": int(time.time()),
        },
    )
    return {
        "ok": True,
        "authenticated": True,
        "user_id": profile.get("id"),
        "user_name": profile.get("name"),
        "data_dir": str(paths.get_data_dir()),
    }


def clear_etl_token() -> dict[str, Any]:
    ef = paths.etl_auth_file()
    existed = ef.exists()
    ef.unlink(missing_ok=True)
    return {"ok": True, "cleared": existed}


def verify_etl_cookie_opener(opener: urllib.request.OpenerDirector) -> dict[str, Any] | None:
    """Verify `myetl.snu.ac.kr` cookie session live against `/api/v1/users/self`."""
    req = urllib.request.Request(
        f"{MYETL_HOST}/api/v1/users/self",
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    try:
        with opener.open(req, timeout=15) as resp:
            if not _is_exact_myetl_self_url(resp.geturl()):
                return None
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "html" in ctype:
                return None
            data = parse_canvas_json(resp.read(1_000_000).decode("utf-8", "replace"))
    except Exception:
        return None
    if isinstance(data, dict) and data.get("id") and data.get("name"):
        return data
    return None


def _verify_and_persist_browser_etl_session(
    browser: Any,
    *,
    invalidate_primo_jwt: bool = True,
    preserve_primo_if_same_user: bool = False,
    why: list[str] | None = None,
) -> dict[str, Any] | None:
    """Save browser cookies to a private temp file, verify live on `myetl.snu.ac.kr`, then commit atomically.

    On None, `why` (if given) gets "browser" when the browser never handed its cookies over or the
    verified cookies could not be saved, and "rejected" when eTL refused them.
    """

    def fail(reason: str) -> None:
        if why is not None:
            why.append(reason)
    data_dir = paths.get_data_dir()
    fd, tmp_name = tempfile.mkstemp(dir=str(data_dir), prefix=".etl_state.", suffix=".json")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        if not paths.save_browser_state(browser, tmp_path):
            fail("browser")
            return None
        profile = verify_etl_cookie_opener(
            build_cookie_opener_from_state(tmp_path, require_https=True)
        )
        if profile is None:
            fail("rejected")
            return None
        effective_invalidate = invalidate_primo_jwt
        if preserve_primo_if_same_user:
            cached_primo = paths.read_private_json(paths.auth_file()) or {}
            primo_tok = cached_primo.get("jwt")
            primo_payload = (
                decode_jwt_payload(primo_tok)
                if isinstance(primo_tok, str) and is_jwt_valid(primo_tok, require_user=True)
                else {}
            )
            effective_invalidate = not _is_verified_same_snu_account(primo_payload, profile)
        if not paths.commit_etl_browser_state(tmp_path, invalidate_primo_jwt=effective_invalidate):
            fail("browser")
            return None
        return {"userName": profile.get("name"), "userId": profile.get("id")}
    finally:
        tmp_path.unlink(missing_ok=True)


def refresh_etl_session() -> dict[str, Any]:
    """Refresh `myetl.snu.ac.kr` Canvas session cookies using saved SNU SSO cookies in headless browser."""
    state_fp = paths.browser_state_file()
    if not state_fp.exists():
        raise AuthRequiredError(
            "서울대 eTL 인증 정보가 없어. "
            "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 로그인하거나 `snu auth etl-token`으로 액세스 토큰을 등록해 줘."
        )
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
        wait_fn = getattr(browser, "wait", time.sleep)
        try:
            if not browser.load_state(state_fp):
                raise AuthRequiredError(
                    "저장된 서울대 브라우저 쿠키 세션을 복원하지 못했어. "
                    "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인하거나 `snu auth etl-token`을 써 줘."
                )
            browser.open_url(f"{MYETL_HOST}/", wait_sec=3.0)
            nsso_ticks = 0
            # only the latest look counts: a page that later lands on a login screen is a lost login
            browser_failed = False
            for _ in range(12):
                browser_failed = False
                cur_url = browser.get_url()
                parsed_cur = urllib.parse.urlparse(cur_url)
                cur_host = (parsed_cur.hostname or "").lower()
                if cur_host == "etl.snu.ac.kr" and "/login" in (parsed_cur.path or ""):
                    raise AuthRequiredError(
                        "서울대 통합 로그인(SSO) 세션이 없거나 만료됐어. "
                        "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 로그인하거나 "
                        "`snu auth etl-token`으로 eTL 개인 액세스 토큰을 등록해 줘."
                    )
                if cur_host == "nsso.snu.ac.kr" or cur_host.endswith(".nsso.snu.ac.kr"):
                    nsso_ticks += 1
                    if _is_interactive_nsso_login_page(browser, cur_url, nsso_ticks=nsso_ticks):
                        raise AuthRequiredError(
                            "서울대 통합 로그인(SSO) 세션이 없거나 만료됐어. "
                            "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 로그인하거나 "
                            "`snu auth etl-token`으로 eTL 개인 액세스 토큰을 등록해 줘."
                        )
                    wait_fn(1.2)
                    continue
                nsso_ticks = 0
                if (
                    parsed_cur.scheme.lower() == "https"
                    and cur_host == "myetl.snu.ac.kr"
                    and not (parsed_cur.path or "").startswith("/login")
                ):
                    why: list[str] = []
                    verified = _verify_and_persist_browser_etl_session(
                        browser,
                        invalidate_primo_jwt=True,
                        preserve_primo_if_same_user=True,
                        why=why,
                    )
                    if verified is not None:
                        return verified
                    browser_failed = why == ["browser"]
                wait_fn(1.2)

            if browser_failed:
                # eTL accepted the login, but the browser never handed over or saved its cookies
                raise BrowserUnavailableError(browser_unavailable_message())
            raise AuthRequiredError(
                "서울대 eTL 세션을 자동 갱신하지 못했어. "
                "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 로그인하거나 `snu auth etl-token`을 써 줘."
            )
        finally:
            browser.close()


def auth_login(
    *,
    target_url: str = "",
    user_id: str = "",
    minutes: int = 15,
    wait_for_completion: bool = True,
) -> dict[str, Any]:
    dest_url = _validate_trusted_auth_url(target_url) if target_url else PRIMO_ACCOUNT_URL
    keep_open = not wait_for_completion
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=False, keep_alive=keep_open, tab_role="login")
        try:
            return browser.interactive_login(
                dest_url,
                user_id=user_id,
                minutes=max(1, min(int(minutes), 30)),
                wait_for_completion=(browser.name == "local-cdp" and wait_for_completion),
                verify_token_fn=verify_candidate_user_jwt,
                verify_browser_fn=_verify_and_persist_browser_etl_session,
            )
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# Mobile-approval login (Pass-Ni Smart Login): the tool starts it, the student approves on the phone
# ---------------------------------------------------------------------------

# mySNU's SSO entry goes straight to the SSO login page when logged out (the library entry stops at
# its own login screen first).
MOBILE_LOGIN_ENTRY_URL = "https://my.snu.ac.kr/SSOService.do"
_MOBILE_LOGIN_HOST = "nsso.snu.ac.kr"
_MOBILE_LOGIN_PATH = "/sso/usr/snu/mfa/login/view"
MOBILE_PUSH_SEC = 180  # the page's own countdown (3 minutes)
MOBILE_REGISTER_HELP = (
    "모바일 인증을 처음 쓰려면 휴대폰에 Pass-Ni Smart Login 앱을 설치하고, 서울대 통합 로그인 화면의 "
    "'모바일 인증 신규 등록'에서 본인 인증 후 한 번 등록해야 해 (학생이 직접)."
)

# Runs on the SSO login page: types the id and presses the page's own "모바일 인증 요청". The page
# reports errors with alert(), which would block a headless browser, so alerts are kept in
# window.__snuAlerts for the caller (and for the approval wait) instead.
_PUSH_START_JS = """(function(id){
  window.__snuAlerts = [];
  window.alert = function(m){ window.__snuAlerts.push(String(m)); };
  var f = document.getElementById('push_login_id');
  if (!f || typeof idTokenCreateApp !== 'function') { return JSON.stringify({state: 'no_form'}); }
  f.value = id;
  var err = '';
  try { idTokenCreateApp(); } catch (e) { err = String(e).slice(0, 200); }
  var n = document.getElementById('crtfc_no');
  return JSON.stringify({state: 'sent', number: n ? (n.textContent || '').trim() : '', alerts: window.__snuAlerts, error: err});
})(%s)"""
_ALERTS_JS = "JSON.stringify(window.__snuAlerts || [])"


def _mobile_state_file() -> Path:
    return paths.get_data_dir() / "mobile_login.json"


def _valid_login_id(login_id: Any) -> str:
    uid = str(login_id or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,40}", uid):
        raise security.InputValidationError("서울대 통합 아이디 형식이 이상해 (영문·숫자·._- 2~40자).")
    return uid


def _json_value(raw: Any) -> Any:
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return None
    return raw


def _on_mobile_login_page(url: str) -> bool:
    p = urllib.parse.urlparse(url or "")
    return p.scheme == "https" and (p.hostname or "").lower() == _MOBILE_LOGIN_HOST and p.path == _MOBILE_LOGIN_PATH


def auth_mobile_login(login_id: str = "", *, wait_fn: Any = None) -> dict[str, Any]:
    """Ask SNU SSO to push a login approval to the student's Smart Login app (no password).

    Returns the number the student picks in the app. The page stays open in the login browser and
    finishes the login itself once approved; `auth_save` then waits for that and stores the session.
    The id is remembered in the private data directory, so later calls may leave it out.
    """
    with paths.browser_operation_lock():
        state = paths.read_private_json(_mobile_state_file()) or {}
        remembered = str(state.get("login_id") or "")
        uid = str(login_id or "").strip() or remembered
        if not uid:
            raise security.InputValidationError("서울대 통합 아이디를 줘 (학생에게 직접 물어봐야 해). 한 번 주면 기억해.")
        uid = _valid_login_id(uid)
        # Any earlier request is over once a new one starts, whatever its outcome.
        paths.write_private_json(_mobile_state_file(), {"login_id": remembered})
        browser = get_browser_adapter(headless=True, keep_alive=True, tab_role="login")
        try:
            if hasattr(browser, "stop_interactive_view"):
                browser.stop_interactive_view()
            wait = wait_fn or getattr(browser, "wait", time.sleep)
            browser.open_url(MOBILE_LOGIN_ENTRY_URL, wait_sec=3.0)
            for _ in range(15):
                cur = browser.get_url() or ""
                host = (urllib.parse.urlparse(cur).hostname or "").lower()
                if _on_mobile_login_page(cur):
                    break
                if host == "my.snu.ac.kr" and urllib.parse.urlparse(cur).path.startswith("/p/"):
                    # SSO doesn't tell us which id is signed in, so only the id that signed in here
                    # last time counts as "this student".
                    if remembered and uid.lower() == remembered.lower():
                        return {
                            "ok": True,
                            "status": "already_logged_in",
                            "message": "이미 서울대 통합 로그인이 돼 있어. \ue000auth_save\ue001\ue002(snu auth save)\ue003로 저장만 하면 돼.",
                        }
                    return {
                        "ok": False,
                        "status": "logged_in_unknown_account",
                        "message": (
                            "로그인 브라우저에 이미 서울대 통합 로그인이 있는데, 어느 계정인지 확인할 수 없어 "
                            f"({'지난번에 쓴 아이디와 달라' if remembered else '이 도구로 로그인한 기록이 없어'}). "
                            "그 로그인이 이 학생 것이면 \ue000auth_save\ue001\ue002(snu auth save)\ue003로 저장하고, 다른 계정이면 "
                            "마이스누에서 로그아웃한 뒤 다시 요청해 줘."
                        ),
                    }
                wait(1.0)
            else:
                raise RuntimeError("서울대 통합 로그인 화면이 열리지 않았어. 잠시 뒤에 다시 해 줘.")
            res = _json_value(browser.eval_js(_PUSH_START_JS % json.dumps(uid), mutating=True)) or {}
            if not isinstance(res, dict) or res.get("state") != "sent":
                raise RuntimeError("서울대 통합 로그인 화면의 모바일 인증 칸을 찾지 못했어. 화면 구조가 바뀌었을 수 있어.")
            number = str(res.get("number") or "").strip()
            alerts = [str(a) for a in (res.get("alerts") or [])]
            if alerts or res.get("error") or not re.fullmatch(r"\d{1,4}", number):
                return {
                    "ok": False,
                    "status": "rejected",
                    "message": alerts[-1] if alerts else (res.get("error") or "모바일 인증 요청이 거절됐어."),
                    "help": MOBILE_REGISTER_HELP,
                }
            started = int(time.time())
            paths.write_private_json(
                _mobile_state_file(), {"login_id": uid, "started_at": started, "pending_until": started + MOBILE_PUSH_SEC}
            )
        finally:
            browser.close()
    return {
        "ok": True,
        "status": "waiting_for_phone",
        "number": number,
        "expires_in_sec": MOBILE_PUSH_SEC,
        "message": (
            f"학생 휴대폰의 Pass-Ni Smart Login 앱에 승인 요청을 보냈어. 앱에서 번호 {number}을(를) 고르고 "
            "승인해 달라고 해 (3분 안에). 그다음 \ue000auth_save\ue001\ue002(snu auth save)\ue003를 부르면 승인을 기다렸다가 로그인을 저장해."
        ),
    }


def _wait_mobile_approval(browser: Any, *, until: float, sleep_fn: Any = None) -> None:
    """Wait while the login page is still waiting for the phone; raise if it expired or failed."""
    sleep = sleep_fn or getattr(browser, "wait", time.sleep)
    while True:
        cur = browser.get_url() or ""
        host = (urllib.parse.urlparse(cur).hostname or "").lower()
        if _on_mobile_login_page(cur):
            alerts = _json_value(browser.eval_js(_ALERTS_JS))
            if isinstance(alerts, list) and alerts:
                raise AuthRequiredError(
                    f"모바일 인증이 끝나지 않았어: {str(alerts[-1])[:200]} `snu auth login --mobile`로 다시 요청해 줘."
                )
        elif not (host == _MOBILE_LOGIN_HOST or host.endswith("." + _MOBILE_LOGIN_HOST)):
            sleep(2.0)  # let the landing page finish its own redirects
            return
        if time.time() > until:
            raise AuthRequiredError(
                "3분 안에 휴대폰 승인이 확인되지 않았어. `snu auth login --mobile`로 새 번호를 받아 다시 해 줘."
            )
        sleep(2.0)


def auth_save() -> dict[str, Any]:
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=True, tab_role="login")
        try:
            if hasattr(browser, "stop_interactive_view"):
                browser.stop_interactive_view()
            mobile = paths.read_private_json(_mobile_state_file()) or {}
            pending_until = int(mobile.get("pending_until") or 0)
            if pending_until and time.time() <= pending_until:
                try:
                    # the page's own countdown is 3 minutes; a few seconds more covers its final check
                    _wait_mobile_approval(browser, until=pending_until + 10)
                except AuthRequiredError:
                    paths.write_private_json(_mobile_state_file(), {"login_id": mobile.get("login_id") or ""})
                    raise
            if pending_until:
                paths.write_private_json(_mobile_state_file(), {"login_id": mobile.get("login_id") or ""})
            token = _extract_jwt_from_adapter(browser)
            verified = verify_candidate_user_jwt(token) if token else None
            if verified is not None and token is not None:
                saved_state = paths.commit_primo_session_pair(
                    browser, token, close_tab_fn=browser.close_role_tab_and_maybe_browser
                )
                if not saved_state:
                    raise AuthRequiredError(
                        "열려 있는 브라우저에서 로그인 쿠키를 저장하지 못했어. 로그인을 완료한 뒤 다시 시도해 줘."
                    )
            else:
                etl_verified = _verify_and_persist_browser_etl_session(browser)
                if etl_verified is not None:
                    browser.close_role_tab_and_maybe_browser()
                    try:
                        p_tok = refresh_user_jwt()
                        p_ver = decode_jwt_payload(p_tok)
                        u_name = p_ver.get("userName") or etl_verified.get("userName")
                    except Exception:
                        paths.auth_file().unlink(missing_ok=True)
                        u_name = etl_verified.get("userName")
                    res_etl = security.deep_sanitize_output(
                        {
                            "ok": True,
                            "authenticated": True,
                            "user_name": u_name,
                            "browser_state_saved": True,
                            "data_dir": str(paths.get_data_dir()),
                        },
                        redact_error_paths=True,
                    )
                    assert isinstance(res_etl, dict)
                    return res_etl
                data_dir = paths.get_data_dir()
                fd, tmp_name = tempfile.mkstemp(dir=str(data_dir), prefix=".cand_state.", suffix=".json")
                os.close(fd)
                tmp_path = Path(tmp_name)
                try:
                    has_cand = paths.save_browser_state(browser, tmp_path)
                    browser.close_role_tab_and_maybe_browser()
                    if not has_cand:
                        raise AuthRequiredError(
                            "열려 있는 브라우저에서 로그인 쿠키를 읽지 못했어. 로그인을 완료한 뒤 다시 시도해 줘."
                        )
                    token = refresh_user_jwt(state_file=tmp_path)
                    verified = decode_jwt_payload(token)
                    saved_state = paths.browser_state_file().exists()
                finally:
                    tmp_path.unlink(missing_ok=True)
            res_ok = security.deep_sanitize_output(
                {
                    "ok": True,
                    "authenticated": True,
                    "user_name": (verified or {}).get("userName"),
                    "browser_state_saved": saved_state,
                    "data_dir": str(paths.get_data_dir()),
                },
                redact_error_paths=True,
            )
            assert isinstance(res_ok, dict)
            return res_ok
        finally:
            browser.close()
