"""
Universal SNU Authentication Service (`snu_core.auth`).

Hardened in Round 2:
- Uses DNS-pinned `security.build_safe_opener()` to prevent DNS-rebinding TOCTOU and strip
  credentials across cross-origin redirects.
- Enforces `https://` scheme and trusted SNU/Primo domains on all login URLs.
- Validates candidate user JWTs against Primo's live `myaccount/counters` endpoint BEFORE
  overwriting `auth.json` (preserving any previous valid session on verification failure).
- Serializes multi-step browser auth workflows via `paths.browser_operation_lock()` and
  uses isolated `ephemeral` / `login` tab roles.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import paths, security
from .adapters.browser import get_browser_adapter

PRIMO_HOST = "https://snu-primo.hosted.exlibrisgroup.com"
PRIMO_REST = f"{PRIMO_HOST}/primo_library/libweb/webservices/rest"
PRIMO_ACCOUNT_URL = (
    f"{PRIMO_HOST}/primo-explore/account?vid=82SNU&section=overview&lang=ko_KR"
)
TRUSTED_AUTH_HOSTS = (
    "snu.ac.kr",
    ".snu.ac.kr",
    "snu-primo.hosted.exlibrisgroup.com",
)

_SAFE_OPENER = security.build_safe_opener()


class AuthRequiredError(RuntimeError):
    """Raised when interactive SNU SSO login is required."""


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
) -> Any:
    security.validate_external_url(url)
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Accept": "application/json, text/plain, */*",
        "Referer": f"{PRIMO_HOST}/primo-explore/search?vid=82SNU&lang=ko_KR",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data_bytes = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json;charset=UTF-8"
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    with _SAFE_OPENER.open(req, timeout=timeout) as resp:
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
        res = http_json(f"{PRIMO_REST}/v1/myaccount/counters?lang=ko_KR", token=token)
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


def refresh_user_jwt() -> str:
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
        try:
            browser.load_state(paths.browser_state_file())
            browser.open_url(PRIMO_ACCOUNT_URL, wait_sec=3.0)

            clicked_sso = False
            for _ in range(12):
                cur_url = browser.get_url()
                if "lib.snu.ac.kr/login" in cur_url and not clicked_sso:
                    clicked_sso = True
                    browser.eval_js(
                        '(() => { const a = document.querySelector("a[href*=\\"spLogin.php\\"]"); if (a) { a.click(); return true; } return false; })()',
                        mutating=True,
                    )
                    time.sleep(2.5)
                    continue

                if "nsso.snu.ac.kr" in cur_url or ("lib.snu.ac.kr/login" in cur_url and clicked_sso):
                    raise AuthRequiredError(
                        "서울대 통합 로그인 세션이 없거나 만료됐어. "
                        "`snu auth login` 명령(또는 `auth_login` 도구)으로 브라우저 로그인을 진행해 줘."
                    )

                token = _extract_jwt_from_adapter(browser)
                if token and verify_candidate_user_jwt(token) is not None:
                    browser.save_state(paths.browser_state_file())
                    paths.write_private_json(
                        paths.auth_file(), {"jwt": token, "saved_at": int(time.time())}
                    )
                    return token
                time.sleep(1.2)

            raise AuthRequiredError(
                "서울대 로그인 세션을 자동 갱신하지 못했어. `snu auth login`으로 다시 로그인해 줘."
            )
        finally:
            browser.close()


def get_user_jwt(force_refresh: bool = False) -> str:
    if not force_refresh:
        cached = paths.read_private_json(paths.auth_file())
        if cached and is_jwt_valid(cached.get("jwt"), require_user=True):
            return cached["jwt"]
    return refresh_user_jwt()


def authed_primo_call(
    path_and_query: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    token = get_user_jwt(force_refresh=False)
    url = f"{PRIMO_REST}/v1/{path_and_query.lstrip('/')}"
    try:
        return http_json(url, token=token, method=method, body=body)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            token = get_user_jwt(force_refresh=True)
            return http_json(url, token=token, method=method, body=body)
        raise


def auth_status() -> dict[str, Any]:
    has_state = paths.browser_state_file().exists()
    try:
        res = authed_primo_call("myaccount/counters?lang=ko_KR")
        status_ok = isinstance(res, dict) and (
            str(res.get("status") or "").lower() == "ok" or res.get("reply-code") == "0000"
        )
        if not status_ok:
            raise AuthRequiredError("도서관 계정 응답 검증에 실패했어. 다시 로그인해 줘.")
        cached = paths.read_private_json(paths.auth_file()) or {}
        payload = decode_jwt_payload(cached.get("jwt", ""))
        return {
            "ok": True,
            "authenticated": True,
            "user_name": payload.get("userName"),
            "user_group": payload.get("userGroup"),
            "browser_state_saved": has_state,
            "data_dir": str(paths.get_data_dir()),
        }
    except AuthRequiredError as e:
        return {
            "ok": False,
            "authenticated": False,
            "browser_state_saved": has_state,
            "data_dir": str(paths.get_data_dir()),
            "message": str(e),
        }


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
            )
        finally:
            browser.close()


def auth_save() -> dict[str, Any]:
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=True, tab_role="login")
        try:
            if hasattr(browser, "stop_interactive_view"):
                browser.stop_interactive_view()
            token = _extract_jwt_from_adapter(browser)
            verified = verify_candidate_user_jwt(token) if token else None
            if verified is not None and token is not None:
                saved_state = browser.save_state(paths.browser_state_file())
                paths.write_private_json(
                    paths.auth_file(), {"jwt": token, "saved_at": int(time.time())}
                )
                browser.close_role_tab_and_maybe_browser()
            else:
                # Save cookies from login browser first, then verify via refresh_user_jwt
                saved_state = browser.save_state(paths.browser_state_file())
                browser.close_role_tab_and_maybe_browser()
                token = refresh_user_jwt()
                verified = decode_jwt_payload(token)
                saved_state = saved_state or paths.browser_state_file().exists()
            return {
                "ok": True,
                "authenticated": True,
                "user_name": (verified or {}).get("userName"),
                "browser_state_saved": saved_state,
                "data_dir": str(paths.get_data_dir()),
            }
        finally:
            browser.close()
