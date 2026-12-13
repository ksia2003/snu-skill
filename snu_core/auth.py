"""
Universal SNU Authentication Service (`snu_core.auth`).

Works seamlessly on:
- Local desktop/laptop (macOS, Windows, Linux): opens the user's installed Chrome/Edge
  window for SNU 2FA login, detects completion automatically, and saves session state
  to the OS-private user data directory outside the Git repository.
- Headless remote server: uses the pluggable server browser adapter and remote login view.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.request
from typing import Any

from . import paths
from .adapters.browser import get_browser_adapter

PRIMO_HOST = "https://snu-primo.hosted.exlibrisgroup.com"
PRIMO_REST = f"{PRIMO_HOST}/primo_library/libweb/webservices/rest"
PRIMO_ACCOUNT_URL = (
    f"{PRIMO_HOST}/primo-explore/account?vid=82SNU&section=overview&lang=ko_KR"
)


class AuthRequiredError(RuntimeError):
    """Raised when interactive SNU SSO login is required."""


def decode_jwt_payload(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        b64 = parts[1].replace("-", "+").replace("_", "/")
        b64 += "=" * ((4 - len(b64) % 4) % 4)
        return json.loads(base64.b64decode(b64).decode("utf-8"))
    except Exception:
        return {}


def is_jwt_valid(token: str | None, require_user: bool = False, skew: int = 120) -> bool:
    if not token or not isinstance(token, str):
        return False
    payload = decode_jwt_payload(token)
    exp = payload.get("exp")
    if not exp or int(exp) <= int(time.time()) + skew:
        return False
    if require_user:
        user = payload.get("user") or ""
        user_name = payload.get("userName") or ""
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
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", "replace").strip()
        if text.startswith('"') and text.endswith('"') and text.count(".") == 2:
            return text.strip('"')
        return json.loads(text) if text else {}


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
    browser = get_browser_adapter(headless=True)
    try:
        browser.load_state(paths.browser_state_file())
        browser.open_url(PRIMO_ACCOUNT_URL, wait_sec=3.0)

        clicked_sso = False
        for _ in range(12):
            cur_url = browser.get_url()
            if "lib.snu.ac.kr/login" in cur_url and not clicked_sso:
                clicked_sso = True
                browser.eval_js(
                    '(() => { const a = document.querySelector("a[href*=\\"spLogin.php\\"]"); if (a) { a.click(); return true; } return false; })()'
                )
                time.sleep(2.5)
                continue

            if "nsso.snu.ac.kr" in cur_url or ("lib.snu.ac.kr/login" in cur_url and clicked_sso):
                raise AuthRequiredError(
                    "서울대 통합 로그인 세션이 없거나 만료됐어. "
                    "`snu auth login` 명령(또는 `auth_login` 도구)으로 브라우저 로그인을 진행해 줘."
                )

            token = _extract_jwt_from_adapter(browser)
            if is_jwt_valid(token, require_user=True):
                assert token is not None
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
        authed_primo_call("myaccount/loans?bulk=1&lang=ko_KR&offset=1&type=active")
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
    browser = get_browser_adapter(headless=False)
    try:
        return browser.interactive_login(
            target_url or PRIMO_ACCOUNT_URL,
            user_id=user_id,
            minutes=minutes,
            wait_for_completion=(browser.name == "local-cdp" and wait_for_completion),
        )
    finally:
        browser.close()


def auth_save() -> dict[str, Any]:
    browser = get_browser_adapter(headless=True)
    try:
        if hasattr(browser, "stop_interactive_view"):
            browser.stop_interactive_view()
        saved_state = browser.save_state(paths.browser_state_file())
        token = _extract_jwt_from_adapter(browser)
        if not is_jwt_valid(token, require_user=True):
            token = refresh_user_jwt()
            saved_state = paths.browser_state_file().exists()
        else:
            assert token is not None
            paths.write_private_json(
                paths.auth_file(), {"jwt": token, "saved_at": int(time.time())}
            )
        payload = decode_jwt_payload(token)
        return {
            "ok": True,
            "authenticated": True,
            "user_name": payload.get("userName"),
            "browser_state_saved": saved_state,
            "data_dir": str(paths.get_data_dir()),
        }
    finally:
        browser.close()
