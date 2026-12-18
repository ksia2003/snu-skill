"""
Security, DNS-pinned SSRF protection, Windows-safe path sandboxing, and JSON Schema validation.

Hardened in Round 2:
- Eliminates DNS-rebinding TOCTOU by pinning `http.client` TCP socket connections directly
  to the validated IP address while preserving TLS `server_hostname` SNI & certificate verification.
- Rejects URL userinfo (`user:pass@host`), non-standard ports (only 80/443 allowed), and all
  non-global IP ranges (`not addr.is_global`).
- Validates remote PDF targets and `/files/...` paths purely on string syntax BEFORE touching
  the OS filesystem (prevents Windows UNC/SMB `\\\\attacker\\share`, DOS device names, or ADS probes).
"""

from __future__ import annotations

import contextvars
import http.client
import ipaddress
import math
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import paths

_SAFE_BASENAME_PDF_RE = re.compile(r"^[A-Za-z0-9가-힣._()\-\s]{1,180}\.pdf$", re.I)
_SAFE_RECORD_ID_RE = re.compile(r"^[A-Za-z0-9_./\-]{3,180}$")
_SAFE_ETL_FILE_REF_RE = re.compile(r"^etl:[0-9]{1,20}$", re.I)
_SAFE_MEDIA_REL_RE = re.compile(
    r"^(?:views/[A-Za-z0-9가-힣._()\-/\s]{1,220}\.png"
    r"|downloads/[A-Za-z0-9가-힣._()\-/\s]{1,220}\."
    r"(?:pdf|png|jpg|jpeg|pptx|ppt|docx|doc|xlsx|xls|csv|txt|md|hwp|hwpx|ipynb|py|zip))$",
    re.I,
)
_WINDOWS_BAD_PATH_RE = re.compile(r"(^[/\\]{2}|^[A-Za-z]:|[\x00-\x1f]|:(?!//))")
_WINDOWS_RESERVED_STEMS = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "CLOCK$",
    *{f"COM{i}" for i in range(0, 10)},
    *{f"LPT{i}" for i in range(0, 10)},
    "COM\u00b9",
    "COM\u00b2",
    "COM\u00b3",
    "LPT\u00b9",
    "LPT\u00b2",
    "LPT\u00b3",
}
_SENSITIVE_REDIRECT_HEADERS = {
    "authorization",
    "cookie",
    "x-csrf-token",
    "x-xsrf-token",
    "referer",
    "origin",
    "proxy-authorization",
}


class InputValidationError(ValueError):
    """Raised when tool input arguments violate the declared JSON Schema."""


class SecurityPolicyError(PermissionError):
    """Raised when a URL or file path violates security boundaries."""


class HostLookupError(SecurityPolicyError):
    """A name that could not be looked up (no network, DNS down). Still refused like any unchecked
    address, but it says nothing about the address being unsafe: login checks call it "unknown"."""


def _has_windows_reserved_segment(rel_or_name: str) -> bool:
    for seg in re.split(r"[/\\]", rel_or_name):
        stem = seg.split(".", 1)[0].rstrip(" .").upper()
        if stem in _WINDOWS_RESERVED_STEMS:
            return True
    return False


def _is_bad_local_win_or_unc_path(raw: str) -> bool:
    s = (raw or "").strip()
    if not s:
        return True
    if re.match(r"^[/\\]{2}", s) or any(ord(ch) < 32 for ch in s):
        return True
    if _has_windows_reserved_segment(s):
        return True
    tail = s[2:] if re.match(r"^[A-Za-z]:[/\\]", s) else s
    if ":" in tail:
        return True
    return False


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True
    if not addr.is_global:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_forbidden_ip(str(addr.ipv4_mapped))
    return False


def resolve_and_validate_public_host(host: str, port: int) -> list[str]:
    h = (host or "").strip().lower().rstrip(".")
    if not h or h in ("localhost", "localhost.localdomain") or h.endswith((".local", ".internal")):
        raise SecurityPolicyError("로컬 또는 내부망 호스트 주소는 접근할 수 없어.")

    try:
        ipaddress.ip_address(h)
        if _is_forbidden_ip(h):
            raise SecurityPolicyError("사설망·루프백·비공인 IP 주소는 접근할 수 없어.")
        return [h]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise HostLookupError(f"호스트 주소를 확인할 수 없어 ({h}): {e}") from e

    if not infos:
        raise SecurityPolicyError(f"호스트 주소를 해석할 수 없어: {h}")

    valid_ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if _is_forbidden_ip(ip_str):
            raise SecurityPolicyError(f"비공인/내부망 IP({ip_str})로 연결되는 주소는 차단돼.")
        if ip_str not in valid_ips:
            valid_ips.append(ip_str)
    return valid_ips


def validate_external_url(url: str) -> str:
    """Validate public HTTP(S) URL syntax, port (80/443), no userinfo, and public DNS resolution."""
    raw = (url or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise SecurityPolicyError("유효하지 않은 주소 형식이야.")
    parsed = urllib.parse.urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SecurityPolicyError("외부 주소는 http:// 또는 https:// 형식만 허용돼.")
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise SecurityPolicyError("인증 정보가 포함된 URL(user@host)은 허용되지 않아.")
    try:
        port = parsed.port
    except ValueError as e:
        raise SecurityPolicyError("유효하지 않은 포트 번호야.") from e
    if port is not None and port not in (80, 443):
        raise SecurityPolicyError("외부 주소는 표준 웹 포트(80, 443)만 허용돼.")

    host = parsed.hostname or ""
    resolve_and_validate_public_host(host, port or (443 if scheme == "https" else 80))
    return raw


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects directly to DNS-validated public IP(s) to eliminate DNS-rebinding TOCTOU."""

    def connect(self) -> None:
        ips = resolve_and_validate_public_host(self.host, self.port)
        last_err: Exception | None = None
        for ip in ips:
            try:
                self.sock = socket.create_connection((ip, self.port), self.timeout, self.source_address)
                return
            except OSError as e:
                last_err = e
        raise last_err or OSError(f"연결 실패: {self.host}:{self.port}")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects TCP to DNS-validated public IP while wrapping TLS with original `self.host` SNI."""

    def connect(self) -> None:
        ips = resolve_and_validate_public_host(self.host, self.port)
        last_err: Exception | None = None
        raw_sock: socket.socket | None = None
        for ip in ips:
            try:
                raw_sock = socket.create_connection((ip, self.port), self.timeout, self.source_address)
                break
            except OSError as e:
                last_err = e
        if raw_sock is None:
            raise last_err or OSError(f"연결 실패: {self.host}:{self.port}")
        try:
            ctx = self._context  # type: ignore[attr-defined]
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def safe_same_origin_referer(source_url: str, target_url: str) -> str:
    """Return a query-stripped Referer ONLY when `source_url` and `target_url` share exact origin."""
    src = (source_url or "").strip()
    dst = (target_url or "").strip()
    if not src or not dst:
        return ""
    try:
        if _normalized_origin(src) != _normalized_origin(dst):
            return ""
        p = urllib.parse.urlsplit(src)
        if p.scheme.lower() not in ("http", "https") or not p.netloc:
            return ""
        clean_path = p.path or "/"
        return urllib.parse.urlunsplit((p.scheme.lower(), p.netloc, clean_path, "", ""))
    except Exception:
        return ""


class SafeHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, forbid_http: bool = False) -> None:
        super().__init__()
        self._forbid_http = forbid_http

    def http_open(self, req):
        if self._forbid_http:
            raise SecurityPolicyError("인증된 세션에서는 비보안 http:// 연결이 차단돼.")
        validate_external_url(req.full_url)
        return self.do_open(_PinnedHTTPConnection, req)


class SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self) -> None:
        super().__init__(context=ssl.create_default_context())

    def https_open(self, req):
        validate_external_url(req.full_url)
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


def _normalized_origin(url: str) -> tuple[str, str, int]:
    p = urllib.parse.urlparse(url)
    sch = p.scheme.lower()
    host = (p.hostname or "").lower().rstrip(".")
    port = p.port or (443 if sch == "https" else 80)
    return (sch, host, port)


def _req_has_header_ci(req: urllib.request.Request, lower_names: set[str]) -> bool:
    for hdr_dict in (req.headers, req.unredirected_hdrs):
        for k in hdr_dict:
            if k.lower() in lower_names:
                return True
    return False


MAX_REDIRECT_BODY_BYTES = 65536  # 64 KiB cap on 30x intermediate redirect response bodies


class _BoundedRedirectStream:
    """Wraps a 30x response stream so `HTTPRedirectHandler.http_error_302` never calls unbounded `fp.read()`."""

    def __init__(self, fp: Any, max_bytes: int = MAX_REDIRECT_BODY_BYTES) -> None:
        self._fp = fp
        self._max_bytes = max(1024, int(max_bytes))
        self._read_total = 0

    def read(self, amt: int | None = None) -> bytes:
        remaining = (self._max_bytes + 1) - self._read_total
        if remaining <= 0:
            self.close()
            raise RuntimeError("리디렉션 중간 응답 본문이 허용 상한(64 KiB)을 초과했어.")
        req_n = remaining if (amt is None or amt < 0 or amt > remaining) else amt
        chunk = self._fp.read(req_n)
        self._read_total += len(chunk)
        if self._read_total > self._max_bytes:
            self.close()
            raise RuntimeError("리디렉션 중간 응답 본문이 허용 상한(64 KiB)을 초과했어.")
        return chunk

    def close(self) -> None:
        close_fn = getattr(self._fp, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fp, name)


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every redirect target against SSRF/allowlists, caps 30x bodies, and strips cross-origin secrets."""

    def __init__(
        self,
        *,
        require_https: bool = False,
        allowed_hosts: set[str] | frozenset[str] | None = None,
        max_redirect_body_bytes: int = MAX_REDIRECT_BODY_BYTES,
    ) -> None:
        super().__init__()
        self._require_https = require_https
        self._allowed_hosts = (
            frozenset(h.strip().lower() for h in allowed_hosts if h and h.strip())
            if allowed_hosts is not None
            else None
        )
        self._max_redirect_body_bytes = max_redirect_body_bytes

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            abs_new = urllib.parse.urljoin(req.full_url, newurl)
            validate_external_url(abs_new)
            if self._allowed_hosts is not None:
                target_host = (urllib.parse.urlparse(abs_new).hostname or "").lower()
                if target_host not in self._allowed_hosts:
                    raise SecurityPolicyError("허용되지 않은 외부 도메인으로의 리디렉션을 차단했어.")
            old_orig = _normalized_origin(req.full_url)
            new_orig = _normalized_origin(abs_new)
            if old_orig[0] == "https" and new_orig[0] != "https":
                if self._require_https or _req_has_header_ci(
                    req, {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"}
                ):
                    raise SecurityPolicyError("인증 또는 세션 헤더가 포함된 요청은 비보안 http:// 주소로 리디렉션할 수 없어.")
            if self._require_https and new_orig[0] != "https":
                raise SecurityPolicyError("인증된 세션에서는 https:// 리디렉션만 허용돼.")
        except Exception:
            if fp is not None and hasattr(fp, "close"):
                try:
                    fp.close()
                except Exception:
                    pass
            raise

        # Python 3.10's base handler predates 308 support and raises HTTPError for it;
        # 308 keeps the method like 307, so let the base class treat it as 307 there.
        base_code = 307 if (code == 308 and sys.version_info < (3, 11)) else code
        new_req = super().redirect_request(req, fp, base_code, msg, headers, abs_new)
        if new_req is None:
            return None
        if old_orig != new_orig:
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for k in [hk for hk in hdr_dict if hk.lower() in _SENSITIVE_REDIRECT_HEADERS]:
                    hdr_dict.pop(k, None)
        return new_req

    def http_error_302(self, req, fp, code, msg, headers):
        bounded_fp = (
            _BoundedRedirectStream(fp, self._max_redirect_body_bytes)
            if (fp is not None and not isinstance(fp, _BoundedRedirectStream))
            else fp
        )
        return super().http_error_302(req, bounded_fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def build_safe_opener(
    *extra_handlers: urllib.request.BaseHandler,
    require_https: bool = False,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    max_redirect_body_bytes: int = MAX_REDIRECT_BODY_BYTES,
) -> urllib.request.OpenerDirector:
    """Build DNS-pinned opener with implicit OS/environment proxies disabled (prevents Bearer proxy leaks)."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        SafeHTTPHandler(forbid_http=require_https),
        SafeHTTPSHandler(),
        SafeRedirectHandler(
            require_https=require_https,
            allowed_hosts=allowed_hosts,
            max_redirect_body_bytes=max_redirect_body_bytes,
        ),
        *extra_handlers,
    )


def validate_safe_media_relpath_syntax(rel_path: str) -> str:
    """Validate `/files/...` relative path strictly as string BEFORE touching OS filesystem."""
    s = (rel_path or "").strip()
    if (
        not s
        or ".." in s
        or "//" in s
        or "\\" in s
        or ":" in s
        or s.startswith("/")
        or _has_windows_reserved_segment(s)
    ):
        raise SecurityPolicyError("허용되지 않는 미디어 경로 형식이야.")
    if not _SAFE_MEDIA_REL_RE.fullmatch(s):
        raise SecurityPolicyError("허용되지 않는 미디어 파일 경로야.")
    return s


def resolve_pdf_input_target(target: str, *, allow_arbitrary_local: bool = False) -> Path | None:
    """Resolve `target` to a local PDF Path if allowed, or return None if it is a record_id/URL.

    In remote mode (`allow_arbitrary_local=False`), arbitrary strings NEVER reach OS filesystem
    calls (`exists()`, `expanduser()`, `resolve()`), blocking Windows UNC/SMB/device probing.
    """
    t = (target or "").strip()
    if not t:
        raise InputValidationError("대상(target) 값이 비어 있어.")
    if t.startswith(("http://", "https://")):
        validate_external_url(t)
        return None
    if _SAFE_ETL_FILE_REF_RE.fullmatch(t):
        return None

    if not allow_arbitrary_local:
        # 1. Pure safe filename inside downloads_dir() (no slashes, backslashes, colons, .., or DOS device names)
        if (
            "/" not in t
            and "\\" not in t
            and ":" not in t
            and ".." not in t
            and not _has_windows_reserved_segment(t)
            and _SAFE_BASENAME_PDF_RE.fullmatch(t)
        ):
            dl_root = paths.downloads_dir()
            in_dl = dl_root / t
            if paths.is_safe_media_file(in_dl):
                return in_dl.resolve()
            raise SecurityPolicyError(f"다운로드 폴더에서 '{t}' 파일을 찾을 수 없어.")

        # 2. Otherwise must match strict Primo record_id syntax (no Windows UNC, drive letters, .., ~)
        if (
            ".." in t
            or "//" in t
            or "\\" in t
            or t.startswith(("/", "./", "../", "~"))
            or t.endswith("/")
            or _WINDOWS_BAD_PATH_RE.search(t)
            or _has_windows_reserved_segment(t)
            or t.lower().endswith((".json", ".pdf", ".txt", ".key", ".pem", ".env"))
            or not _SAFE_RECORD_ID_RE.fullmatch(t)
        ):
            raise SecurityPolicyError(
                "원격 도구에서는 임의의 로컬 파일 경로에 접근할 수 없어. "
                "도서관 자료 ID, 공개 URL, 또는 다운로드된 PDF 파일명만 지정해 줘."
            )
        return None

    # Local CLI mode (`allow_arbitrary_local=True`)
    if _is_bad_local_win_or_unc_path(t):
        raise SecurityPolicyError("네트워크 공유(UNC), 대체 데이터 스트림, 또는 예약 장치 경로는 지원하지 않아.")
    cand = Path(t).expanduser()
    if cand.exists():
        if paths._is_link_or_junction(cand):
            raise SecurityPolicyError("심볼릭 링크 PDF 파일은 직접 열람할 수 없어.")
        resolved = cand.resolve()
        if not resolved.is_file() or resolved.suffix.lower() != ".pdf":
            raise SecurityPolicyError("로컬 파일은 `.pdf` 파일만 열람할 수 있어.")
        data_root = paths.get_data_dir()
        dl_root = paths.downloads_dir()
        if resolved.is_relative_to(data_root) and not resolved.is_relative_to(dl_root):
            raise SecurityPolicyError("인증 보호 폴더의 파일은 열람할 수 없어.")
        return resolved

    if "/" not in t and "\\" not in t and _SAFE_BASENAME_PDF_RE.fullmatch(t):
        in_dl = paths.downloads_dir() / t
        if paths.is_safe_media_file(in_dl):
            return in_dl.resolve()

    if t.startswith(("/", "./", "../", "~")) or "\\" in t or re.match(r"^[A-Za-z]:", t):
        raise SecurityPolicyError("지정한 PDF 파일을 찾을 수 없어.")
    return None


def _assert_no_forbidden_hidden_segments(resolved: Path) -> None:
    """Block dot-directories/files (`.ssh`, `.bashrc`) while allowing standard OS `get_data_dir()` (`~/.local/share/snu`)."""
    data_root = paths.get_data_dir()
    dl_root = paths.downloads_dir()
    vw_root = paths.views_dir()
    if resolved == dl_root or resolved.is_relative_to(dl_root):
        check_parts = resolved.relative_to(dl_root).parts
    elif resolved == vw_root or resolved.is_relative_to(vw_root):
        check_parts = resolved.relative_to(vw_root).parts
    elif resolved == data_root or resolved.is_relative_to(data_root):
        raise SecurityPolicyError("인증 데이터 보호 폴더 내부에는 직접 저장할 수 없어.")
    else:
        check_parts = resolved.parts
    for part in check_parts:
        if part.startswith(".") and part not in (".", ".."):
            raise SecurityPolicyError("숨김 폴더나 설정 파일 경로에는 저장할 수 없어.")


def validate_cli_attachment_output_path(
    out_path: str,
    *,
    allowed_exts: tuple[str, ...] = paths.SAFE_SERVABLE_DOWNLOAD_EXTS,
) -> Path:
    if _is_bad_local_win_or_unc_path(out_path):
        raise SecurityPolicyError("네트워크 공유(UNC), 대체 데이터 스트림, 또는 예약 장치 경로에는 저장할 수 없어.")
    cand = Path(out_path).expanduser()
    if cand.exists() and paths._is_link_or_junction(cand):
        raise SecurityPolicyError("심볼릭 링크 경로에는 덮어쓸 수 없어.")
    resolved = cand.resolve()
    ext = resolved.suffix.lower()
    if not ext or ext not in {e.lower() for e in allowed_exts}:
        raise SecurityPolicyError(f"허용되지 않는 저장 확장자야: '{ext or '(확장자 없음)'}'")
    data_root = paths.get_data_dir()
    dl_root = paths.downloads_dir()
    if resolved.is_relative_to(data_root) and not resolved.is_relative_to(dl_root):
        raise SecurityPolicyError("인증 데이터 폴더 내부에는 직접 저장할 수 없어.")
    _assert_no_forbidden_hidden_segments(resolved)
    return resolved


def validate_cli_pdf_output_path(out_path: str) -> Path:
    return validate_cli_attachment_output_path(out_path, allowed_exts=(".pdf",))


def validate_cli_output_dir(out_dir: str) -> Path:
    if _is_bad_local_win_or_unc_path(out_dir):
        raise SecurityPolicyError("네트워크 공유(UNC), 대체 데이터 스트림, 또는 예약 장치 폴더에는 저장할 수 없어.")
    cand = Path(out_dir).expanduser()
    if cand.exists() and paths._is_link_or_junction(cand):
        raise SecurityPolicyError("심볼릭 링크/연결점 폴더에는 저장할 수 없어.")
    resolved = cand.resolve()
    _assert_no_forbidden_hidden_segments(resolved)
    return resolved


_SENSITIVE_PARAM_SET = frozenset(
    {
        "token",
        "id_token",
        "refresh_token",
        "key",
        "sig",
        "signature",
        "pds_handle",
        "ticket",
        "jwt",
        "session",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "access_token",
        "verifier",
        "authenticity_token",
        "csrf_token",
        "csrftoken",
        "_csrf",
        "xsrf_token",
        "xsrftoken",
        "code",
        "state",
        "api_key",
        "apikey",
        "client_secret",
        "password",
        "passwd",
        "auth",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "awsaccesskeyid",
        "x-goog-signature",
        "x-goog-credential",
        "googleaccessid",
        "sas",
    }
)
_PROSE_AMBIGUOUS_PARAM_KEYS = frozenset({"state", "code", "key", "auth"})
_HIGH_CONFIDENCE_SECRET_PARAM_SET = _SENSITIVE_PARAM_SET - _PROSE_AMBIGUOUS_PARAM_KEYS
_ACTIVE_SENSITIVE_SET: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar(
    "_ACTIVE_SENSITIVE_SET", default=_SENSITIVE_PARAM_SET
)
_INLINE_WS_OR_ENC_PAT = r"(?:[^\S\r\n]|&nbsp;|&#160;|&#[xX][aA]0;|%(?:25)*(?:20|09|c2%(?:25)*a0))*"
_KEY_BEFORE_QUOTE_RE = re.compile(
    r"([A-Za-z0-9_%.\-]+)"
    + _INLINE_WS_OR_ENC_PAT
    + r"(?:=|%(?:25)*3[dD])"
    + _INLINE_WS_OR_ENC_PAT
    + r"$",
    re.I,
)
_ENC_WS_IN_KEY_RE = re.compile(r"(?:%(?:25)*(?:20|09|0[aAdD]|c2%(?:25)*a0))+", re.I)
_CLEAN_PARAM_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_DECODED_BOUNDARY_RE = re.compile(r"[\s\"'<>()\[\]{}]")
_MID_BRACKET_RE = re.compile(r"[(\[{)\]}]")
_MID_BRACKET_SPLIT_RE = re.compile(r"([(\[{)\]}])")
_WHITESPACE_RE = re.compile(r"\s")
_TOKEN_SCAN_RE = re.compile(r"(?:<redacted>|<local-path>|[^\s\"'<>])+", re.I)
_MULTI_URL_JOIN_RE = re.compile(r"([,;])(?=https?://)", re.I)
_MAX_SANITIZE_DEPTH = 8


def _split_leading_punct(s: str) -> tuple[str, str]:
    rest = s.lstrip("([")
    if len(rest) == len(s):
        return "", s
    return s[: len(s) - len(rest)], rest


def _split_trailing_punct(s: str, *, strip_semi: bool = False) -> tuple[str, str]:
    chars = "'\")],;" if strip_semi else "'\")],"
    core = s.rstrip(chars)
    if len(core) == len(s):
        return s, ""
    if strip_semi and s[len(core)] == ";" and core[-4:].lower() == "&amp":
        core = s[: len(core) + 1]
    return core, s[len(core) :]


def _unquote_bounded(s: str, max_rounds: int = 6) -> str:
    cur = s
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _ends_with_redacted(s: str) -> bool:
    return bool(s) and _unquote_bounded(s, 6).endswith("=<redacted>")


def _part_has_clean_kv_key(part: str, *, reject_padding_only: bool = False) -> bool:
    if "=" not in part:
        return False
    if reject_padding_only and "=" not in part.rstrip("="):
        return False
    cand_k = _unquote_bounded(part.split("=", 1)[0], 6).strip().lower()
    check_k = cand_k[4:] if cand_k.startswith("amp;") else cand_k
    return bool(_CLEAN_PARAM_KEY_RE.match(check_k))


def _starts_with_clean_kv_key(s: str, *, reject_padding_only: bool = False) -> bool:
    first_part = s.split("&", 1)[0]
    if _part_has_clean_kv_key(first_part, reject_padding_only=reject_padding_only):
        return True
    if "&" in s and not any(c in first_part for c in ("?", "/", ";")) and not _DECODED_BOUNDARY_RE.search(first_part):
        return any(_part_has_clean_kv_key(p, reject_padding_only=True) for p in s.split("&")[1:])
    return False


def _part_has_encoded_kv_key(raw_p: str) -> bool:
    if "%" not in raw_p:
        return False
    unq_fp = _unquote_bounded(raw_p, 6)
    if "=" not in unq_fp or "=" not in unq_fp.rstrip("="):
        return False
    cand_k = unq_fp.split("=", 1)[0].strip().lower()
    check_k = cand_k[4:] if cand_k.startswith("amp;") else cand_k
    return bool(_CLEAN_PARAM_KEY_RE.match(check_k))


def _starts_with_encoded_kv_key(s: str) -> bool:
    """True when `s` contains `key%3D...` (encoded `=`) in `&`-chain before any non-key delimiter."""
    if "%" not in s:
        return False
    first_raw = s.split("&", 1)[0]
    if _part_has_encoded_kv_key(first_raw):
        return True
    unq_first = _unquote_bounded(first_raw, 6)
    if "&" in s and not any(c in unq_first for c in ("?", "/", ";")) and not _DECODED_BOUNDARY_RE.search(unq_first):
        return any(_part_has_encoded_kv_key(raw_p) for raw_p in s.split("&")[1:])
    return False


def _swallow_non_kv_head_of_chain(chain: str, *, depth: int) -> tuple[str, bool]:
    """If `chain` begins with a keyless secret tail (e.g. `SECRET==` or `SECRET==&safe2=b`), drop that head."""
    first_p, sep_amp, rest_p = chain.partition("&")
    if _part_has_clean_kv_key(first_p, reject_padding_only=True) or _part_has_encoded_kv_key(first_p):
        return chain, False
    if not sep_amp:
        return "", True
    san_rest, _ = _sanitize_kv_chain_no_hash(rest_p, depth=depth)
    return f"&{san_rest}", True


def _sanitize_decoded_segment(seg: str, *, depth: int) -> tuple[str, bool]:
    """Sanitize a decoded URL/query/fragment segment handling mixed KV pairs, `?` queries, and `#` fragments."""
    if not seg or depth > _MAX_SANITIZE_DEPTH:
        return seg, False
    hash_parts = seg.split("#")
    pre_hash = hash_parts[0]
    pre_chg = False
    san_pre = pre_hash

    if pre_hash:
        if pre_hash.lower().startswith(("http://", "https://")) or pre_hash.startswith("/"):
            san_pre, pre_chg = _sanitize_url_token(pre_hash, depth=depth)
        elif _starts_with_clean_kv_key(pre_hash):
            san_pre, pre_chg = _sanitize_kv_chain_no_hash(pre_hash, depth=depth)
        elif _starts_with_encoded_kv_key(pre_hash):
            step_kv = urllib.parse.unquote(pre_hash)
            if step_kv != pre_hash:
                san_pre, pre_chg = _sanitize_decoded_segment(step_kv, depth=depth + 1)
        elif "?" in pre_hash:
            p_head, _, p_query = pre_hash.partition("?")
            h_san, h_chg = _sanitize_decoded_segment(p_head, depth=depth) if ("&" in p_head or "=" in p_head or ";" in p_head or "%" in p_head) else _sanitize_path_or_kv_prefix(p_head, depth=depth)
            if depth >= 1 and _ends_with_redacted(h_san):
                kept_tail, swallowed = _swallow_non_kv_head_of_chain(p_query, depth=depth)
                if swallowed:
                    san_pre = f"{h_san}{kept_tail}"
                    pre_chg = True
                else:
                    q_san, q_chg = _sanitize_kv_chain_no_hash(p_query, depth=depth)
                    san_pre = f"{h_san}?{q_san}"
                    pre_chg = h_chg or q_chg
            else:
                q_san, q_chg = _sanitize_kv_chain_no_hash(p_query, depth=depth)
                san_pre = f"{h_san}?{q_san}"
                pre_chg = h_chg or q_chg
        else:
            if _DECODED_BOUNDARY_RE.search(pre_hash):
                t_san, t_chg = _sanitize_text_with_flag(pre_hash, depth=depth + 1)
            else:
                t_san, t_chg = pre_hash, False
            p_san, p_chg = _sanitize_path_or_kv_prefix(t_san, depth=depth)
            kv_san, kv_chg = _sanitize_kv_chain_no_hash(p_san, depth=depth)
            san_pre = kv_san
            pre_chg = t_chg or p_chg or kv_chg

    if len(hash_parts) == 1:
        return (san_pre, True) if pre_chg else (seg, False)

    post_chg = False
    san_frags: list[str] = []
    for fp in hash_parts[1:]:
        if fp:
            sf, fc = _sanitize_single_fragment_piece(fp, depth=depth)
            if fc:
                post_chg = True
            san_frags.append(sf)
        else:
            san_frags.append("")

    if not (pre_chg or post_chg):
        return seg, False
    return "#".join([san_pre, *san_frags]), True


def _sanitize_matrix_segment(seg: str, *, depth: int) -> tuple[str, bool]:
    m_parts = seg.split(";")
    m_out: list[str] = [m_parts[0]]
    m_chg = False
    prev_was_redacted_secret = False
    if "=" in m_parts[0] or "%" in m_parts[0]:
        s0, c0 = _sanitize_kv_chain_no_hash(m_parts[0], depth=depth)
        if c0:
            m_out[0] = s0
            m_chg = True
            prev_was_redacted_secret = _ends_with_redacted(s0)

    for mp in m_parts[1:]:
        if prev_was_redacted_secret:
            kept_tail, swallowed = _swallow_non_kv_head_of_chain(mp, depth=depth)
            if swallowed:
                m_chg = True
                if kept_tail:
                    m_out[-1] = f"{m_out[-1]}{kept_tail}"
                    prev_was_redacted_secret = _ends_with_redacted(m_out[-1])
                continue
        if "=" in mp or "%" in mp:
            san_mp, mp_c = _sanitize_kv_chain_no_hash(mp, depth=depth)
            if mp_c:
                m_chg = True
                m_out.append(san_mp)
                prev_was_redacted_secret = _ends_with_redacted(san_mp)
                continue
        prev_was_redacted_secret = False
        m_out.append(mp)
    return (";".join(m_out), True) if m_chg else (seg, False)


def _sanitize_path_or_kv_prefix(prefix: str, *, depth: int) -> tuple[str, bool]:
    if not prefix or depth > _MAX_SANITIZE_DEPTH:
        return prefix, False
    changed = False
    cur = prefix
    if "=" in cur or ";" in cur:
        segs = cur.split("/")
        new_segs: list[str] = []
        for s in segs:
            if ";" in s:
                san_ms, ms_c = _sanitize_matrix_segment(s, depth=depth)
                if ms_c:
                    changed = True
                    new_segs.append(san_ms)
                    continue
            if "=" in s or "%" in s:
                san_s, s_chg = _sanitize_kv_chain_no_hash(s, depth=depth)
                if s_chg:
                    changed = True
                    new_segs.append(san_s)
                    continue
            new_segs.append(s)
        if changed:
            cur = "/".join(new_segs)
    if "%" in cur:
        step = urllib.parse.unquote(cur)
        if step != cur:
            san_step, s_chg = _sanitize_decoded_segment(step, depth=depth + 1)
            if s_chg:
                return urllib.parse.quote(san_step, safe="/:;/<>"), True
    return cur, changed


def _sanitize_kv_chain_no_hash(chain: str, *, depth: int = 0) -> tuple[str, bool]:
    if not chain or depth > _MAX_SANITIZE_DEPTH:
        return chain, False
    changed = False
    parts = chain.split("&")
    out_parts: list[str] = []
    for part in parts:
        if not part:
            out_parts.append(part)
            continue

        has_clean_eq = False
        raw_k = ""
        raw_v = ""
        html_prefix = ""
        lookup_k = ""
        if "=" in part:
            raw_k, raw_v = part.split("=", 1)
            dec_k = _unquote_bounded(raw_k, 6).strip().lower()
            if dec_k.startswith("amp;"):
                html_prefix = "amp;"
                lookup_k = dec_k[4:]
            else:
                lookup_k = dec_k
            if _CLEAN_PARAM_KEY_RE.match(lookup_k):
                has_clean_eq = True

        if has_clean_eq:
            if lookup_k in _ACTIVE_SENSITIVE_SET.get():
                canon_k = f"{html_prefix}{lookup_k}"
                if raw_v != "<redacted>" or raw_k != canon_k:
                    changed = True
                out_parts.append(f"{canon_k}=<redacted>")
                continue
            if "%" in raw_v:
                step_v = urllib.parse.unquote(raw_v)
                san_v, v_chg = _sanitize_decoded_segment(step_v, depth=depth + 1)
                if v_chg:
                    changed = True
                    out_parts.append(f"{raw_k}={urllib.parse.quote(san_v, safe='')}")
                    continue
            elif "http" in raw_v.lower() or any(c in raw_v for c in ("?", "&", "#", "=")):
                san_v, v_chg = _sanitize_decoded_segment(raw_v, depth=depth + 1)
                if v_chg:
                    changed = True
                    out_parts.append(f"{raw_k}={san_v}")
                    continue
        elif "%" in part:
            step_part = urllib.parse.unquote(part)
            if step_part != part:
                san_sub, sub_chg = _sanitize_decoded_segment(step_part, depth=depth + 1)
                if sub_chg:
                    changed = True
                    out_parts.append(urllib.parse.quote(san_sub, safe=";/<>"))
                    continue
        elif _MID_BRACKET_RE.search(part):
            b_tokens = _MID_BRACKET_SPLIT_RE.split(part)
            b_out: list[str] = []
            b_chg = False
            for b_idx, bt in enumerate(b_tokens):
                if b_idx % 2 == 1 or not bt:
                    b_out.append(bt)
                    continue
                san_bt, bt_c = _sanitize_decoded_segment(bt, depth=depth + 1)
                if bt_c:
                    b_chg = True
                b_out.append(san_bt)
            if b_chg:
                changed = True
                out_parts.append("".join(b_out))
                continue

        if "=" in part and not has_clean_eq:
            sk, ck = (
                _sanitize_decoded_segment(raw_k, depth=depth + 1)
                if ("=" in raw_k or "%" in raw_k or ";" in raw_k or _MID_BRACKET_RE.search(raw_k))
                else (raw_k, False)
            )
            if "%" in raw_v:
                sv_raw, cv = _sanitize_decoded_segment(urllib.parse.unquote(raw_v), depth=depth + 1)
                sv = urllib.parse.quote(sv_raw, safe="") if cv else raw_v
            elif "http" in raw_v.lower() or any(c in raw_v for c in ("?", "&", "#", "=", ";")) or _MID_BRACKET_RE.search(raw_v):
                sv, cv = _sanitize_decoded_segment(raw_v, depth=depth + 1)
            else:
                sv, cv = raw_v, False
            if ck or cv:
                changed = True
                out_parts.append(f"{sk}={sv}")
                continue

        out_parts.append(part)
    return "&".join(out_parts), changed


def _sanitize_kv_chain(chain: str, *, depth: int = 0) -> tuple[str, bool]:
    if not chain or depth > _MAX_SANITIZE_DEPTH:
        return chain, False
    if "#" not in chain:
        return _sanitize_kv_chain_no_hash(chain, depth=depth)
    h_parts = chain.split("#")
    san_hp: list[str] = []
    any_chg = False
    for idx, hp in enumerate(h_parts):
        if not hp:
            san_hp.append("")
            continue
        s_hp, c_hp = (
            _sanitize_kv_chain_no_hash(hp, depth=depth)
            if idx == 0
            else _sanitize_single_fragment_piece(hp, depth=depth)
        )
        if c_hp:
            any_chg = True
        san_hp.append(s_hp)
    return ("#".join(san_hp), True) if any_chg else (chain, False)


def _sanitize_single_fragment_piece(frag: str, *, depth: int = 0) -> tuple[str, bool]:
    if not frag or depth > _MAX_SANITIZE_DEPTH:
        return frag, False
    if _starts_with_clean_kv_key(frag):
        return _sanitize_kv_chain_no_hash(frag, depth=depth)
    if _starts_with_encoded_kv_key(frag):
        step_fk = urllib.parse.unquote(frag)
        if step_fk != frag:
            san_fk, fk_c = _sanitize_decoded_segment(step_fk, depth=depth + 1)
            if fk_c:
                return urllib.parse.quote(san_fk, safe=";/<>"), True
    if "?" in frag:
        prefix, fq = frag.split("?", 1)
        p_san, p_chg = _sanitize_path_or_kv_prefix(prefix, depth=depth)
        q_san, q_chg = _sanitize_kv_chain_no_hash(fq, depth=depth)
        return f"{p_san}?{q_san}", (p_chg or q_chg)
    if "%" in frag and "=" not in frag and "&" not in frag:
        step_f = urllib.parse.unquote(frag)
        if step_f != frag:
            san_sf, sf_chg = _sanitize_decoded_segment(step_f, depth=depth + 1)
            if sf_chg:
                return urllib.parse.quote(san_sf, safe=";/<>"), True
    p_san, p_chg = _sanitize_path_or_kv_prefix(frag, depth=depth)
    kv_san, kv_chg = _sanitize_kv_chain_no_hash(p_san, depth=depth)
    return kv_san, (p_chg or kv_chg)


def _sanitize_fragment(frag: str, *, depth: int = 0) -> tuple[str, bool]:
    if not frag or depth > _MAX_SANITIZE_DEPTH:
        return frag, False
    if "#" not in frag:
        return _sanitize_single_fragment_piece(frag, depth=depth)
    f_parts = frag.split("#")
    out_fp: list[str] = []
    any_c = False
    for fp in f_parts:
        if not fp:
            out_fp.append("")
            continue
        sf, fc = _sanitize_single_fragment_piece(fp, depth=depth)
        if fc:
            any_c = True
        out_fp.append(sf)
    return ("#".join(out_fp), True) if any_c else (frag, False)


def _sanitize_url_token(token: str, *, depth: int = 0) -> tuple[str, bool]:
    if not token or depth > _MAX_SANITIZE_DEPTH:
        return token, False
    core, trail = _split_trailing_punct(token, strip_semi=False)
    if not core:
        return token, False

    if core.startswith(("?", "&", "#")):
        lead = core[0]
        body = core[1:]
        san_b, b_chg = (
            _sanitize_fragment(body, depth=depth)
            if lead == "#"
            else _sanitize_kv_chain(body, depth=depth)
        )
        if b_chg:
            return f"{lead}{san_b}{trail}", True
        return token, False

    try:
        sp = urllib.parse.urlsplit(core)
    except ValueError:
        base_q, sep_f, frag_m = core.partition("#")
        base_m, sep_q, query_m = base_q.partition("?")
        m_chg = False
        base_m, bm_chg = _sanitize_path_or_kv_prefix(base_m, depth=depth)
        m_chg = m_chg or bm_chg
        if query_m:
            query_m, qm_chg = _sanitize_kv_chain(query_m, depth=depth)
            m_chg = m_chg or qm_chg
        if frag_m:
            frag_m, fm_chg = _sanitize_fragment(frag_m, depth=depth)
            m_chg = m_chg or fm_chg
        if not m_chg:
            return token, False
        return (
            base_m
            + (f"?{query_m}" if sep_q else "")
            + (f"#{frag_m}" if sep_f else "")
            + trail,
            True,
        )

    changed = False
    path, p_chg = _sanitize_path_or_kv_prefix(sp.path, depth=depth)
    changed = changed or p_chg
    query = sp.query
    frag = sp.fragment

    if query:
        if depth >= 1 and _ends_with_redacted(path):
            kept_q, swallowed = _swallow_non_kv_head_of_chain(query, depth=depth)
            if swallowed:
                path = f"{path}{kept_q}"
                query = ""
                changed = True
            else:
                query, q_chg = _sanitize_kv_chain(query, depth=depth)
                changed = changed or q_chg
        else:
            query, q_chg = _sanitize_kv_chain(query, depth=depth)
            changed = changed or q_chg
    if frag:
        frag, f_chg = _sanitize_fragment(frag, depth=depth)
        changed = changed or f_chg

    if not changed:
        return token, False
    return urllib.parse.urlunsplit((sp.scheme, sp.netloc, path, query, frag)) + trail, True


def _has_matrix_param_structure(unq_s: str) -> bool:
    """True when `unq_s` contains `;key=val` (`;` followed by `=` within the same `/` segment)."""
    for seg in unq_s.split("/"):
        semi_pos = seg.find(";")
        if semi_pos >= 0 and "=" in seg[semi_pos + 1 :]:
            return True
    return False


def _token_looks_like_url_or_param_container(core: str) -> bool:
    if not any(c in core for c in ("?", "&", "#", ";", "=", "%")):
        return False
    low = core.lower()
    if low.startswith(("http://", "https://", "/", "?", "&", "#")):
        return True
    if "?" in core or "&" in core or "#" in core:
        return True
    unq = _unquote_bounded(core, 6) if "%" in core else core
    if unq.startswith(("/", "?", "&", "#")) or "?" in unq or "&" in unq or "#" in unq:
        return True
    if ";" in unq and _has_matrix_param_structure(unq):
        return True
    return False


_ALREADY_REDACTED_SIMPLE_TOKEN_RE = re.compile(
    r"^[\(\[]*(?:amp;)?[A-Za-z0-9_.\-]+=<redacted>[\)\],;\"']*$",
    re.I,
)


def _sanitize_single_word_token(tok: str, *, depth: int, standalone: bool) -> tuple[str, bool]:
    if "=" not in tok and "?" not in tok and "&" not in tok and "#" not in tok and ";" not in tok and "%" not in tok:
        return tok, False
    if "<redacted>" in tok and _ALREADY_REDACTED_SIMPLE_TOKEN_RE.match(tok):
        return tok, False
    low_tok = tok.lower()
    if "http" in low_tok and (
        ",http://" in low_tok
        or ",https://" in low_tok
        or ";http://" in low_tok
        or ";https://" in low_tok
    ):
        sub_parts = _MULTI_URL_JOIN_RE.split(tok)
        if len(sub_parts) > 1:
            sub_out: list[str] = []
            sub_chg = False
            for idx, sp_tok in enumerate(sub_parts):
                if idx % 2 == 1:
                    sub_out.append(sp_tok)
                    continue
                s_piece, c_piece = _sanitize_single_word_token(sp_tok, depth=depth, standalone=False)
                if c_piece:
                    sub_chg = True
                sub_out.append(s_piece)
            return ("".join(sub_out), True) if sub_chg else (tok, False)

    lead, rest = _split_leading_punct(tok)
    core, trail = _split_trailing_punct(rest, strip_semi=False)
    if not core:
        return tok, False

    if _token_looks_like_url_or_param_container(core):
        ctx_tok = _ACTIVE_SENSITIVE_SET.set(_SENSITIVE_PARAM_SET)
        try:
            if core.lower().startswith(("http://", "https://", "/", "?", "&", "#")):
                san, chg = _sanitize_url_token(core, depth=depth)
            else:
                san, chg = _sanitize_decoded_segment(core, depth=depth + 1)
        finally:
            _ACTIVE_SENSITIVE_SET.reset(ctx_tok)
        if chg:
            return f"{lead}{san}{trail}", True
        return tok, False

    if depth >= 1 or (
        standalone and (_starts_with_clean_kv_key(core) or _starts_with_encoded_kv_key(core))
    ):
        unq = _unquote_bounded(core, 6)
        if "=" in unq or (";" in unq and _has_matrix_param_structure(unq)):
            san, chg = _sanitize_decoded_segment(core, depth=depth + 1)
            if chg:
                return f"{lead}{san}{trail}", True
        return tok, False

    core_prose, semi_trail = _split_trailing_punct(core, strip_semi=True)
    if core_prose:
        unq_prose = _unquote_bounded(core_prose, 6) if "%" in core_prose else core_prose
        if "=" in unq_prose:
            ctx_hc = _ACTIVE_SENSITIVE_SET.set(_HIGH_CONFIDENCE_SECRET_PARAM_SET)
            try:
                san_p, chg_p = _sanitize_decoded_segment(core_prose, depth=depth + 1)
            finally:
                _ACTIVE_SENSITIVE_SET.reset(ctx_hc)
            if chg_p:
                return f"{lead}{san_p}{semi_trail}{trail}", True
    return tok, False


_QUOTE_CHAR_RE = re.compile(r"[\"']")
_PCT_HEX_END_RE = re.compile(r"%[0-9A-Fa-f]{2}$")
_SIMPLE_ASCII_KEY_EQ_RE = re.compile(r"([A-Za-z0-9_.\-]+)[ \t]*=[ \t]*$")
_QUOTE_CLOSE_DELIMS = frozenset({",", ";", ":", ".", "!", "?", ")", "]", "}", ">", "<", "/", '"', "'"})
_QUOTE_OPEN_PREFIX_DELIMS = frozenset({"(", "[", "{", "<", ":", ",", ";"})
_TIGHT_OPEN_AFTER_EQ_DELIMS = frozenset({">", ")", "]", "}"})
_QUOTE_PAIR_COUNT_BONUS = 6
_UNMATCHED_SECRET_PENALTY = 24
_HTML_BLOCK_END_TAG_RE = re.compile(r"</[A-Za-z][A-Za-z0-9:\-]*\s*>|<br\s*/?>", re.I)
_HTML_CLOSE_ONLY_TAG_RE = re.compile(r"</[A-Za-z][A-Za-z0-9:\-]*\s*>", re.I)


def _find_unclosed_secret_end(line: str, after_pos: int) -> int:
    m_tag = _HTML_BLOCK_END_TAG_RE.search(line, after_pos)
    return m_tag.start() if m_tag is not None else len(line)


def _match_key_before_quote(s: str) -> re.Match[str] | None:
    if not s or ("=" not in s and "%" not in s):
        return None
    if "%" not in s and ";" not in s:
        s_r = s.rstrip()
        if not s_r or not s_r.endswith("="):
            return None
        m = _SIMPLE_ASCII_KEY_EQ_RE.search(s)
        if m is not None:
            return m
    s_trim = s.rstrip()
    if not s_trim or (not s_trim.endswith(("=", ";")) and "%" not in s_trim):
        return None
    return _KEY_BEFORE_QUOTE_RE.search(s)


def _trim_leading_encoded_ws_prefix(raw_key: str, key_start: int) -> tuple[str, int]:
    """Advance past `foo%20` in both `foo%20access_token` and `foo%20access_token%20`."""
    ws_parts = list(_ENC_WS_IN_KEY_RE.finditer(raw_key))
    if not ws_parts:
        return raw_key, key_start
    content_end = len(raw_key)
    idx = len(ws_parts) - 1
    while idx >= 0 and ws_parts[idx].end() == content_end:
        content_end = ws_parts[idx].start()
        idx -= 1
    if idx >= 0 and content_end > ws_parts[idx].end():
        cut = ws_parts[idx].end()
        return raw_key[cut:], key_start + cut
    return raw_key, key_start


def _is_word_internal_contraction(line: str, pos: int, n: int) -> bool:
    """True when `line[pos]` is an English word-internal apostrophe (`don't`, `user's`, `o'clock`)."""
    if pos <= 0 or pos + 1 >= n or line[pos] != "'":
        return False
    prev_ch = line[pos - 1]
    next_ch = line[pos + 1]
    if not (prev_ch.isascii() and prev_ch.isalpha() and next_ch.isascii() and next_ch.isalpha()):
        return False
    if pos >= 3 and line[pos - 3] == "%" and _PCT_HEX_END_RE.search(line[pos - 3 : pos]):
        return False
    k = pos + 2
    while k < n and line[k].isascii() and line[k].isalpha():
        k += 1
    if k >= n or line[k].isspace() or line[k] in (",", ";", "!", "?", ")", "]", "}", ">", "<", '"'):
        return True
    if line[k] in (".", ":") and (k + 1 >= n or line[k + 1].isspace() or line[k + 1] == '"'):
        return True
    return False


def _redact_quoted_line(line: str) -> tuple[str, bool]:
    """O(m) maximum-weight quote-span DP on a single line, immune to stray quotes and Base64 `=` values."""
    has_dq = '"' in line
    has_sq = "'" in line
    if (not has_dq and not has_sq) or ("=" not in line and "%" not in line):
        return line, False

    n = len(line)
    q_pos: list[int] = []
    q_ch: list[str] = []
    if has_dq and not has_sq:
        p = line.find('"')
        while p >= 0:
            q_pos.append(p)
            q_ch.append('"')
            p = line.find('"', p + 1)
    else:
        for m in _QUOTE_CHAR_RE.finditer(line):
            pos = m.start()
            if line[pos] == '"' or not _is_word_internal_contraction(line, pos, n):
                q_pos.append(pos)
                q_ch.append(line[pos])

    m_cnt = len(q_pos)
    if m_cnt == 0:
        return line, False

    has_eq = [False] * m_cnt
    is_secret = [False] * m_cnt
    key_starts = [0] * m_cnt
    canon_keys = [""] * m_cnt
    any_secret_cand = False

    for idx, pos in enumerate(q_pos):
        bound_s = 0 if idx == 0 else q_pos[idx - 1] + 1
        win_s = max(bound_s, pos - 128)
        tail = line[win_s:pos]
        km = _match_key_before_quote(tail)
        if km is not None:
            has_eq[idx] = True
            if "%" in tail:
                raw_k, k_start = _trim_leading_encoded_ws_prefix(km.group(1), win_s + km.start(1))
                norm_k = _unquote_bounded(raw_k, 6).strip().lower()
            else:
                raw_k = km.group(1)
                k_start = win_s + km.start(1)
                norm_k = raw_k.lower()
            before_k_ch = line[k_start - 1] if k_start > 0 else ""
            html_amp = "amp;" if norm_k.startswith("amp;") else ""
            lookup_k = norm_k[4:] if html_amp else norm_k
            if (
                lookup_k in _HIGH_CONFIDENCE_SECRET_PARAM_SET
                or (lookup_k in _PROSE_AMBIGUOUS_PARAM_KEYS and before_k_ch in ("?", "&", "#", ";"))
            ):
                is_secret[idx] = True
                any_secret_cand = True
                key_starts[idx] = k_start
                canon_keys[idx] = f"{html_amp}{lookup_k}"

    if not any_secret_cand:
        return line, False

    if m_cnt == 1:
        if is_secret[0]:
            op = q_pos[0]
            end_p = _find_unclosed_secret_end(line, op + 1)
            return f"{line[:key_starts[0]]}{canon_keys[0]}=<redacted>{line[end_p:]}", True
        return line, False

    if m_cnt == 2 and q_ch[0] == q_ch[1] and is_secret[0]:
        return f"{line[:key_starts[0]]}{canon_keys[0]}=<redacted>{line[q_pos[1] + 1 :]}", True

    nxt_same = [-1] * m_cnt
    last_dq = -1
    last_sq = -1
    for idx in range(m_cnt - 1, -1, -1):
        if q_ch[idx] == '"':
            nxt_same[idx] = last_dq
            last_dq = idx
        else:
            nxt_same[idx] = last_sq
            last_sq = idx

    prev_same = [-1] * m_cnt
    prev_dq = -1
    prev_sq = -1
    for idx in range(m_cnt):
        if q_ch[idx] == '"':
            prev_same[idx] = prev_dq
            prev_dq = idx
        else:
            prev_same[idx] = prev_sq
            prev_sq = idx

    aff_arr = [0] * m_cnt
    for idx in range(m_cnt):
        j = nxt_same[idx]
        if j < 0:
            continue
        op = q_pos[idx]
        cp = q_pos[j]
        op_prev = line[op - 1] if op > 0 else ""
        op_next = line[op + 1] if op + 1 < n else ""
        cp_prev = line[cp - 1] if cp > 0 else ""
        cp_next = line[cp + 1] if cp + 1 < n else ""

        if is_secret[idx]:
            if cp == op + 1:
                o_sc = 12
            elif not op_next.isspace():
                o_sc = 10 if op_next in _TIGHT_OPEN_AFTER_EQ_DELIMS else 12
            else:
                o_sc = 10
        elif has_eq[idx]:
            if cp == op + 1:
                o_sc = 6
            elif not op_next.isspace():
                o_sc = 4 if op_next in _TIGHT_OPEN_AFTER_EQ_DELIMS else 6
            else:
                o_sc = 1 if cp_prev.isspace() else 4
        else:
            if op_prev == "" or op_prev.isspace() or op_prev in _QUOTE_OPEN_PREFIX_DELIMS:
                if cp == op + 1:
                    o_sc = 3
                elif not op_next.isspace():
                    # Bare quoted key example (`"password="`) vs URL (`"https://.../?password="`)
                    o_sc = 8 if (is_secret[j] and "://" not in line[op + 1 : cp]) else 6
                else:
                    o_sc = 0
            elif q_ch[idx] == "'" and op_prev.isascii() and op_prev.isdigit() and op_next.isascii() and op_next.isdigit():
                o_sc = -6
            else:
                if op_next != "" and not op_next.isspace() and op_next not in _QUOTE_CLOSE_DELIMS:
                    o_sc = 3
                else:
                    o_sc = -6

        empty_before_next_secret = (
            op_next.isspace()
            and is_secret[j]
            and (
                j > idx + 1
                or line[op + 1 : key_starts[j]].strip() == ""
                or (nxt_same[j] < 0 and cp_next not in ("", "<"))
            )
        )
        glued_secret_next = (
            op_next.isspace()
            and is_secret[j]
            and cp_next != ""
            and not cp_next.isspace()
            and cp_next not in _QUOTE_CLOSE_DELIMS
        )
        if cp == op + 1:
            c_sc = 4 if (cp_next == "" or cp_next.isspace() or cp_next in _QUOTE_CLOSE_DELIMS) else 1
        else:
            if cp_next == "" or cp_next.isspace() or cp_next in _QUOTE_CLOSE_DELIMS:
                if not cp_prev.isspace():
                    c_sc = 5 if is_secret[idx] else 4
                elif is_secret[idx]:
                    c_sc = 3 if not op_next.isspace() else 2
                else:
                    c_sc = 1
                if empty_before_next_secret:
                    c_sc = -20
                elif op_next.isspace() and is_secret[j]:
                    if is_secret[idx]:
                        prev_i = prev_same[idx]
                        prev_glued_open = prev_i >= 0 and (q_pos[prev_i] + 1 < n and not line[q_pos[prev_i] + 1].isspace())
                        c_sc -= 10 if (canon_keys[idx] == canon_keys[j] or prev_glued_open) else 3
                    else:
                        c_sc -= 3
            else:
                if empty_before_next_secret or glued_secret_next:
                    c_sc = -20
                elif is_secret[idx]:
                    c_sc = 1
                else:
                    c_sc = -6 if cp_prev.isspace() else -1

        raw_aff = o_sc + c_sc
        if is_secret[idx] and raw_aff <= 0 and not glued_secret_next and not empty_before_next_secret:
            raw_aff = 2

        if raw_aff <= 0:
            aff_arr[idx] = 0
        elif (
            is_secret[idx]
            and op_next != ""
            and op_next.isspace()
            and cp_prev.isspace()
            and (cp_next == "" or cp_next.isspace() or cp_next in _QUOTE_CLOSE_DELIMS)
        ):
            aff_arr[idx] = 17
        elif not is_secret[idx] and op_next != "" and op_next.isspace():
            aff_arr[idx] = raw_aff
        else:
            aff_arr[idx] = _QUOTE_PAIR_COUNT_BONUS + raw_aff

    memo_range: dict[tuple[int, int], tuple[int, list[Any]]] = {}

    def solve_range(lo: int, hi: int) -> tuple[int, list[Any]]:
        key = (lo, hi)
        if key in memo_range:
            return memo_range[key]
        dp_sc = [0] * (hi - lo + 1)
        dp_ch: list[tuple[int, int, list[Any]] | None] = [None] * (hi - lo)
        for idx in range(hi - 1, lo - 1, -1):
            rel = idx - lo
            j = nxt_same[idx]
            unmatched_pen = _UNMATCHED_SECRET_PENALTY if (is_secret[idx] and 0 <= j < hi) else 0
            best_sc = dp_sc[rel + 1] - unmatched_pen
            best_pick = None
            if 0 <= j < hi:
                aff = aff_arr[idx]
                if aff > 0:
                    inner_sc = 0
                    inner_pairs: list[Any] = []
                    if j > idx + 1:
                        inner_sc, inner_pairs = solve_range(idx + 1, j)
                    cand_sc = aff + inner_sc + dp_sc[j + 1 - lo]
                    if cand_sc > best_sc:
                        best_sc = cand_sc
                        best_pick = (idx, j, inner_pairs)
            dp_sc[rel] = best_sc
            dp_ch[rel] = best_pick

        chosen: list[Any] = []
        cur = lo
        while cur < hi:
            pick = dp_ch[cur - lo]
            if pick is None:
                cur += 1
            else:
                chosen.append(pick)
                cur = pick[1] + 1
        res = (dp_sc[0], chosen)
        memo_range[key] = res
        return res

    _, top_pairs = solve_range(0, m_cnt)

    matched_indices: set[int] = set()

    def mark_matched(pairs: list[Any]) -> None:
        for i_idx, j_idx, inner_p in pairs:
            matched_indices.add(i_idx)
            matched_indices.add(j_idx)
            if inner_p:
                mark_matched(inner_p)

    mark_matched(top_pairs)

    unclosed_tails: list[tuple[int, int, str]] = []
    for idx in range(m_cnt):
        if is_secret[idx] and idx not in matched_indices:
            op = q_pos[idx]
            j = nxt_same[idx]
            end_p = (q_pos[j] + 1) if j >= 0 else _find_unclosed_secret_end(line, op + 1)
            unclosed_tails.append((key_starts[idx], end_p, canon_keys[idx]))

    def emit_pairs(span_start: int, span_end: int, pairs: list[Any]) -> tuple[str, bool]:
        is_top = span_start == 0 and span_end == n
        if not pairs and (not is_top or not unclosed_tails):
            return line[span_start:span_end], False

        events: list[tuple[int, int, str, Any]] = [(q_pos[p[0]], 1, "pair", p) for p in pairs]
        if is_top:
            for ks, ep, ck in unclosed_tails:
                events.append((ks, 0, "tail", (ks, ep, ck)))
        events.sort(key=lambda x: (x[0], x[1]))

        # First pass: resolve and merge any overlapping secret redaction spans so adjacent/nested secrets never leak
        ops: list[tuple[str, int, int, Any]] = []
        cur_red: list[Any] | None = None  # [start, end, canon_key]

        def push_redact(rs: int, re_pos: int, rkey: str) -> None:
            nonlocal cur_red
            if cur_red is None:
                cur_red = [rs, re_pos, rkey]
            elif rs <= cur_red[1]:
                if re_pos > cur_red[1]:
                    cur_red[1] = re_pos
            else:
                ops.append(("redact", cur_red[0], cur_red[1], cur_red[2]))
                cur_red = [rs, re_pos, rkey]

        for _, _, kind, payload in events:
            if kind == "tail":
                ks, ep, ck = payload
                push_redact(ks, ep, ck)
            else:
                i_idx, j_idx, inner_p = payload
                op = q_pos[i_idx]
                cp = q_pos[j_idx]
                if cur_red is not None and op < cur_red[1]:
                    if is_secret[i_idx]:
                        push_redact(key_starts[i_idx], cp + 1, canon_keys[i_idx])
                    if is_secret[j_idx]:
                        j_next = nxt_same[j_idx]
                        j_end = (q_pos[j_next] + 1) if j_next >= 0 else _find_unclosed_secret_end(line, cp + 1)
                        push_redact(key_starts[j_idx], j_end, canon_keys[j_idx])
                    continue
                if is_secret[i_idx]:
                    push_redact(key_starts[i_idx], cp + 1, canon_keys[i_idx])
                elif inner_p:
                    if cur_red is not None:
                        ops.append(("redact", cur_red[0], cur_red[1], cur_red[2]))
                        cur_red = None
                    ops.append(("inner", op, cp, inner_p))

        if cur_red is not None:
            ops.append(("redact", cur_red[0], cur_red[1], cur_red[2]))

        if not ops:
            return line[span_start:span_end], False

        out_chunks: list[str] = []
        emit_cur = span_start
        chg = False
        for op_kind, s_pos, e_pos, extra in ops:
            if s_pos < emit_cur:
                continue
            if op_kind == "redact":
                out_chunks.append(line[emit_cur:s_pos])
                out_chunks.append(f"{extra}=<redacted>")
                emit_cur = e_pos
                chg = True
            else:
                in_str, in_c = emit_pairs(s_pos + 1, e_pos, extra)
                if in_c:
                    out_chunks.append(line[emit_cur : s_pos + 1])
                    out_chunks.append(in_str)
                    out_chunks.append(line[e_pos])
                    emit_cur = e_pos + 1
                    chg = True
        if not chg:
            return line[span_start:span_end], False
        out_chunks.append(line[emit_cur:span_end])
        return "".join(out_chunks), True

    return emit_pairs(0, n, top_pairs)


def _find_line_unclosed_secret_open(body: str) -> tuple[int, str, str] | None:
    """If `body` ends inside an unclosed `secret_key=<quote>...` span, return `(key_start_in_body, canon_key, quote_char)`."""
    if ('"' not in body and "'" not in body) or ("=" not in body and "%" not in body):
        return None
    for ch in ('"', "'"):
        if ch not in body:
            continue
        positions: list[int] = []
        bn = len(body)
        for p_idx, c_val in enumerate(body):
            if c_val == ch and (ch == '"' or not _is_word_internal_contraction(body, p_idx, bn)):
                positions.append(p_idx)
        if len(positions) % 2 == 1:
            last_q = positions[-1]
            bound_s = 0 if len(positions) == 1 else positions[-2] + 1
            win_s = max(bound_s, last_q - 128)
            tail = body[win_s:last_q]
            km = _match_key_before_quote(tail)
            if km is not None:
                if "%" in tail:
                    raw_k, k_start = _trim_leading_encoded_ws_prefix(km.group(1), win_s + km.start(1))
                    norm_k = _unquote_bounded(raw_k, 6).strip().lower()
                else:
                    raw_k = km.group(1)
                    k_start = win_s + km.start(1)
                    norm_k = raw_k.lower()
                before_k_ch = body[k_start - 1] if k_start > 0 else ""
                html_amp = "amp;" if norm_k.startswith("amp;") else ""
                lookup_k = norm_k[4:] if html_amp else norm_k
                if (
                    lookup_k in _HIGH_CONFIDENCE_SECRET_PARAM_SET
                    or (lookup_k in _PROSE_AMBIGUOUS_PARAM_KEYS and before_k_ch in ("?", "&", "#", ";"))
                ):
                    return k_start, f"{html_amp}{lookup_k}", ch
    return None


def _redact_quoted_secret_values(text: str, *, depth: int = 0) -> tuple[str, bool]:
    """O(n) single-line and multi-line quote-span redactor supporting multi-line quoted secrets."""
    if depth > _MAX_SANITIZE_DEPTH:
        return text, False
    if ('"' not in text and "'" not in text) or ("=" not in text and "%" not in text):
        return text, False
    if "\n" not in text and "\r" not in text:
        return _redact_quoted_line(text)

    raw_lines = text.splitlines(keepends=True)
    line_offsets: list[int] = []
    acc = 0
    for rl in raw_lines:
        line_offsets.append(acc)
        acc += len(rl)

    # Fast O(n) check for multi-line quoted secrets (`password="LINE1\nLINE2"`): zero overhead when all lines balance
    has_cross_line = False
    for rl in raw_lines:
        if ("=" in rl or "%" in rl) and ((rl.count('"') % 2 == 1) or ("'" in rl)):
            body_chk = rl.rstrip("\r\n")
            if _find_line_unclosed_secret_open(body_chk) is not None:
                has_cross_line = True
                break

    work = text
    pre_changed = False
    if has_cross_line:
        chunks: list[str] = []
        emit_pos = 0
        n_len = len(text)
        for ln_idx, rl in enumerate(raw_lines):
            ln_start = line_offsets[ln_idx]
            if ln_start < emit_pos:
                continue
            if ("=" not in rl and "%" not in rl) or ((rl.count('"') % 2 == 0) and ("'" not in rl)):
                continue
            body_chk = rl.rstrip("\r\n")
            u_info = _find_line_unclosed_secret_open(body_chk)
            if u_info is None:
                continue
            k_rel, c_key, q_char = u_info
            abs_ks = ln_start + k_rel
            after_ln = ln_start + len(rl)
            close_pos = text.find(q_char, after_ln)
            if close_pos >= 0 and _HTML_CLOSE_ONLY_TAG_RE.search(text, after_ln, close_pos) is None:
                if abs_ks >= emit_pos:
                    chunks.append(text[emit_pos:abs_ks])
                    chunks.append(f"{c_key}=<redacted>")
                    emit_pos = close_pos + 1
                    pre_changed = True
        if pre_changed:
            chunks.append(text[emit_pos:n_len])
            work = "".join(chunks)
            if "\n" not in work and "\r" not in work:
                s_single, c_single = _redact_quoted_line(work)
                return (s_single, True) if c_single else (work, True)

    out_lines: list[str] = []
    any_chg = pre_changed
    for raw_ln in work.splitlines(keepends=True):
        body = raw_ln.rstrip("\r\n")
        ending = raw_ln[len(body) :]
        s_body, c_body = _redact_quoted_line(body)
        if c_body:
            any_chg = True
            out_lines.append(s_body + ending)
        else:
            out_lines.append(raw_ln)
    return ("".join(out_lines), True) if any_chg else (text, False)


def _sanitize_text_with_flag(text: str, *, depth: int = 0) -> tuple[str, bool]:
    if not text or depth > _MAX_SANITIZE_DEPTH:
        return text, False
    if not any(c in text for c in ("?", "&", "#", ";", "=", "%")):
        return text, False
    work, any_changed = _redact_quoted_secret_values(text, depth=depth)

    has_ws = bool(_WHITESPACE_RE.search(work))
    stripped_wrap = work.strip("\"'<>") if not has_ws else ""

    def _repl(m: re.Match[str]) -> str:
        nonlocal any_changed
        tok_s = m.group(0)
        is_whole = (not has_ws) and (tok_s == stripped_wrap)
        san, chg = _sanitize_single_word_token(tok_s, depth=depth, standalone=is_whole)
        if chg:
            any_changed = True
        return san

    out = _TOKEN_SCAN_RE.sub(_repl, work)
    return out, any_changed


def sanitize_url_for_remote(url: str) -> str:
    """Strip plain, multi-encoded, encoded-key, and fragment session/token/verifier/signature parameters."""
    if not url:
        return ""
    san, _ = _sanitize_text_with_flag(str(url), depth=0)
    return san


def sanitize_urls_in_text(text: str) -> str:
    """Redact plain, multi-encoded, encoded-key, and fragment sensitive parameters inside arbitrary text."""
    if not text:
        return ""
    san, _ = _sanitize_text_with_flag(str(text), depth=0)
    return san


_HTTP_SCHEME_RE = re.compile(r"(?:https?|ftp)://", re.I)
_LOCAL_FILE_EXT_PAT = (
    r"(?:json|txt|key|pem|p12|pfx|cer|crt|der|db|sqlite|sqlite3|log|lock|env|ini|cfg|conf|"
    r"toml|yaml|yml|bak|tmp|part|pdf|png|jpg|jpeg|docx|doc|hwp|hwpx|pptx|ppt|xlsx|xls|csv|"
    r"zip|tar|gz|py|sh|cmd|bat)"
)
_OS_ROOT_DIRS = frozenset(
    {
        "users",
        "home",
        "var",
        "tmp",
        "etc",
        "opt",
        "private",
        "volumes",
        "mnt",
        "root",
        "srv",
        "proc",
        "sys",
        "dev",
        "run",
        "usr",
        "library",
        "system",
        "applications",
        "programdata",
        "windows",
        "appdata",
        "program files",
        "program files (x86)",
    }
)
_POSIX_SEG_PAT = r"[A-Za-z0-9가-힣._\-\[\]()]+(?: +[A-Za-z0-9가-힣._\-\[\]()]+)*"
_POSIX_SEG_RE = re.compile(_POSIX_SEG_PAT)
_WEB_ENDPOINT_EXTS = frozenset(
    {"html", "htm", "xhtml", "shtml", "php", "jsp", "jspx", "asp", "aspx", "do", "action"}
)
_DOT_EXT_CHAIN_RE = re.compile(r"(?:\.[A-Za-z0-9가-힣_-]+)+")
_SEG_LOCAL_EXT_BOUNDARY_RE = re.compile(
    r"\." + _LOCAL_FILE_EXT_PAT + r"(?=$|[^A-Za-z0-9_-])",
    re.I,
)
_SINGLE_ROOT_LOCAL_FILE_RE = re.compile(
    r"(?:(?<![A-Za-z0-9._-])/|\\)(?:\.[A-Za-z0-9_-][A-Za-z0-9._-]*|"
    + _POSIX_SEG_PAT
    + r"\."
    + _LOCAL_FILE_EXT_PAT
    + r"(?:\.[A-Za-z0-9가-힣_-]{1,32})*)"
    + r"(?=$|[^A-Za-z0-9_-])",
    re.I,
)


def _replace_single_root_local_file(m: re.Match[str]) -> str:
    raw = m.group(0)
    s_full = m.string
    after_idx = m.end()
    if raw.lower() == "/openapi.json" and (
        after_idx >= len(s_full)
        or s_full[after_idx].isspace()
        or s_full[after_idx] in ('"', "'", "`", "<", ">", "?", "#", ",", ";", ":", ")", "]")
    ):
        return raw
    return "<local-path>"


def _segment_has_local_file_ext(seg_str: str, *, allow_openapi_root: bool) -> bool:
    if allow_openapi_root and seg_str.lower() == "openapi.json":
        return False
    cursor = 0
    n_seg = len(seg_str)
    while cursor < n_seg:
        m_ext = _SEG_LOCAL_EXT_BOUNDARY_RE.search(seg_str, cursor)
        if m_ext is None:
            break
        if m_ext.start() == 0:
            cursor = m_ext.end()
            continue
        tail_m = _DOT_EXT_CHAIN_RE.match(seg_str, m_ext.end())
        if tail_m is not None:
            last_ext = tail_m.group(0).rsplit(".", 1)[-1].lower()
            cursor = tail_m.end()
            if last_ext in _WEB_ENDPOINT_EXTS:
                continue
            return True
        return True
    return False


def _looks_like_adjacent_local_path(s: str, idx: int) -> bool:
    n = len(s)
    if idx >= n:
        return False
    c0 = s[idx]
    if c0 == "\\":
        return True
    if idx + 2 < n and c0.isalpha() and s[idx + 1] == ":" and s[idx + 2] in ("/", "\\"):
        return True
    if s[idx : idx + 12] == "<local-path>":
        return True
    if c0 != "/" or (idx + 1 < n and s[idx + 1] == "/"):
        return False

    pos = idx
    seg_index = 0
    while pos < n and s[pos] == "/":
        if pos + 1 < n and s[pos + 1] == "/":
            break
        m_seg = _POSIX_SEG_RE.match(s, pos + 1)
        if m_seg is None:
            break
        seg_str = m_seg.group(0)
        seg_end = m_seg.end()
        has_next_slash = (
            seg_end < n and s[seg_end] == "/" and (seg_end + 1 >= n or s[seg_end + 1] != "/")
        )

        if seg_index == 0 and has_next_slash and seg_str.lower() in _OS_ROOT_DIRS:
            if _POSIX_SEG_RE.match(s, seg_end + 1) is not None:
                return True
        if has_next_slash and " " in seg_str:
            if _POSIX_SEG_RE.match(s, seg_end + 1) is not None:
                return True
        if (
            seg_str.startswith(".")
            and len(seg_str) >= 2
            and (seg_str[1].isalnum() or seg_str[1] in ("_", "-"))
        ):
            return True
        if (not has_next_slash) or (" " in seg_str):
            if _segment_has_local_file_ext(
                seg_str, allow_openapi_root=(seg_index == 0 and not has_next_slash)
            ):
                return True
        if not has_next_slash:
            break

        pos = seg_end
        seg_index += 1
    return False


def _scan_http_url_path_end(s: str, url_start: int, scheme_end: int) -> int:
    """Scan an HTTP(S)/FTP URL authority+path span in strictly O(n) time without consuming outer delimiters or adjacent local paths."""
    n = len(s)
    i = scheme_end
    close_on_single_quote = url_start > 0 and s[url_start - 1] == "'"
    paren_depth = 0
    bracket_depth = 0
    seen_path_slash = False
    seen_authority_port = False

    while i < n:
        ch = s[i]
        if ch.isspace() or ch in ('"', "`", ">", "?", "#", "\\"):
            break
        if ch == "/":
            seen_path_slash = True
            i += 1
            continue
        if not seen_path_slash and bracket_depth == 0 and ch == ":":
            nxt = i + 1
            p_end = nxt
            while p_end < n and (p_end - nxt) < 6 and ("0" <= s[p_end] <= "9"):
                p_end += 1
            is_valid_port = (
                p_end > nxt
                and (p_end - nxt) <= 5
                and (not seen_authority_port)
                and (
                    p_end >= n
                    or s[p_end].isspace()
                    or s[p_end] in ("/", "\\", "?", "#", '"', "'", "`", "<", ">", ")", "]", ",", ";", ":")
                )
            )
            if is_valid_port:
                seen_authority_port = True
                i = p_end
                continue
            break
        if ch == "<":
            if s[i : i + 10].lower() == "<redacted>":
                i += 10
                continue
            break
        if ch == "'":
            if close_on_single_quote:
                break
            if (
                i + 1 >= n
                or s[i + 1].isspace()
                or s[i + 1] in ('"', "`", "<", ">", "?", "#", ",", ";", ")", "]", "\\")
            ):
                break
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            i += 1
            continue
        if ch == ")":
            if paren_depth == 0:
                break
            paren_depth -= 1
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            i += 1
            continue
        if ch == "]":
            if bracket_depth == 0:
                break
            bracket_depth -= 1
            i += 1
            continue
        if ch in (",", ";") or (ch == ":" and seen_path_slash):
            if _looks_like_adjacent_local_path(s, i + 1):
                break
            i += 1
            continue
        i += 1

    while i > scheme_end and s[i - 1] in ".,;:'":
        i -= 1
    return i


def _redact_local_paths_segment(seg: str) -> str:
    seg = re.sub(
        r"(?:(?<![A-Za-z0-9+.-])[A-Za-z]:(?:\\|/(?!/))|\\\\)[A-Za-z0-9가-힣._\-\\/\[\]()]+(?: +[A-Za-z0-9가-힣._\-\\/\[\]()]+)*",
        "<local-path>",
        seg,
    )
    seg = re.sub(
        r"(?:\\[A-Za-z0-9가-힣._\-\[\]()]+(?: +[A-Za-z0-9가-힣._\-\[\]()]+)*){2,}",
        "<local-path>",
        seg,
    )
    seg = re.sub(
        r"(?:/[A-Za-z0-9가-힣._\-\[\]()]+(?: +[A-Za-z0-9가-힣._\-\[\]()]+)*){2,}",
        "<local-path>",
        seg,
    )
    seg = _SINGLE_ROOT_LOCAL_FILE_RE.sub(_replace_single_root_local_file, seg)
    return seg


def _redact_local_paths_in_string(text: str) -> str:
    s = str(text or "")
    for known_p in (
        str(paths._real_user_home()),
        os.environ.get("SNU_DATA_DIR", ""),
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("XDG_DATA_HOME", ""),
    ):
        kp = (known_p or "").strip()
        if len(kp) > 3 and kp in s:
            s = s.replace(kp, "<local-path>")
    out_parts: list[str] = []
    pos = 0
    while True:
        m = _HTTP_SCHEME_RE.search(s, pos)
        if m is None:
            break
        if m.start() > pos:
            out_parts.append(_redact_local_paths_segment(s[pos : m.start()]))
        end_idx = _scan_http_url_path_end(s, m.start(), m.end())
        out_parts.append(s[m.start() : end_idx])
        pos = end_idx
    if pos < len(s):
        out_parts.append(_redact_local_paths_segment(s[pos:]))
    s = "".join(out_parts)
    return re.sub(r"(?:<local-path>[/\\]?)+", "<local-path>", s)


def error_text(exc: BaseException) -> str:
    """What to tell the student about an unexpected error: network failures in plain Korean,
    anything else as its own (already Korean) message."""
    import socket
    import ssl

    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "학교 서버 응답이 너무 늦어서 끝내지 못했어. 잠시 뒤 다시 해 줘."
    if isinstance(exc, ssl.SSLError):
        return "학교 서버와 보안 연결을 맺지 못했어. 잠시 뒤 다시 해 줘."
    if isinstance(exc, (ConnectionError, EOFError)):
        return "학교 서버와의 연결이 끊겼어. 잠시 뒤 다시 해 줘."
    return str(exc)


def sanitize_error_text(text: str) -> str:
    """Redact local filesystem paths (including macOS/Windows paths with spaces) and query tokens."""
    s = sanitize_urls_in_text(str(text or ""))
    s = _redact_local_paths_in_string(s)
    return s[:400]


def replace_nonfinite_floats(val: Any) -> Any:
    """Replace non-finite floats (`NaN`, `Infinity`, `-Infinity`) with `None` without mutating strings or JSON-RPC IDs."""
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, list):
        return [replace_nonfinite_floats(item) for item in val]
    if isinstance(val, dict):
        return {k: replace_nonfinite_floats(v) for k, v in val.items()}
    return val


def deep_sanitize_output(
    val: Any,
    *,
    strip_data_dir: bool = False,
    redact_error_paths: bool = False,
    _parent_key: str = "",
) -> Any:
    """Recursively redact sensitive URL parameters across all output dicts, lists, and strings."""
    if isinstance(val, float) and not math.isfinite(val):
        return None
    if isinstance(val, str):
        clean = sanitize_urls_in_text(val)
        if redact_error_paths and _parent_key in ("error", "message", "reason", "detail"):
            clean = _redact_local_paths_in_string(clean)
        return clean
    if isinstance(val, list):
        return [
            deep_sanitize_output(
                item,
                strip_data_dir=strip_data_dir,
                redact_error_paths=redact_error_paths,
                _parent_key=_parent_key,
            )
            for item in val
        ]
    if isinstance(val, dict):
        return {
            k: deep_sanitize_output(
                v,
                strip_data_dir=strip_data_dir,
                redact_error_paths=redact_error_paths,
                _parent_key=str(k),
            )
            for k, v in val.items()
            if not (strip_data_dir and k == "data_dir")
        }
    return val


def validate_tool_arguments(schema: dict[str, Any], arguments: Any) -> dict[str, Any]:
    """Runtime JSON Schema validator preventing type confusion (`submit: 'false'`, `arguments: null`)."""
    if not isinstance(arguments, dict):
        raise InputValidationError("도구 인자는 null이 아닌 JSON 객체(object)여야 해.")

    props = schema.get("properties") or {}
    required = schema.get("required") or []
    allow_extra = schema.get("additionalProperties", True)

    for req_key in required:
        if req_key not in arguments or arguments[req_key] is None:
            raise InputValidationError(f"필수 인자가 빠졌어: '{req_key}'")
        if isinstance(arguments[req_key], str) and not arguments[req_key].strip():
            raise InputValidationError(f"필수 문자열 인자가 비어 있어: '{req_key}'")

    if allow_extra is False:
        unknown = [k for k in arguments if k not in props]
        if unknown:
            raise InputValidationError(f"알 수 없는 인자가 포함됐어: {', '.join(unknown)}")

    validated: dict[str, Any] = {}
    for key, pspec in props.items():
        if key not in arguments:
            if "default" in pspec:
                validated[key] = pspec["default"]
            continue
        val = arguments[key]
        expected_type = pspec.get("type")
        if val is None:
            raise InputValidationError(
                f"'{key}' 인자에는 null 값을 사용할 수 없어(생략하거나 {expected_type} 값을 지정해 줘)."
            )

        if expected_type == "boolean":
            if not isinstance(val, bool):
                raise InputValidationError(f"'{key}' 인자는 불리언(true/false)이어야 해.")
        elif expected_type == "integer":
            if not isinstance(val, int) or isinstance(val, bool):
                raise InputValidationError(f"'{key}' 인자는 정수(integer)여야 해.")
            if "minimum" in pspec and val < pspec["minimum"]:
                raise InputValidationError(f"'{key}' 값은 {pspec['minimum']} 이상이어야 해.")
            if "maximum" in pspec and val > pspec["maximum"]:
                raise InputValidationError(f"'{key}' 값은 {pspec['maximum']} 이하여야 해.")
        elif expected_type == "array":
            if not isinstance(val, list):
                raise InputValidationError(f"'{key}' 인자는 목록(array)이어야 해.")
            if len(val) > pspec.get("maxItems", 50):
                raise InputValidationError(f"'{key}' 항목은 {pspec.get('maxItems', 50)}개 이하여야 해.")
            item_spec = pspec.get("items") or {}
            if item_spec.get("type") == "string":
                for it in val:
                    if not isinstance(it, str) or len(it) > item_spec.get("maxLength", 4096):
                        raise InputValidationError(f"'{key}'의 항목은 길이 제한 안의 문자열이어야 해.")
        elif expected_type == "string":
            if not isinstance(val, str):
                raise InputValidationError(f"'{key}' 인자는 문자열(string)이어야 해.")
            if len(val) > pspec.get("maxLength", 4096):
                raise InputValidationError(f"'{key}' 문자열 길이가 허용 한도를 넘었어.")
            if "enum" in pspec and val not in pspec["enum"]:
                raise InputValidationError(
                    f"'{key}' 값은 {pspec['enum']} 중 하나여야 해."
                )

        validated[key] = val
    return validated
