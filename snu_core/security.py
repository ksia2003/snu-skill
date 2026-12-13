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
import os
import re
import socket
import ssl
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
        raise SecurityPolicyError(f"호스트 주소를 확인할 수 없어 ({h}): {e}") from e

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


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every redirect target against SSRF, blocks auth downgrades, and strips cross-origin secrets."""

    def __init__(self, *, require_https: bool = False) -> None:
        super().__init__()
        self._require_https = require_https

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_new = urllib.parse.urljoin(req.full_url, newurl)
        validate_external_url(abs_new)
        old_orig = _normalized_origin(req.full_url)
        new_orig = _normalized_origin(abs_new)
        if old_orig[0] == "https" and new_orig[0] != "https":
            if self._require_https or _req_has_header_ci(
                req, {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"}
            ):
                raise SecurityPolicyError("인증 또는 세션 헤더가 포함된 요청은 비보안 http:// 주소로 리디렉션할 수 없어.")
        if self._require_https and new_orig[0] != "https":
            raise SecurityPolicyError("인증된 세션에서는 https:// 리디렉션만 허용돼.")
        new_req = super().redirect_request(req, fp, code, msg, headers, abs_new)
        if new_req is None:
            return None
        if old_orig != new_orig:
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for k in [hk for hk in hdr_dict if hk.lower() in _SENSITIVE_REDIRECT_HEADERS]:
                    hdr_dict.pop(k, None)
        return new_req


def build_safe_opener(
    *extra_handlers: urllib.request.BaseHandler,
    require_https: bool = False,
) -> urllib.request.OpenerDirector:
    """Build DNS-pinned opener with implicit OS/environment proxies disabled (prevents Bearer proxy leaks)."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        SafeHTTPHandler(forbid_http=require_https),
        SafeHTTPSHandler(),
        SafeRedirectHandler(require_https=require_https),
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
_INLINE_WS_OR_ENC_PAT = r"(?:[^\S\r\n]|%(?:25)*(?:20|09|c2%(?:25)*a0))*"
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


def _match_key_before_quote(s: str) -> re.Match[str] | None:
    if not s or ("=" not in s and "%" not in s):
        return None
    s_trim = s.rstrip()
    if not s_trim or (not s_trim.endswith("=") and "%" not in s_trim):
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


def _is_unopened_unit_or_contraction_quote(text: str, pos: int, limit: int) -> bool:
    """True when `text[pos]` (encountered outside quotes) is a contraction `'t` or numeric unit mark `24\"` / `5'11\"`."""
    if pos <= 0:
        return False
    ch = text[pos]
    prev_ch = text[pos - 1]
    if _PCT_HEX_END_RE.search(text[max(0, pos - 3) : pos]):
        return False
    if ch == '"':
        # For `"`: ONLY ASCII digits followed by end-of-line, whitespace, or closing/clause punctuation (`24" monitor`)
        if prev_ch.isascii() and prev_ch.isdigit():
            if pos + 1 >= limit:
                return True
            next_ch = text[pos + 1]
            return next_ch.isspace() or next_ch in (",", ";", ")", "]", "}", ".", "!", "?", ">", "<")
        return False
    if ch == "'":
        if prev_ch.isascii() and prev_ch.isdigit():
            if pos + 1 >= limit:
                return True
            next_ch = text[pos + 1]
            return (
                next_ch.isspace()
                or next_ch in (",", ";", ")", "]", "}", ".", "!", "?", ">", "<")
                or (next_ch.isascii() and next_ch.isdigit())
            )
        if (prev_ch.isascii() and prev_ch.isalpha()) or prev_ch in ("_", ")", "]"):
            if pos + 1 >= limit:
                return True
            next_ch = text[pos + 1]
            if next_ch.isspace() or next_ch in (",", ";", ")", "]", "}", ".", "!", "?", ">", "<"):
                return True
            if prev_ch.isascii() and prev_ch.isalpha() and next_ch.isascii() and next_ch.isalpha():
                k = pos + 2
                while k < limit and text[k].isascii() and text[k].isalpha():
                    k += 1
                if k >= limit or text[k].isspace() or text[k] in (",", ";", "!", "?", ")", "]", "}", ">", "<", '"'):
                    return True
                if text[k] in (".", ":") and (k + 1 >= limit or text[k + 1].isspace() or text[k + 1] == '"'):
                    return True
        return False
    return False


def _unclosed_quote_on_segment(
    text: str,
    start: int,
    line_end: int,
    ch: str,
    memo: dict[tuple[int, str], int],
) -> int:
    """Return 1 if pairing `ch` left-to-right from `start..line_end` leaves an unclosed quote, else 0 (memoized O(n))."""
    key = (start, ch)
    if key in memo:
        return memo[key]
    visited: list[tuple[int, str]] = []
    p = start
    result = 0
    while p < line_end:
        cur_key = (p, ch)
        if cur_key in memo:
            result = memo[cur_key]
            break
        visited.append(cur_key)
        q = text.find(ch, p, line_end)
        if q < 0:
            result = 0
            break
        if _is_unopened_unit_or_contraction_quote(text, q, line_end):
            p = q + 1
            continue
        q_close = text.find(ch, q + 1, line_end)
        if q_close < 0:
            result = 1
            break
        p = q_close + 1
    for vk in visited:
        memo[vk] = result
    memo[key] = result
    return result


def _redact_quoted_secret_values(text: str, *, depth: int = 0) -> tuple[str, bool]:
    """Left-to-right O(n) quote-span scanner distinguishing opening vs closing quotes, units, and contractions."""
    if depth > _MAX_SANITIZE_DEPTH:
        return text, False
    if ('"' not in text and "'" not in text) or ("=" not in text and "%" not in text):
        return text, False

    n = len(text)
    i = 0
    last_emit = 0
    chunks: list[str] = []
    changed = False
    cur_line_end = -1
    unclosed_memo: dict[tuple[int, str], int] = {}

    while i < n:
        qm_open = _QUOTE_CHAR_RE.search(text, i)
        if qm_open is None:
            break
        i = qm_open.start()
        if i > cur_line_end:
            nl_n = text.find("\n", i)
            nl_r = text.find("\r", i)
            le = n
            if nl_n >= 0 and nl_n < le:
                le = nl_n
            if nl_r >= 0 and nl_r < le:
                le = nl_r
            cur_line_end = le
            unclosed_memo.clear()

        ch = text[i]
        if _is_unopened_unit_or_contraction_quote(text, i, cur_line_end):
            i += 1
            continue

        close_j = text.find(ch, i + 1, cur_line_end)
        if close_j < 0:
            i += 1
            continue
        interior = text[i + 1 : close_j]

        q3 = text.find(ch, close_j + 1, cur_line_end)
        val_span = text[close_j + 1 : q3] if q3 >= 0 else ""
        q3_opened_by_eq = bool(val_span) and (_match_key_before_quote(val_span[-160:]) is not None)

        win_start = max(last_emit, i - 160)
        tail = text[win_start:i]
        km = _match_key_before_quote(tail)
        if km is not None:
            raw_key, key_start = _trim_leading_encoded_ws_prefix(km.group(1), win_start + km.start(1))
            before_key_ch = text[key_start - 1] if key_start > 0 else ""
            norm_k = _unquote_bounded(raw_key, 6).strip().lower()
            html_amp = "amp;" if norm_k.startswith("amp;") else ""
            lookup_k = norm_k[4:] if html_amp else norm_k
            should_redact = (
                lookup_k in _HIGH_CONFIDENCE_SECRET_PARAM_SET
                or (lookup_k in _PROSE_AMBIGUOUS_PARAM_KEYS and before_key_ch in ("?", "&", "#", ";"))
            )
            if should_redact:
                # Guard against parity-shifted closing quote of `"password="` / `" x password="` followed by `key="SECRET"`
                if (
                    q3 >= 0
                    and interior
                    and interior[0].isspace()
                    and _match_key_before_quote(interior[-160:]) is not None
                    and (
                        q3 == close_j + 1
                        or (
                            not text[close_j + 1].isspace()
                            and text[close_j + 1] not in (",", ";", ":", ".", ")", "]", "}", ">", "!", "?")
                            and not q3_opened_by_eq
                        )
                    )
                ):
                    i += 1
                    continue
                chunks.append(text[last_emit:key_start])
                chunks.append(f"{html_amp}{lookup_k}=<redacted>")
                changed = True
                i = close_j + 1
                last_emit = i
                continue

        if q3 >= 0:
            if ("=" in interior or "%" in interior) and _WHITESPACE_RE.search(interior):
                im = _match_key_before_quote(interior[-160:])
                if im is not None:
                    # S1: `q2..q3` is directly a `key="value"` pair (e.g. `stray " https://.../?password="TEST"`)
                    if q3 == close_j + 1 or (
                        not text[close_j + 1].isspace()
                        and text[close_j + 1] not in (",", ";", ":", ".", ")", "]", "}", ">", "!", "?")
                        and not q3_opened_by_eq
                    ):
                        i += 1
                        continue
                    # S2: `q2..q3` is a `secret_key=" value"` pair starting with leading whitespace inside the quote
                    im_base = max(0, len(interior) - 160)
                    im_raw_k, im_k_pos = _trim_leading_encoded_ws_prefix(im.group(1), im_base + im.start(1))
                    im_before_ch = interior[im_k_pos - 1] if im_k_pos > 0 else ""
                    im_norm = _unquote_bounded(im_raw_k, 6).strip().lower()
                    im_lookup = im_norm[4:] if im_norm.startswith("amp;") else im_norm
                    im_is_secret = (
                        im_lookup in _HIGH_CONFIDENCE_SECRET_PARAM_SET
                        or (im_lookup in _PROSE_AMBIGUOUS_PARAM_KEYS and im_before_ch in ("?", "&", "#", ";"))
                    )
                    if (
                        im_is_secret
                        and q3 > close_j + 1
                        and not text[q3 - 1].isspace()
                        and text[q3 - 1] not in ("=", "(", "[", "{", ":", ";", ",", "<")
                        and (
                            q3 + 1 >= cur_line_end
                            or text[q3 + 1].isspace()
                            or text[q3 + 1] in (",", ";", ":", ".", ")", "]", "}", ">", "!", "?")
                        )
                        and _unclosed_quote_on_segment(text, i, cur_line_end, ch, unclosed_memo) == 1
                        and _unclosed_quote_on_segment(text, i + 1, cur_line_end, ch, unclosed_memo) == 0
                    ):
                        i += 1
                        continue

            # S3: Spaced stray quote (`" ...`) before an opening quote glued to content (` "안내문"`, ` "password="`, ` 주소"https://..."`)
            if (
                km is None
                and close_j > i + 1
                and text[i + 1].isspace()
                and q3 > close_j + 1
                and not text[close_j + 1].isspace()
                and text[close_j + 1] not in (",", ";", ":", ".", ")", "]", "}", ">", "!", "?", "<")
                and (text[close_j - 1].isspace() or not q3_opened_by_eq)
            ):
                i += 1
                continue

        other_q = "'" if ch == '"' else '"'
        if other_q in interior and ("=" in interior or "%" in interior):
            san_in, in_chg = _redact_quoted_secret_values(interior, depth=depth + 1)
            if in_chg:
                chunks.append(text[last_emit : i + 1])
                chunks.append(san_in)
                chunks.append(ch)
                changed = True
                i = close_j + 1
                last_emit = i
                continue

        i = close_j + 1

    if not changed:
        return text, False
    chunks.append(text[last_emit:])
    return "".join(chunks), True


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
    s = re.sub(
        r"(?:[A-Za-z]:[/\\]|\\\\)[A-Za-z0-9가-힣._\-\\/\[\]()]+(?: [A-Za-z0-9가-힣._\-\\/\[\]()]+)*",
        "<local-path>",
        s,
    )
    s = re.sub(
        r"(?<!:)(?:/[A-Za-z0-9가-힣._\-\[\]()]+(?: [A-Za-z0-9가-힣._\-\[\]()]+)*){2,}",
        "<local-path>",
        s,
    )
    return re.sub(r"(?:<local-path>[/\\]?)+", "<local-path>", s)


def sanitize_error_text(text: str) -> str:
    """Redact local filesystem paths (including macOS/Windows paths with spaces) and query tokens."""
    s = sanitize_urls_in_text(str(text or ""))
    s = _redact_local_paths_in_string(s)
    return s[:400]


def deep_sanitize_output(
    val: Any,
    *,
    strip_data_dir: bool = False,
    redact_error_paths: bool = False,
    _parent_key: str = "",
) -> Any:
    """Recursively redact sensitive URL parameters across all output dicts, lists, and strings."""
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
