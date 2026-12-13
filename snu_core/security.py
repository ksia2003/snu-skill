"""
Security, SSRF protection, path sandboxing, and runtime JSON Schema input validation.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import paths


class InputValidationError(ValueError):
    """Raised when tool input arguments violate the declared JSON Schema."""


class SecurityPolicyError(PermissionError):
    """Raised when a URL or file path violates security boundaries."""


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_external_url(url: str) -> str:
    """Ensure URL is public HTTP(S) and does not resolve to loopback/private/link-local IPs."""
    raw = (url or "").strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise SecurityPolicyError("외부 주소는 http:// 또는 https:// 형식만 허용돼.")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        raise SecurityPolicyError("로컬 또는 내부망 호스트 주소는 접근할 수 없어.")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host)
        if _is_forbidden_ip(host):
            raise SecurityPolicyError("사설망·루프백·메타데이터 IP 주소는 접근할 수 없어.")
        return raw
    except ValueError:
        pass

    # DNS resolution check against SSRF / DNS rebinding to private networks
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise SecurityPolicyError(f"호스트 주소를 확인할 수 없어 ({host}): {e}") from e

    if not infos:
        raise SecurityPolicyError(f"호스트 주소를 해석할 수 없어: {host}")
    for info in infos:
        ip_str = info[4][0]
        if _is_forbidden_ip(ip_str):
            raise SecurityPolicyError(f"내부망 IP({ip_str})로 연결되는 주소는 차단돼.")
    return raw


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every redirect target against SSRF and strips credentials across origins."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_new = urllib.parse.urljoin(req.full_url, newurl)
        validate_external_url(abs_new)
        new_req = super().redirect_request(req, fp, code, msg, headers, abs_new)
        if new_req is None:
            return None
        old_origin = urllib.parse.urlparse(req.full_url)[:2]
        new_origin = urllib.parse.urlparse(abs_new)[:2]
        if old_origin != new_origin:
            for sensitive in ("Authorization", "authorization", "Cookie", "cookie"):
                new_req.headers.pop(sensitive, None)
                new_req.unredirected_hdrs.pop(sensitive, None)
        return new_req


def resolve_pdf_input_target(target: str, *, allow_arbitrary_local: bool = False) -> Path | None:
    """Resolve `target` to a local PDF Path if allowed, or return None if it is a record_id/URL."""
    t = (target or "").strip()
    if not t:
        raise InputValidationError("대상(target) 값이 비어 있어.")
    if t.startswith(("http://", "https://")):
        validate_external_url(t)
        return None

    # Allow basename lookup inside downloads_dir() (safe for remote MCP & OpenAPI too)
    dl_root = paths.downloads_dir().resolve()
    if "/" not in t and "\\" not in t and t.lower().endswith(".pdf"):
        in_dl = (dl_root / t).resolve()
        if in_dl.is_relative_to(dl_root) and in_dl.is_file():
            return in_dl

    cand = Path(t).expanduser()
    if cand.exists():
        resolved = cand.resolve()
        if resolved.is_relative_to(dl_root) and resolved.is_file() and resolved.suffix.lower() == ".pdf":
            return resolved
        if not allow_arbitrary_local:
            raise SecurityPolicyError(
                "원격 도구 호출에서는 임의의 로컬 파일 경로에 접근할 수 없어. "
                "도서관 자료 ID, 공개 URL, 또는 다운로드 폴더 안의 PDF 파일명만 지정해 줘."
            )
        if not resolved.is_file() or resolved.suffix.lower() != ".pdf":
            raise SecurityPolicyError("로컬 파일은 `.pdf` 파일만 열람할 수 있어.")
        # Never allow reading inside private data_dir outside downloads/
        data_root = paths.get_data_dir().resolve()
        if resolved.is_relative_to(data_root) and not resolved.is_relative_to(dl_root):
            raise SecurityPolicyError("인증 보호 폴더의 파일은 열람할 수 없어.")
        return resolved

    # If it looks like a filesystem path rather than a Primo record_id, fail clearly
    if t.startswith(("/", "./", "../", "~")) or "\\" in t:
        raise SecurityPolicyError("지정한 PDF 파일을 찾을 수 없거나 접근이 허용되지 않아.")
    return None


def validate_cli_pdf_output_path(out_path: str) -> Path:
    resolved = Path(out_path).expanduser().resolve()
    if resolved.suffix.lower() != ".pdf":
        raise SecurityPolicyError("저장 파일 경로는 반드시 `.pdf` 확장자여야 해.")
    for part in resolved.parts:
        if part.startswith(".") and part not in (".", ".."):
            raise SecurityPolicyError("숨김 폴더나 설정 파일 경로에는 저장할 수 없어.")
    data_root = paths.get_data_dir().resolve()
    dl_root = paths.downloads_dir().resolve()
    if resolved.is_relative_to(data_root) and not resolved.is_relative_to(dl_root):
        raise SecurityPolicyError("인증 데이터 폴더 내부에는 직접 저장할 수 없어.")
    return resolved


def validate_tool_arguments(schema: dict[str, Any], arguments: Any) -> dict[str, Any]:
    """Runtime JSON Schema validator preventing type confusion (e.g. `submit: 'false'` -> True)."""
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise InputValidationError("도구 인자는 JSON 객체(object)여야 해.")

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
        if key not in arguments or arguments[key] is None:
            if "default" in pspec:
                validated[key] = pspec["default"]
            continue
        val = arguments[key]
        expected_type = pspec.get("type")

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
