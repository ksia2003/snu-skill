"""
Universal MCP & OpenAPI Website AI Connector Server (`snu_core.mcp_server`).

Hardened in Round 3:
- `sign_media_file` and `verify_media_signature` both call `security.validate_safe_media_relpath_syntax`
  so signed file URLs are guaranteed 1:1 verifiable with zero character-set divergence.
- `run_stdio_mcp` tracks the negotiated `protocolVersion` and rejects JSON-RPC batch arrays
  when `2025-06-18` was negotiated (matching Streamable HTTP behavior).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__, auth, paths, security, toolref
from .registry import ACCESS_MODES, TOOL_MAP, TOOLS, ToolSpec, is_tool_allowed_in_mode

SUPPORTED_STDIO_MCP_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SUPPORTED_HTTP_MCP_VERSIONS = ("2025-06-18", "2025-03-26")
DEFAULT_HTTP_MCP_VERSION = "2025-06-18"
DEFAULT_STDIO_MCP_VERSION = "2025-06-18"

MAX_HTTP_BODY_BYTES = 1_048_576          # 1 MiB max JSON request body
MAX_STDIO_LINE_BYTES = 4 * 1024 * 1024   # 4 MiB max stdio JSON-RPC line
OPENAI_ACTION_MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB official GPT Actions per-file limit
SIGNED_FILE_TTL_SEC = 3600               # 1 hour expiry on signed media URLs
MAX_CONCURRENT_HTTP_REQUESTS = 12
HTTP_SOCKET_TIMEOUT_SEC = 30.0

TRUSTED_WEB_AI_ORIGINS = {
    "https://claude.ai",
    "https://chatgpt.com",
    "https://chat.openai.com",
}


def _resolve_effective_access_mode(access_mode: str = "full", read_only_mode: bool = False) -> str:
    if access_mode not in ACCESS_MODES:
        raise ValueError(f"알 수 없는 access_mode야: {access_mode!r} (허용: {ACCESS_MODES})")
    if read_only_mode and access_mode == "full":
        return "personal-read"
    return access_mode


def get_or_create_connector_secrets(*, rotate: bool = False) -> dict[str, str]:
    sf = paths.connector_secret_file()
    env_tok = os.environ.get("SNU_CONNECTOR_TOKEN", "").strip()
    with paths.file_lock(paths.connector_secret_lock_file()):
        existing = None if rotate else paths.read_private_json(sf)
        if existing and existing.get("bearer_token") and existing.get("file_secret"):
            out = {
                "bearer_token": str(existing["bearer_token"]),
                "file_secret": str(existing["file_secret"]),
            }
        else:
            out = {
                "bearer_token": secrets.token_urlsafe(32),
                "file_secret": secrets.token_hex(32),
            }
            paths.write_private_json(sf, out)

    if env_tok:
        out = {**out, "bearer_token": env_tok, "env_override": "1"}
    return out


class _LiveSecretStore:
    """Reloads `connector_secret.json` whenever its `mtime_ns` changes on disk."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._mtime_ns: int = -1
        self._bearer_bytes: bytes = b""
        self._file_secret: str = ""
        self.refresh(force=True)

    def refresh(self, *, force: bool = False) -> tuple[bytes, str]:
        sf = paths.connector_secret_file()
        try:
            cur_mtime = sf.stat().st_mtime_ns
        except OSError:
            cur_mtime = -1

        with self._lock:
            if not force and cur_mtime != -1 and cur_mtime == self._mtime_ns and self._bearer_bytes:
                return self._bearer_bytes, self._file_secret
            sec = get_or_create_connector_secrets(rotate=False)
            try:
                self._mtime_ns = sf.stat().st_mtime_ns
            except OSError:
                self._mtime_ns = -1
            self._bearer_bytes = sec["bearer_token"].encode("utf-8")
            self._file_secret = sec["file_secret"]
            return self._bearer_bytes, self._file_secret


def sign_media_file(target_fp: Path, secret: str, exp_ts: int) -> tuple[str, str] | None:
    if not paths.is_safe_media_file(target_fp):
        return None
    data_root = paths.get_data_dir()
    resolved = target_fp.resolve()
    rel = resolved.relative_to(data_root).as_posix()
    try:
        clean_rel = security.validate_safe_media_relpath_syntax(rel)
    except security.SecurityPolicyError:
        return None
    mtime_ns = resolved.stat().st_mtime_ns
    payload = f"{clean_rel}:{exp_ts}:{mtime_ns}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()[:28]
    return clean_rel, sig


def verify_media_signature(rel_path: str, exp_str: str, sig: str, secret: str) -> Path | None:
    if not sig or not re.fullmatch(r"[0-9a-f]{28}", sig):
        return None
    try:
        exp_ts = int(exp_str)
    except ValueError:
        return None
    if exp_ts < int(time.time()):
        return None
    try:
        clean_rel = security.validate_safe_media_relpath_syntax(rel_path)
    except security.SecurityPolicyError:
        return None

    data_root = paths.get_data_dir()
    candidate = data_root / clean_rel
    if not paths.is_safe_media_file(candidate):
        return None
    computed = sign_media_file(candidate, secret, exp_ts)
    if computed is None:
        return None
    _, expected_sig = computed
    if hmac.compare_digest(sig.encode("ascii"), expected_sig.encode("ascii")):
        return candidate.resolve()
    return None


def sanitize_remote_result(
    result: dict[str, Any],
    *,
    base_url: str = "",
    file_secret: str = "",
    include_openai_files: bool = False,
) -> dict[str, Any]:
    """Recursively redact sensitive URL tokens/paths and attach expiring signed media URLs if remote."""
    raw_pdf_path = result.get("pdf_path") if isinstance(result.get("pdf_path"), str) else None
    raw_file_path = result.get("file_path") if isinstance(result.get("file_path"), str) else None
    raw_images = list(result.get("images")) if isinstance(result.get("images"), list) else None

    out = security.deep_sanitize_output(
        toolref.render_data(dict(result), "mcp"),
        strip_data_dir=bool(base_url),
        redact_error_paths=bool(base_url),
    )
    assert isinstance(out, dict)
    exp_ts = int(time.time()) + SIGNED_FILE_TTL_SEC

    def _make_url(p_str: str) -> tuple[str | None, Path | None]:
        if not base_url or not file_secret:
            return None, None
        fp = Path(p_str)
        signed = sign_media_file(fp, file_secret, exp_ts)
        if not signed:
            return None, None
        rel, sig = signed
        return f"{base_url.rstrip('/')}/files/{exp_ts}/{sig}/{urllib.parse.quote(rel)}", fp

    openai_files: list[str] = []
    if raw_pdf_path is not None:
        u, pdf_fp = _make_url(raw_pdf_path)
        if u and pdf_fp is not None:
            out["pdf_download_url"] = u
            out["url_expires_at"] = exp_ts
            try:
                if pdf_fp.stat().st_size <= OPENAI_ACTION_MAX_FILE_BYTES:
                    openai_files.append(u)
            except OSError:
                pass
        if base_url:
            out.pop("pdf_path", None)

    if raw_file_path is not None:
        u_f, file_fp = _make_url(raw_file_path)
        if u_f and file_fp is not None:
            out["file_download_url"] = u_f
            out["url_expires_at"] = exp_ts
            try:
                if file_fp.stat().st_size <= OPENAI_ACTION_MAX_FILE_BYTES and u_f not in openai_files:
                    openai_files.append(u_f)
            except OSError:
                pass
        if base_url:
            out.pop("file_path", None)
            # the same server path is often also given as `path` for the CLI; don't send it remotely
            if out.get("path") == raw_file_path:
                out.pop("path", None)

    if raw_images is not None:
        img_urls = []
        for p in raw_images:
            if isinstance(p, str):
                u, _ = _make_url(p)
                if u:
                    img_urls.append(u)
        if img_urls:
            out["image_urls"] = img_urls
            out["url_expires_at"] = exp_ts
        if base_url:
            out.pop("images", None)

    if include_openai_files and openai_files:
        out["openaiFileResponse"] = openai_files[:10]
    return out


def _active_tools(*, access_mode: str = "full", read_only_mode: bool = False) -> list[ToolSpec]:
    mode = _resolve_effective_access_mode(access_mode, read_only_mode)
    return [t for t in TOOLS if is_tool_allowed_in_mode(t, mode)]


def build_mcp_tool_list(*, access_mode: str = "full", read_only_mode: bool = False) -> list[dict[str, Any]]:
    return [
        {
            "name": t.name,
            "description": f"{t.summary} - {t.description}",
            "inputSchema": t.schema,
            "annotations": {
                "title": t.summary,
                "readOnlyHint": t.read_only,
                "destructiveHint": t.destructive,
                "openWorldHint": True,
            },
        }
        for t in _active_tools(access_mode=access_mode, read_only_mode=read_only_mode)
    ]


def _is_valid_jsonrpc_id(val: Any) -> bool:
    return (not isinstance(val, bool)) and isinstance(val, (str, int))


def handle_jsonrpc_message(
    msg: Any,
    *,
    is_http: bool = False,
    base_url: str = "",
    file_secret: str = "",
    access_mode: str = "full",
    read_only_mode: bool = False,
) -> dict[str, Any] | None:
    mode = _resolve_effective_access_mode(access_mode, read_only_mode)

    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        safe_id = msg.get("id") if isinstance(msg, dict) and _is_valid_jsonrpc_id(msg.get("id")) else None
        return {
            "jsonrpc": "2.0",
            "id": safe_id,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 message"},
        }

    if ("result" in msg or "error" in msg) and "method" not in msg:
        if "id" not in msg:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC response: missing id"},
            }
        rid = msg["id"]
        if isinstance(rid, bool) or (rid is not None and not isinstance(rid, (str, int))):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC response id"},
            }
        return None

    is_notification = "id" not in msg
    req_id: str | int | None = None
    if not is_notification:
        raw_id = msg["id"]
        if not _is_valid_jsonrpc_id(raw_id):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Invalid JSON-RPC request id (must be string or integer, not null/boolean)",
                },
            }
        req_id = raw_id

    method = msg.get("method")
    if not isinstance(method, str) or not method.strip():
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Missing or invalid 'method' string"},
        }

    params = msg.get("params")
    if params is not None and not isinstance(params, dict):
        if is_notification:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "'params' must be an object"},
        }
    params = params or {}

    if is_notification:
        return None

    try:
        if method == "initialize":
            client_ver = str(params.get("protocolVersion") or "")
            supported = SUPPORTED_HTTP_MCP_VERSIONS if is_http else SUPPORTED_STDIO_MCP_VERSIONS
            default_ver = DEFAULT_HTTP_MCP_VERSION if is_http else DEFAULT_STDIO_MCP_VERSION
            chosen = client_ver if client_ver in supported else default_ver
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": chosen,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "snu-skill", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": build_mcp_tool_list(access_mode=mode)},
            }

        if method == "tools/call":
            tname = params.get("name")
            if not isinstance(tname, str) or not tname:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Missing tool 'name' string"},
                }
            spec = TOOL_MAP.get(tname)
            if spec is None or not is_tool_allowed_in_mode(spec, mode):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": "Unknown or disabled tool",
                    },
                }
            try:
                raw_args = {} if "arguments" not in params else params["arguments"]
                validated_args = security.validate_tool_arguments(spec.schema, raw_args)
            except security.InputValidationError as ve:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": security.sanitize_error_text(toolref.for_mcp(str(ve)))},
                }

            try:
                raw_res = spec.handler(validated_args)
                is_tool_error = bool(isinstance(raw_res, dict) and raw_res.get("ok") is False)
                image_files = list(raw_res.get("images") or []) if spec.returns_images else []
                cleaned = sanitize_remote_result(
                    raw_res,
                    base_url=(base_url if is_http else ""),
                    file_secret=(file_secret if is_http else ""),
                )
                content_blocks: list[dict[str, Any]] = [
                    {"type": "text", "text": json.dumps(cleaned, ensure_ascii=False, allow_nan=False, indent=2)}
                ]
                for img_p in image_files[:6]:
                    fp = Path(img_p)
                    mime = _image_mime(fp) if paths.is_safe_media_file(fp) else None
                    if mime and fp.stat().st_size <= 4 * 1024 * 1024:
                        b64 = base64.b64encode(fp.read_bytes()).decode("ascii")
                        content_blocks.append(
                            {"type": "image", "data": b64, "mimeType": mime}
                        )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"isError": is_tool_error, "content": content_blocks},
                }
            except auth.BrowserUnavailableError as be:
                err_txt = security.sanitize_error_text(toolref.for_mcp(str(be)))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[브라우저 문제] {err_txt}"}],
                    },
                }
            except auth.AuthRequiredError as ae:
                err_txt = security.sanitize_error_text(toolref.for_mcp(str(ae)))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[재로그인 필요] {err_txt}"}],
                    },
                }
            except (security.SecurityPolicyError, security.InputValidationError) as se:
                err_txt = security.sanitize_error_text(toolref.for_mcp(str(se)))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[요청 거부] {err_txt}"}],
                    },
                }
            except Exception as te:
                err_txt = security.sanitize_error_text(toolref.for_mcp(security.error_text(te)))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[도구 실행 오류] {type(te).__name__}: {err_txt}"}],
                    },
                }

        if method in ("resources/list", "prompts/list"):
            key = "resources" if method.startswith("resources") else "prompts"
            return {"jsonrpc": "2.0", "id": req_id, "result": {key: []}}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": "Method not found",
            },
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": f"Internal error: {type(exc).__name__}"},
        }


def run_stdio_mcp(*, access_mode: str = "full", read_only_mode: bool = False) -> int:
    """Standard MCP stdio server using explicit UTF-8 byte streams (Windows CP949-safe)."""
    mode = _resolve_effective_access_mode(access_mode, read_only_mode)
    in_buf = sys.stdin.buffer
    out_buf = sys.stdout.buffer
    negotiated_version = ""

    def _write_obj(obj: Any) -> None:
        # last stop before the wire: no tool-reference marks may leave the server unrendered
        safe_obj = security.replace_nonfinite_floats(toolref.render_data(obj, "mcp", skip_keys=toolref.PROTOCOL_KEYS))
        out_buf.write((json.dumps(safe_obj, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8", "replace"))
        out_buf.flush()

    while True:
        raw_bytes = in_buf.readline(MAX_STDIO_LINE_BYTES + 1)
        if not raw_bytes:
            break
        if len(raw_bytes) > MAX_STDIO_LINE_BYTES and not raw_bytes.endswith(b"\n"):
            while True:
                extra = in_buf.readline(MAX_STDIO_LINE_BYTES)
                if not extra or extra.endswith(b"\n"):
                    break
            _write_obj(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Request line exceeded 4 MiB limit"},
                }
            )
            continue

        line = raw_bytes.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError, MemoryError):
            _write_obj(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON"},
                }
            )
            continue

        if isinstance(msg, list):
            if negotiated_version == "2025-06-18":
                _write_obj(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32600,
                            "message": "JSON-RPC batch arrays are not supported in MCP 2025-06-18",
                        },
                    }
                )
                continue
            if not msg:
                _write_obj({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Empty batch"}})
                continue
            responses = []
            for m in msg:
                r = handle_jsonrpc_message(m, is_http=False, access_mode=mode)
                if (
                    isinstance(m, dict)
                    and m.get("method") == "initialize"
                    and isinstance(r, dict)
                    and isinstance(r.get("result"), dict)
                ):
                    negotiated_version = str(r["result"].get("protocolVersion") or "")
                if r is not None:
                    responses.append(r)
            if responses:
                _write_obj(responses)
        else:
            resp = handle_jsonrpc_message(msg, is_http=False, access_mode=mode)
            if (
                isinstance(msg, dict)
                and msg.get("method") == "initialize"
                and isinstance(resp, dict)
                and isinstance(resp.get("result"), dict)
            ):
                negotiated_version = str(resp["result"].get("protocolVersion") or "")
            if resp is not None:
                _write_obj(resp)
    return 0


def build_openapi_spec(
    server_url: str,
    *,
    require_auth: bool = True,
    access_mode: str = "full",
    read_only_mode: bool = False,
) -> dict[str, Any]:
    mode = _resolve_effective_access_mode(access_mode, read_only_mode)
    paths_spec: dict[str, Any] = {}
    base_response_schema = {
        "type": "object",
        "properties": {
            "ok": {"type": "boolean"},
            "status": {"type": "string"},
            "auth_required": {"type": "boolean"},
            "error": {"type": "string"},
            "pdf_download_url": {"type": "string"},
            "file_download_url": {"type": "string"},
            "image_urls": {"type": "array", "items": {"type": "string"}},
            "openaiFileResponse": {"type": "array", "items": {"type": "string"}},
        },
        "additionalProperties": True,
    }
    for t in _active_tools(access_mode=mode):
        op: dict[str, Any] = {
            "operationId": t.name,
            "summary": t.summary,
            "description": t.description,
            "responses": {
                "200": {
                    "description": "도구 실행 결과 JSON",
                    "content": {"application/json": {"schema": base_response_schema}},
                }
            },
        }
        if t.schema.get("properties"):
            op["requestBody"] = {
                "required": bool(t.schema.get("required")),
                "content": {"application/json": {"schema": t.schema}},
            }
        paths_spec[f"/api/tools/{t.name}"] = {"post": op}

    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {
            "title": "SNU Skill Web AI Connector",
            "version": __version__,
            "description": "서울대학교(SNU) 중앙도서관 및 학내 서비스 AI 플러그인/커넥터 API",
        },
        "servers": [{"url": server_url}],
        "paths": paths_spec,
    }
    if require_auth:
        spec["components"] = {
            "securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}
        }
        spec["security"] = [{"BearerAuth": []}]
    return spec


def _sanitize_log_target_token(target: str) -> str:
    base = target.split("?", 1)[0].split("#", 1)[0]
    if base in ("/health", "/openapi.json", "/mcp") and "%" not in base:
        return base
    if base.startswith("/files/"):
        return "/files/<redacted>"
    if base.startswith("/api/tools/"):
        cand = base[len("/api/tools/") :].strip("/")
        if (
            cand in TOOL_MAP
            and "?" not in target
            and "#" not in target
            and "%" not in target
            and "'" not in target
            and '"' not in target
        ):
            return f"/api/tools/{cand}"
        return "/api/tools/<unknown>"
    return "/<unknown>"


_KNOWN_HTTP_LOG_METHODS = {"GET", "POST", "OPTIONS", "HEAD", "PUT", "DELETE", "PATCH"}


def _sanitize_log_path(raw_path: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw_path)).strip()
    m = re.match(r"^([A-Za-z]{1,16})\s+(\S+)(?:\s+(HTTP/\d+(?:\.\d+)?))?$", cleaned, re.I)
    if m:
        up_method = m.group(1).upper()
        safe_method = up_method if up_method in _KNOWN_HTTP_LOG_METHODS else "<METHOD>"
        safe_target = _sanitize_log_target_token(m.group(2))
        proto_tok = m.group(3)
        return f"{safe_method} {safe_target} {proto_tok.upper()}" if proto_tok else f"{safe_method} {safe_target}"
    if cleaned.startswith("/") and " " not in cleaned:
        return _sanitize_log_target_token(cleaned)
    return "<invalid-request>"


_SAFE_ATTACHMENT_MIMES = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".zip": "application/zip",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".ppt": "application/vnd.ms-powerpoint",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".doc": "application/msword",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".xls": "application/vnd.ms-excel",
}


def _content_disposition_header(filename: str, *, disposition: str = "inline") -> str:
    disp = "inline" if disposition == "inline" else "attachment"
    ascii_fallback = re.sub(r"[^A-Za-z0-9._\-]+", "_", filename).strip("_")
    if not ascii_fallback or ascii_fallback.startswith("."):
        ext = Path(filename).suffix or ".bin"
        ascii_fallback = f"document{ext}"
    utf8_enc = urllib.parse.quote(filename, safe="")
    return f"{disp}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{utf8_enc}"


def _image_mime(fp: Path) -> str | None:
    """PNG, JPEG or GIF by magic bytes (e.g. the 수강신청 security-number picture); None otherwise."""
    try:
        with open(fp, "rb") as f:
            head = f.read(8)
    except OSError:
        return None
    if head == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if head[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    return None


def _has_png_magic(fp: Path) -> bool:
    try:
        with open(fp, "rb") as f:
            return f.read(8) == b"\x89PNG\r\n\x1a\n"
    except OSError:
        return False


def _safe_media_headers_for_file(verified_fp: Path) -> tuple[str, str]:
    ext = verified_fp.suffix.lower()
    ctype = _SAFE_ATTACHMENT_MIMES.get(ext, "application/octet-stream")
    is_rendered_view_png = (
        ext == ".png"
        and verified_fp.resolve().is_relative_to(paths.views_dir())
        and _has_png_magic(verified_fp)
    )
    if ext == ".png" and not _has_png_magic(verified_fp):
        ctype = "application/octet-stream"
    disp_mode = "inline" if (ext == ".pdf" or is_rendered_view_png) else "attachment"
    return ctype, _content_disposition_header(verified_fp.name, disposition=disp_mode)


class _BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, *, ipv6: bool = False):
        self.address_family = socket.AF_INET6 if ipv6 else socket.AF_INET
        self._sem = threading.BoundedSemaphore(MAX_CONCURRENT_HTTP_REQUESTS)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address) -> None:
        if not self._sem.acquire(timeout=10.0):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 42\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"ok":false,"error":"Server busy (503)"}\r\n'
                )
            except Exception:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


def create_http_connector_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    public_url: str = "",
    require_auth: bool = True,
    access_mode: str = "full",
    read_only_mode: bool = False,
) -> ThreadingHTTPServer:
    mode = _resolve_effective_access_mode(access_mode, read_only_mode)
    clean_host = host.strip().strip("[]")
    is_ipv6 = ":" in clean_host
    loopback_hosts = {"127.0.0.1", "localhost", "::1"} if is_ipv6 else {"127.0.0.1", "localhost"}
    if not require_auth:
        if clean_host.lower() not in ("127.0.0.1", "::1", "localhost"):
            raise RuntimeError("보안을 위해 `--no-auth`는 로컬 루프백(127.0.0.1 / localhost)에서만 허용돼.")
        if public_url.strip():
            pu_check = urllib.parse.urlparse(public_url.strip())
            pu_host = (pu_check.hostname or "").strip("[]").lower()
            if pu_host not in ("127.0.0.1", "::1", "localhost"):
                raise RuntimeError(
                    "보안을 위해 `--no-auth` 모드에서는 외부 공개 터널 주소(`--public-url`)를 함께 사용할 수 없어."
                )

    secret_store = _LiveSecretStore()
    host_for_url = f"[{clean_host}]" if is_ipv6 else clean_host
    allowed_hosts = {h.lower() for h in (*loopback_hosts, clean_host.lower())}
    allowed_origins = set(TRUSTED_WEB_AI_ORIGINS)
    if public_url:
        pu = urllib.parse.urlparse(public_url)
        if pu.hostname:
            allowed_hosts.add(pu.hostname.lower())
        if pu.scheme and pu.netloc:
            allowed_origins.add(f"{pu.scheme}://{pu.netloc}".lower())

    server_ref: dict[str, str] = {"effective_url": (public_url or f"http://{host_for_url}:{port}").rstrip("/")}

    class ConnectorHandler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            self.request.settimeout(HTTP_SOCKET_TIMEOUT_SEC)
            super().setup()

        def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
            safe_req = _sanitize_log_path(getattr(self, "requestline", ""))
            code_s = str(code) if str(code).isdigit() or str(code) == "-" else "000"
            size_s = str(size) if str(size).isdigit() or str(size) == "-" else "-"
            sys.stderr.write(f'[snu-serve] {self.address_string()} - "{safe_req}" {code_s} {size_s}\n')

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[snu-serve] {self.address_string()} - <server-event>\n")

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            status_code = int(code)
            self.log_request(status_code)
            raw = json.dumps({"ok": False, "error": f"HTTP {status_code}"}, ensure_ascii=False).encode("utf-8")
            self.send_response_only(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            if getattr(self, "command", "") != "HEAD":
                try:
                    self.wfile.write(raw)
                except OSError:
                    pass

        def _check_host_and_origin(self) -> tuple[bool, str]:
            raw_host = (self.headers.get("Host") or "").strip()
            try:
                parsed_host = (urllib.parse.urlsplit(f"//{raw_host}").hostname or "").lower()
            except ValueError:
                parsed_host = ""
            if not parsed_host or parsed_host not in allowed_hosts:
                self._send_json(421, {"ok": False, "error": "Misdirected Request: untrusted Host header"})
                return False, ""

            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin:
                if origin not in allowed_origins:
                    self._send_json(403, {"ok": False, "error": "Forbidden Origin"})
                    return False, ""
                return True, origin
            return True, ""

        def _set_cors(self, allowed_origin: str) -> None:
            if allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Vary", "Origin")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Authorization, Content-Type, MCP-Protocol-Version",
                )
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

        def _check_auth(self, allowed_origin: str) -> bool:
            if not require_auth:
                return True
            bearer_bytes, _ = secret_store.refresh()
            hdr = self.headers.get("Authorization", "")
            if hdr.startswith("Bearer "):
                candidate = hdr[7:].strip().encode("utf-8")
                if hmac.compare_digest(candidate, bearer_bytes):
                    return True
            self._send_json(
                401,
                {"ok": False, "error": "Unauthorized: valid Authorization Bearer header required"},
                allowed_origin=allowed_origin,
            )
            return False

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            allowed_origin: str = "",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            # last stop before the wire: no tool-reference marks may leave the server unrendered
            safe_payload = security.replace_nonfinite_floats(toolref.render_data(payload, "mcp", skip_keys=toolref.PROTOCOL_KEYS))
            raw = json.dumps(safe_payload, ensure_ascii=False, allow_nan=False).encode("utf-8", "replace")
            self.send_response(status)
            self._set_cors(allowed_origin)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            ok, origin = self._check_host_and_origin()
            if not ok:
                return
            self.send_response(204)
            self._set_cors(origin)
            self.end_headers()

        def do_GET(self) -> None:
            ok, origin = self._check_host_and_origin()
            if not ok:
                return
            route = urllib.parse.urlparse(self.path).path
            eff_url = server_ref["effective_url"]

            if route == "/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "snu-skill",
                        "version": __version__,
                        "access_mode": mode,
                        "read_only": mode != "full",
                    },
                    allowed_origin=origin,
                )
                return

            if route == "/openapi.json":
                self._send_json(
                    200,
                    build_openapi_spec(eff_url, require_auth=require_auth, access_mode=mode),
                    allowed_origin=origin,
                )
                return

            if route == "/mcp":
                self._send_json(
                    405,
                    {"error": "Method Not Allowed: send JSON-RPC POST requests to /mcp"},
                    allowed_origin=origin,
                    extra_headers={"Allow": "POST, OPTIONS"},
                )
                return

            if route.startswith("/files/"):
                parts = route[len("/files/") :].split("/", 2)
                if len(parts) == 3:
                    exp_str, sig, enc_rel = parts
                    rel = urllib.parse.unquote(enc_rel)
                    _, live_file_secret = secret_store.refresh()
                    verified_fp = verify_media_signature(rel, exp_str, sig, live_file_secret)
                    if verified_fp is not None:
                        try:
                            file_size = verified_fp.stat().st_size
                            ctype, cdisp = _safe_media_headers_for_file(verified_fp)
                            self.send_response(200)
                            self._set_cors(origin)
                            self.send_header("Content-Type", ctype)
                            self.send_header("Content-Disposition", cdisp)
                            self.send_header("Cache-Control", "private, no-store")
                            self.send_header("X-Content-Type-Options", "nosniff")
                            self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
                            self.send_header("Content-Length", str(file_size))
                            self.end_headers()
                            with open(verified_fp, "rb") as f:
                                while True:
                                    chunk = f.read(65536)
                                    if not chunk:
                                        break
                                    self.wfile.write(chunk)
                            return
                        except OSError:
                            pass
                self._send_json(403, {"error": "Invalid or expired media signature"}, allowed_origin=origin)
                return

            self._send_json(404, {"error": "Not found"}, allowed_origin=origin)

        def do_POST(self) -> None:
            ok, origin = self._check_host_and_origin()
            if not ok:
                return
            if not self._check_auth(origin):
                return

            route = urllib.parse.urlparse(self.path).path
            eff_url = server_ref["effective_url"]
            _, live_file_secret = secret_store.refresh()

            cl_raw = self.headers.get("Content-Length", "0") or "0"
            try:
                length = int(cl_raw)
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"}, allowed_origin=origin)
                return
            if length < 0 or length > MAX_HTTP_BODY_BYTES:
                self._send_json(413, {"error": "Payload Too Large (max 1 MB)"}, allowed_origin=origin)
                return

            raw_body = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else ""

            if route == "/mcp":
                ver_hdr = (self.headers.get("MCP-Protocol-Version") or "").strip()
                if ver_hdr and ver_hdr not in SUPPORTED_HTTP_MCP_VERSIONS:
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": "Unsupported MCP-Protocol-Version header",
                            },
                        },
                        allowed_origin=origin,
                    )
                    return

                try:
                    body = json.loads(raw_body) if raw_body.strip() else {}
                except (json.JSONDecodeError, ValueError, RecursionError, MemoryError):
                    self._send_json(
                        400,
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                        allowed_origin=origin,
                    )
                    return

                if isinstance(body, list):
                    if ver_hdr == "2025-06-18":
                        self._send_json(
                            400,
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {
                                    "code": -32600,
                                    "message": "JSON-RPC batch arrays are not supported in MCP 2025-06-18",
                                },
                            },
                            allowed_origin=origin,
                        )
                        return
                    if not body:
                        self._send_json(
                            400,
                            {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Empty batch"}},
                            allowed_origin=origin,
                        )
                        return
                    resps = [
                        r
                        for r in (
                            handle_jsonrpc_message(
                                m,
                                is_http=True,
                                base_url=eff_url,
                                file_secret=live_file_secret,
                                access_mode=mode,
                            )
                            for m in body
                        )
                        if r is not None
                    ]
                    if not resps:
                        self.send_response(202)
                        self._set_cors(origin)
                        self.end_headers()
                        return
                    self._send_json(200, resps, allowed_origin=origin)
                    return

                resp = handle_jsonrpc_message(
                    body,
                    is_http=True,
                    base_url=eff_url,
                    file_secret=live_file_secret,
                    access_mode=mode,
                )
                if resp is None:
                    self.send_response(202)
                    self._set_cors(origin)
                    self.end_headers()
                    return
                self._send_json(200, resp, allowed_origin=origin)
                return

            if route.startswith("/api/tools/"):
                try:
                    body = json.loads(raw_body) if raw_body.strip() else {}
                except (json.JSONDecodeError, ValueError, RecursionError, MemoryError):
                    self._send_json(400, {"ok": False, "error": "Invalid JSON body"}, allowed_origin=origin)
                    return
                tname = route[len("/api/tools/") :].strip("/")
                spec = TOOL_MAP.get(tname)
                if spec is None or not is_tool_allowed_in_mode(spec, mode):
                    self._send_json(
                        404,
                        {"ok": False, "error": "Unknown or disabled tool"},
                        allowed_origin=origin,
                    )
                    return
                try:
                    validated_args = security.validate_tool_arguments(spec.schema, body)
                    res = spec.handler(validated_args)
                    enriched = sanitize_remote_result(
                        res,
                        base_url=eff_url,
                        file_secret=live_file_secret,
                        include_openai_files=True,
                    )
                    self._send_json(200, enriched, allowed_origin=origin)
                except security.InputValidationError as ve:
                    self._send_json(400, {"ok": False, "error": security.sanitize_error_text(toolref.for_mcp(str(ve)))}, allowed_origin=origin)
                except security.SecurityPolicyError as se:
                    self._send_json(403, {"ok": False, "error": security.sanitize_error_text(toolref.for_mcp(str(se)))}, allowed_origin=origin)
                except auth.BrowserUnavailableError as be:
                    self._send_json(
                        200,
                        {"ok": False, "browser_unavailable": True, "error": security.sanitize_error_text(toolref.for_mcp(str(be)))},
                        allowed_origin=origin,
                    )
                except auth.AuthRequiredError as ae:
                    self._send_json(
                        200,
                        {"ok": False, "auth_required": True, "error": security.sanitize_error_text(toolref.for_mcp(str(ae)))},
                        allowed_origin=origin,
                    )
                except Exception as te:
                    self._send_json(
                        500,
                        {"ok": False, "error": f"{type(te).__name__}: {security.sanitize_error_text(toolref.for_mcp(security.error_text(te)))}"},
                        allowed_origin=origin,
                    )
                return

            self._send_json(404, {"error": "Not found"}, allowed_origin=origin)

    srv = _BoundedHTTPServer((clean_host, port), ConnectorHandler, ipv6=is_ipv6)
    bound_port = int(srv.server_address[1])
    if not public_url:
        server_ref["effective_url"] = f"http://{host_for_url}:{bound_port}"
    return srv


def run_http_connector(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    public_url: str = "",
    require_auth: bool = True,
    access_mode: str = "full",
    read_only_mode: bool = False,
) -> int:
    mode = _resolve_effective_access_mode(access_mode, read_only_mode)
    srv = create_http_connector_server(
        host=host,
        port=port,
        public_url=public_url,
        require_auth=require_auth,
        access_mode=mode,
    )
    bound_port = int(srv.server_address[1])
    clean_host = host.strip().strip("[]")
    host_for_url = f"[{clean_host}]" if ":" in clean_host else clean_host
    effective_url = (public_url or f"http://{host_for_url}:{bound_port}").rstrip("/")

    if not public_url:
        sys.stderr.write(
            "[안내] 외부 웹 AI(Claude.ai / ChatGPT Actions)에 연결할 때는 `--public-url https://...`을 함께 지정해 줘.\n"
        )
    sys.stderr.write(
        f"SNU Web AI Connector & MCP Server started on {effective_url} (access_mode={mode})\n"
        f"  - Remote MCP endpoint: {effective_url}/mcp\n"
        f"  - OpenAPI 3.1 schema : {effective_url}/openapi.json\n"
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
