"""
Universal MCP & OpenAPI Website AI Connector Server (`snu_core.mcp_server`).

Hardened after Opus & Astra security & protocol review:
- Scoped, expiring (1h TTL + mtime-bound) HMAC file URLs strictly limited to `downloads/*.pdf`
  and `views/**/*.png` (`paths.is_safe_media_file`). Auth/secret files can NEVER be signed or served.
- DNS-rebinding & CSRF protection: validates `Host` and `Origin` headers on every request,
  removes `Access-Control-Allow-Origin: *`, and forbids `--no-auth` on non-loopback interfaces.
- Removed `?token=` query-string authentication and sanitized HTTP access logs.
- Binary UTF-8 `stdin.buffer`/`stdout.buffer` framing for `stdio` MCP (Windows CP949-safe).
- Strict JSON-RPC 2.0 validation (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`), runtime
  JSON Schema enforcement (`submit: "false"` rejected!), stateless Streamable HTTP (`GET /mcp` -> 405),
  protocol negotiation (`2024-11-05`, `2025-03-26`, `2025-06-18`), `--read-only` mode,
  and OpenAPI 3.1 compatibility (`openaiFileResponse`, omitted empty `requestBody`, HTTP 200 `auth_required`).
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
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__, auth, paths, security
from .registry import TOOL_MAP, TOOLS, ToolSpec

SUPPORTED_MCP_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_HTTP_MCP_VERSION = "2025-03-26"
DEFAULT_STDIO_MCP_VERSION = "2024-11-05"
MAX_HTTP_BODY_BYTES = 1_048_576  # 1 MB max JSON request body
SIGNED_FILE_TTL_SEC = 3600       # 1 hour expiry on signed media URLs
TRUSTED_WEB_AI_ORIGINS = {
    "https://claude.ai",
    "https://chatgpt.com",
    "https://chat.openai.com",
}


def get_or_create_connector_secrets(*, rotate: bool = False) -> dict[str, str]:
    sf = paths.connector_secret_file()
    existing = None if rotate else paths.read_private_json(sf)
    env_tok = os.environ.get("SNU_CONNECTOR_TOKEN", "").strip()
    if existing and existing.get("bearer_token") and existing.get("file_secret"):
        if env_tok:
            existing["bearer_token"] = env_tok
        return existing
    created = {
        "bearer_token": env_tok or secrets.token_urlsafe(32),
        "file_secret": secrets.token_hex(32),
    }
    paths.write_private_json(sf, created)
    return created


def sign_media_file(target_fp: Path, secret: str, exp_ts: int) -> tuple[str, str] | None:
    if not paths.is_safe_media_file(target_fp):
        return None
    data_root = paths.get_data_dir().resolve()
    resolved = target_fp.resolve()
    rel = resolved.relative_to(data_root).as_posix()
    mtime_ns = resolved.stat().st_mtime_ns
    payload = f"{rel}:{exp_ts}:{mtime_ns}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()[:28]
    return rel, sig


def verify_media_signature(rel_path: str, exp_str: str, sig: str, secret: str) -> Path | None:
    try:
        exp_ts = int(exp_str)
    except ValueError:
        return None
    if exp_ts < int(time.time()):
        return None
    data_root = paths.get_data_dir().resolve()
    candidate = (data_root / rel_path).resolve()
    if not paths.is_safe_media_file(candidate):
        return None
    computed = sign_media_file(candidate, secret, exp_ts)
    if computed is None:
        return None
    _, expected_sig = computed
    try:
        if hmac.compare_digest(sig.encode("ascii"), expected_sig.encode("ascii")):
            return candidate
    except UnicodeEncodeError:
        return None
    return None


def sanitize_remote_result(
    result: dict[str, Any],
    *,
    base_url: str = "",
    file_secret: str = "",
    include_openai_files: bool = False,
) -> dict[str, Any]:
    """Strip host-local filesystem paths and attach expiring signed media URLs if remote."""
    out = dict(result)
    exp_ts = int(time.time()) + SIGNED_FILE_TTL_SEC

    def _make_url(p_str: str) -> str | None:
        if not base_url or not file_secret:
            return None
        signed = sign_media_file(Path(p_str), file_secret, exp_ts)
        if not signed:
            return None
        rel, sig = signed
        return f"{base_url.rstrip('/')}/files/{exp_ts}/{sig}/{urllib.parse.quote(rel)}"

    openai_files: list[str] = []
    if isinstance(out.get("pdf_path"), str):
        u = _make_url(out["pdf_path"])
        if u:
            out["pdf_download_url"] = u
            out["url_expires_at"] = exp_ts
            openai_files.append(u)
        if base_url:
            out.pop("pdf_path", None)

    if isinstance(out.get("images"), list):
        img_urls = [u for u in (_make_url(p) for p in out["images"] if isinstance(p, str)) if u]
        if img_urls:
            out["image_urls"] = img_urls
            out["url_expires_at"] = exp_ts
            openai_files.extend(img_urls)
        if base_url:
            out.pop("images", None)

    if base_url:
        out.pop("data_dir", None)
    if include_openai_files and openai_files:
        out["openaiFileResponse"] = openai_files
    return out


def _active_tools(read_only_mode: bool = False) -> list[ToolSpec]:
    return [t for t in TOOLS if (not read_only_mode or t.read_only)]


def build_mcp_tool_list(*, read_only_mode: bool = False) -> list[dict[str, Any]]:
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
        for t in _active_tools(read_only_mode)
    ]


def handle_jsonrpc_message(
    msg: Any,
    *,
    is_http: bool = False,
    base_url: str = "",
    file_secret: str = "",
    read_only_mode: bool = False,
) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id") if isinstance(msg, dict) and isinstance(msg.get("id"), (str, int)) else None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request object"},
        }

    has_id = "id" in msg and msg["id"] is not None
    req_id = msg.get("id")
    if has_id and not isinstance(req_id, (str, int)):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC id type"},
        }

    method = msg.get("method")
    if not isinstance(method, str) or not method:
        if not has_id:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Missing or invalid 'method' string"},
        }

    params = msg.get("params")
    if params is not None and not isinstance(params, dict):
        if not has_id:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "'params' must be an object"},
        }
    params = params or {}

    # Any JSON-RPC notification (message without `id`) MUST NOT produce a response
    if not has_id:
        return None

    try:
        if method == "initialize":
            client_ver = str(params.get("protocolVersion") or "")
            default_ver = DEFAULT_HTTP_MCP_VERSION if is_http else DEFAULT_STDIO_MCP_VERSION
            chosen = client_ver if client_ver in SUPPORTED_MCP_VERSIONS else default_ver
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
                "result": {"tools": build_mcp_tool_list(read_only_mode=read_only_mode)},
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
            if spec is None or (read_only_mode and not spec.read_only):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown or disabled tool: {tname}"},
                }
            try:
                validated_args = security.validate_tool_arguments(
                    spec.schema, params.get("arguments")
                )
            except security.InputValidationError as ve:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": str(ve)},
                }

            try:
                raw_res = spec.handler(validated_args)
                image_files = list(raw_res.get("images") or []) if spec.returns_images else []
                cleaned = sanitize_remote_result(
                    raw_res,
                    base_url=(base_url if is_http else ""),
                    file_secret=(file_secret if is_http else ""),
                )
                content_blocks: list[dict[str, Any]] = [
                    {"type": "text", "text": json.dumps(cleaned, ensure_ascii=False, indent=2)}
                ]
                for img_p in image_files[:6]:
                    fp = Path(img_p)
                    if paths.is_safe_media_file(fp) and fp.stat().st_size <= 4 * 1024 * 1024:
                        b64 = base64.b64encode(fp.read_bytes()).decode("ascii")
                        content_blocks.append(
                            {"type": "image", "data": b64, "mimeType": "image/png"}
                        )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"isError": False, "content": content_blocks},
                }
            except auth.AuthRequiredError as ae:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[재로그인 필요] {ae}"}],
                    },
                }
            except (security.SecurityPolicyError, security.InputValidationError) as se:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[요청 거부] {se}"}],
                    },
                }
            except Exception as te:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[도구 실행 오류] {type(te).__name__}: {te}"}],
                    },
                }

        if method in ("resources/list", "prompts/list"):
            key = "resources" if method.startswith("resources") else "prompts"
            return {"jsonrpc": "2.0", "id": req_id, "result": {key: []}}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": f"Internal error: {type(exc).__name__}"},
        }


def run_stdio_mcp(*, read_only_mode: bool = False) -> int:
    """Standard MCP stdio server using explicit UTF-8 byte streams (Windows CP949-safe)."""
    in_buf = sys.stdin.buffer
    out_buf = sys.stdout.buffer

    def _write_obj(obj: Any) -> None:
        out_buf.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
        out_buf.flush()

    while True:
        raw_bytes = in_buf.readline(4 * 1024 * 1024)
        if not raw_bytes:
            break
        line = raw_bytes.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            _write_obj(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON"},
                }
            )
            continue

        if isinstance(msg, list):
            if not msg:
                _write_obj({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Empty batch"}})
                continue
            responses = [
                r
                for r in (
                    handle_jsonrpc_message(m, is_http=False, read_only_mode=read_only_mode)
                    for m in msg
                )
                if r is not None
            ]
            if responses:
                _write_obj(responses)
        else:
            resp = handle_jsonrpc_message(msg, is_http=False, read_only_mode=read_only_mode)
            if resp is not None:
                _write_obj(resp)
    return 0


def build_openapi_spec(
    server_url: str, *, require_auth: bool = True, read_only_mode: bool = False
) -> dict[str, Any]:
    paths_spec: dict[str, Any] = {}
    base_response_schema = {
        "type": "object",
        "properties": {
            "ok": {"type": "boolean"},
            "auth_required": {"type": "boolean"},
            "error": {"type": "string"},
            "pdf_download_url": {"type": "string"},
            "image_urls": {"type": "array", "items": {"type": "string"}},
            "openaiFileResponse": {"type": "array", "items": {"type": "string"}},
        },
        "additionalProperties": True,
    }
    for t in _active_tools(read_only_mode):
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
        # Omit requestBody on 0-parameter tools for ChatGPT Actions compatibility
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


def _sanitize_log_path(raw_path: str) -> str:
    no_query = re.sub(r"\?[^\s]*", "", raw_path)
    return re.sub(r"/files/\d+/[0-9a-fA-F]+/", "/files/<redacted>/", no_query)


def run_http_connector(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    public_url: str = "",
    require_auth: bool = True,
    read_only_mode: bool = False,
) -> int:
    if not require_auth and host not in ("127.0.0.1", "::1", "localhost"):
        raise RuntimeError("보안을 위해 `--no-auth`는 로컬 루프백(127.0.0.1 / localhost)에서만 허용돼.")

    secrets_obj = get_or_create_connector_secrets()
    bearer_bytes = secrets_obj["bearer_token"].encode("utf-8")
    file_secret = secrets_obj["file_secret"]
    effective_url = (public_url or f"http://{host}:{port}").rstrip("/")

    allowed_hosts = {"127.0.0.1", "localhost", "::1", "[::1]", host.lower()}
    allowed_origins = set(TRUSTED_WEB_AI_ORIGINS)
    if public_url:
        pu = urllib.parse.urlparse(public_url)
        if pu.hostname:
            allowed_hosts.add(pu.hostname.lower())
        if pu.scheme and pu.netloc:
            allowed_origins.add(f"{pu.scheme}://{pu.netloc}".lower())

    class ConnectorHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            safe_args = tuple(
                _sanitize_log_path(a) if isinstance(a, str) and "/" in a else a
                for a in args
            )
            sys.stderr.write(f"[snu-serve] {self.address_string()} - {fmt % safe_args}\n")

        def _check_host_and_origin(self) -> tuple[bool, str]:
            raw_host = (self.headers.get("Host") or "").strip().lower()
            host_only = raw_host.rsplit(":", 1)[0] if (raw_host.count(":") == 1 and not raw_host.endswith("]")) else raw_host
            if not host_only or host_only not in allowed_hosts:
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
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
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

            if route == "/health":
                self._send_json(
                    200,
                    {"ok": True, "service": "snu-skill", "version": __version__, "read_only": read_only_mode},
                    allowed_origin=origin,
                )
                return

            if route == "/openapi.json":
                self._send_json(
                    200,
                    build_openapi_spec(effective_url, require_auth=require_auth, read_only_mode=read_only_mode),
                    allowed_origin=origin,
                )
                return

            if route == "/mcp":
                # MCP Streamable HTTP spec: return 405 when server-initiated GET SSE stream is unused
                self._send_json(
                    405,
                    {"error": "Method Not Allowed: send JSON-RPC POST requests to /mcp"},
                    allowed_origin=origin,
                    extra_headers={"Allow": "POST, OPTIONS"},
                )
                return

            # Expiring, mtime-bound HMAC-signed media serving (`downloads/*.pdf` & `views/**/*.png` ONLY)
            if route.startswith("/files/"):
                parts = route[len("/files/") :].split("/", 2)
                if len(parts) == 3:
                    exp_str, sig, enc_rel = parts
                    rel = urllib.parse.unquote(enc_rel)
                    verified_fp = verify_media_signature(rel, exp_str, sig, file_secret)
                    if verified_fp is not None:
                        data_b = verified_fp.read_bytes()
                        ctype = mimetypes.guess_type(verified_fp.name)[0] or "application/octet-stream"
                        self.send_response(200)
                        self._set_cors(origin)
                        self.send_header("Content-Type", ctype)
                        self.send_header("Cache-Control", "private, no-store")
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header("Content-Length", str(len(data_b)))
                        self.end_headers()
                        self.wfile.write(data_b)
                        return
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

            # 1. MCP Streamable HTTP (`POST /mcp`)
            if route == "/mcp":
                try:
                    body = json.loads(raw_body) if raw_body.strip() else {}
                except json.JSONDecodeError:
                    self._send_json(
                        400,
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                        allowed_origin=origin,
                    )
                    return

                if isinstance(body, list):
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
                                base_url=effective_url,
                                file_secret=file_secret,
                                read_only_mode=read_only_mode,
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
                    base_url=effective_url,
                    file_secret=file_secret,
                    read_only_mode=read_only_mode,
                )
                if resp is None:
                    self.send_response(202)
                    self._set_cors(origin)
                    self.end_headers()
                    return
                self._send_json(200, resp, allowed_origin=origin)
                return

            # 2. OpenAPI REST Tool Call (`POST /api/tools/<tool_name>`)
            if route.startswith("/api/tools/"):
                try:
                    body = json.loads(raw_body) if raw_body.strip() else {}
                except json.JSONDecodeError:
                    self._send_json(400, {"ok": False, "error": "Invalid JSON body"}, allowed_origin=origin)
                    return
                tname = route[len("/api/tools/") :].strip("/")
                spec = TOOL_MAP.get(tname)
                if spec is None or (read_only_mode and not spec.read_only):
                    self._send_json(404, {"ok": False, "error": f"Unknown or disabled tool: {tname}"}, allowed_origin=origin)
                    return
                try:
                    validated_args = security.validate_tool_arguments(spec.schema, body)
                    res = spec.handler(validated_args)
                    enriched = sanitize_remote_result(
                        res,
                        base_url=effective_url,
                        file_secret=file_secret,
                        include_openai_files=True,
                    )
                    self._send_json(200, enriched, allowed_origin=origin)
                except security.InputValidationError as ve:
                    self._send_json(400, {"ok": False, "error": str(ve)}, allowed_origin=origin)
                except security.SecurityPolicyError as se:
                    self._send_json(403, {"ok": False, "error": str(se)}, allowed_origin=origin)
                except auth.AuthRequiredError as ae:
                    # Return 200 with auth_required=true so ChatGPT Actions does not treat SNU SSO expiry as connector Bearer token failure
                    self._send_json(
                        200,
                        {"ok": False, "auth_required": True, "error": str(ae)},
                        allowed_origin=origin,
                    )
                except Exception as te:
                    self._send_json(
                        500,
                        {"ok": False, "error": f"{type(te).__name__}: {te}"},
                        allowed_origin=origin,
                    )
                return

            self._send_json(404, {"error": "Not found"}, allowed_origin=origin)

    srv = ThreadingHTTPServer((host, port), ConnectorHandler)
    if not public_url:
        sys.stderr.write(
            "[안내] 외부 웹 AI(Claude.ai / ChatGPT Actions)에 연결할 때는 `--public-url https://...`을 함께 지정해 줘.\n"
        )
    sys.stderr.write(
        f"SNU Web AI Connector & MCP Server started on {effective_url} (read_only={read_only_mode})\n"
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
