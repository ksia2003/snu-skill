"""
Universal MCP & OpenAPI Website AI Connector Server (`snu_core.mcp_server`).

Zero external dependencies (pure Python 3 standard library):
1. `run_stdio_mcp()`:
   Local MCP JSON-RPC 2.0 over stdin/stdout for Claude Desktop, Cursor, Claude Code,
   Codex CLI, Gemini CLI, Windsurf, Cline, etc.
2. `run_http_connector(host, port, public_url, require_auth)`:
   Simultaneously serves:
   - MCP Streamable HTTP (`POST /mcp`, `GET /mcp`, `DELETE /mcp`) for Claude.ai Web Custom Connectors & ChatGPT MCP Connectors
   - OpenAPI 3.1 REST Plugin (`GET /openapi.json`, `POST /api/tools/<name>`) for ChatGPT Custom GPT Actions & Web AI Plugins
   - HMAC-signed media URLs (`GET /files/<sig>/<relpath>`) so web AIs can render page PNGs and link PDFs directly in browser chat!
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__, auth, paths
from .registry import TOOL_MAP, TOOLS

MCP_PROTOCOL_VERSION = "2024-11-05"


def get_or_create_connector_secrets() -> dict[str, str]:
    sf = paths.connector_secret_file()
    existing = paths.read_private_json(sf)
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


def sign_data_path(rel_path: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), rel_path.encode("utf-8"), hashlib.sha256).hexdigest()[:24]


def attach_public_file_urls(result: dict[str, Any], base_url: str, file_secret: str) -> dict[str, Any]:
    if not base_url:
        return result
    data_root = paths.get_data_dir().resolve()
    out = dict(result)

    def _to_url(p_str: str) -> str | None:
        try:
            rel = Path(p_str).resolve().relative_to(data_root).as_posix()
            sig = sign_data_path(rel, file_secret)
            return f"{base_url.rstrip('/')}/files/{sig}/{urllib.parse.quote(rel)}"
        except Exception:
            return None

    if isinstance(out.get("pdf_path"), str):
        u = _to_url(out["pdf_path"])
        if u:
            out["pdf_download_url"] = u

    if isinstance(out.get("images"), list):
        img_urls = [u for u in (_to_url(p) for p in out["images"] if isinstance(p, str)) if u]
        if img_urls:
            out["image_urls"] = img_urls
    return out


def build_mcp_tool_list() -> list[dict[str, Any]]:
    return [
        {
            "name": t.name,
            "description": f"{t.summary} — {t.description}",
            "inputSchema": t.schema,
        }
        for t in TOOLS
    ]


def execute_mcp_tool_call(
    name: str,
    arguments: dict[str, Any] | None,
    *,
    base_url: str = "",
    file_secret: str = "",
) -> dict[str, Any]:
    spec = TOOL_MAP.get(name)
    if not spec:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"알 수 없는 도구: {name}"}],
        }
    try:
        raw_res = spec.handler(arguments or {})
        enriched = (
            attach_public_file_urls(raw_res, base_url, file_secret)
            if base_url and file_secret
            else raw_res
        )
        content_blocks: list[dict[str, Any]] = [
            {"type": "text", "text": json.dumps(enriched, ensure_ascii=False, indent=2)}
        ]
        # Attach inline base64 PNG blocks so Claude Desktop / Claude.ai Web / Cursor display pages directly!
        if spec.returns_images and isinstance(raw_res.get("images"), list):
            for img_p in raw_res["images"][:6]:
                fp = Path(img_p)
                if fp.exists() and fp.stat().st_size <= 4 * 1024 * 1024:
                    b64 = base64.b64encode(fp.read_bytes()).decode("ascii")
                    content_blocks.append(
                        {"type": "image", "data": b64, "mimeType": "image/png"}
                    )
        return {"isError": False, "content": content_blocks}
    except auth.AuthRequiredError as e:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"[재로그인 필요] {e}"}],
        }
    except Exception as e:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"[오류] {e}"}],
        }


def handle_jsonrpc_message(
    msg: dict[str, Any], *, base_url: str = "", file_secret: str = ""
) -> dict[str, Any] | None:
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications (no id) require no response
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_ver = params.get("protocolVersion") or MCP_PROTOCOL_VERSION
        supported = (
            client_ver
            if client_ver in ("2024-11-05", "2025-03-26")
            else MCP_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": supported,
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
            "result": {"tools": build_mcp_tool_list()},
        }

    if method == "tools/call":
        res = execute_mcp_tool_call(
            params.get("name", ""),
            params.get("arguments") or {},
            base_url=base_url,
            file_secret=file_secret,
        )
        return {"jsonrpc": "2.0", "id": req_id, "result": res}

    if method in ("resources/list", "prompts/list"):
        key = "resources" if method.startswith("resources") else "prompts"
        return {"jsonrpc": "2.0", "id": req_id, "result": {key: []}}

    if req_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def run_stdio_mcp() -> int:
    """Standard MCP stdio server."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, list):
            responses = [
                r for r in (handle_jsonrpc_message(m) for m in msg if isinstance(m, dict)) if r is not None
            ]
            if responses:
                sys.stdout.write(json.dumps(responses, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        elif isinstance(msg, dict):
            resp = handle_jsonrpc_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    return 0


def build_openapi_spec(server_url: str, require_auth: bool = True) -> dict[str, Any]:
    paths_spec: dict[str, Any] = {}
    for t in TOOLS:
        paths_spec[f"/api/tools/{t.name}"] = {
            "post": {
                "operationId": t.name,
                "summary": t.summary,
                "description": t.description,
                "requestBody": {
                    "required": bool(t.schema.get("required")),
                    "content": {"application/json": {"schema": t.schema}},
                },
                "responses": {
                    "200": {
                        "description": "성공 결과 JSON",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    }
                },
            }
        }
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
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer"}
            }
        }
        spec["security"] = [{"BearerAuth": []}]
    return spec


def run_http_connector(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    public_url: str = "",
    require_auth: bool = True,
) -> int:
    secrets_obj = get_or_create_connector_secrets()
    bearer_token = secrets_obj["bearer_token"]
    file_secret = secrets_obj["file_secret"]
    effective_url = (public_url or f"http://{host}:{port}").rstrip("/")
    session_id = secrets.token_hex(16)

    class ConnectorHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[snu-serve] {self.address_string()} - {fmt % args}\n")

        def _set_cors(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")

        def _check_auth(self) -> bool:
            if not require_auth:
                return True
            hdr = self.headers.get("Authorization", "")
            if hdr.startswith("Bearer ") and hmac.compare_digest(hdr[7:].strip(), bearer_token):
                return True
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            tok_q = (qs.get("token") or [""])[0]
            if tok_q and hmac.compare_digest(tok_q, bearer_token):
                return True
            self.send_response(401)
            self._set_cors()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'{"ok":false,"error":"Unauthorized: valid Bearer token required"}')
            return False

        def _send_json(self, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._set_cors()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._set_cors()
            self.end_headers()

        def do_DELETE(self) -> None:
            if self.path.split("?")[0] == "/mcp":
                self.send_response(204)
                self._set_cors()
                self.end_headers()
                return
            self._send_json(404, {"error": "Not found"})

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path

            if route == "/health":
                self._send_json(200, {"ok": True, "service": "snu-skill", "version": __version__})
                return

            if route == "/openapi.json":
                self._send_json(200, build_openapi_spec(effective_url, require_auth=require_auth))
                return

            # HMAC-signed read-only file serving for rendered PNGs & downloaded PDFs
            if route.startswith("/files/"):
                parts = route[len("/files/") :].split("/", 1)
                if len(parts) == 2:
                    sig, enc_rel = parts
                    rel = urllib.parse.unquote(enc_rel)
                    expected = sign_data_path(rel, file_secret)
                    if hmac.compare_digest(sig, expected):
                        data_root = paths.get_data_dir().resolve()
                        target_fp = (data_root / rel).resolve()
                        if str(target_fp).startswith(str(data_root)) and target_fp.is_file():
                            data_b = target_fp.read_bytes()
                            ctype = mimetypes.guess_type(target_fp.name)[0] or "application/octet-stream"
                            self.send_response(200)
                            self._set_cors()
                            self.send_header("Content-Type", ctype)
                            self.send_header("Content-Length", str(len(data_b)))
                            self.end_headers()
                            self.wfile.write(data_b)
                            return
                self._send_json(403, {"error": "Invalid or expired file signature"})
                return

            if route == "/mcp":
                if not self._check_auth():
                    return
                # Streamable HTTP GET endpoint announcement
                self.send_response(200)
                self._set_cors()
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Mcp-Session-Id", session_id)
                self.end_headers()
                self.wfile.write(b": snu-skill mcp stream ready\n\n")
                self.wfile.flush()
                return

            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else "{}"
            try:
                body = json.loads(raw_body) if raw_body.strip() else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return

            # 1. MCP Streamable HTTP (`POST /mcp`)
            if route == "/mcp":
                if isinstance(body, list):
                    resps = [
                        r
                        for r in (
                            handle_jsonrpc_message(m, base_url=effective_url, file_secret=file_secret)
                            for m in body
                            if isinstance(m, dict)
                        )
                        if r is not None
                    ]
                    if not resps:
                        self.send_response(202)
                        self._set_cors()
                        self.end_headers()
                        return
                    self._send_json(200, resps, extra_headers={"Mcp-Session-Id": session_id})
                    return

                resp = handle_jsonrpc_message(body, base_url=effective_url, file_secret=file_secret)
                if resp is None:
                    self.send_response(202)
                    self._set_cors()
                    self.send_header("Mcp-Session-Id", session_id)
                    self.end_headers()
                    return
                self._send_json(200, resp, extra_headers={"Mcp-Session-Id": session_id})
                return

            # 2. OpenAPI REST Tool Call (`POST /api/tools/<tool_name>`)
            if route.startswith("/api/tools/"):
                tname = route[len("/api/tools/") :].strip("/")
                spec = TOOL_MAP.get(tname)
                if not spec:
                    self._send_json(404, {"ok": False, "error": f"Unknown tool: {tname}"})
                    return
                try:
                    res = spec.handler(body if isinstance(body, dict) else {})
                    enriched = attach_public_file_urls(res, effective_url, file_secret)
                    self._send_json(200, enriched)
                except auth.AuthRequiredError as e:
                    self._send_json(401, {"ok": False, "auth_required": True, "error": str(e)})
                except Exception as e:
                    self._send_json(500, {"ok": False, "error": str(e)})
                return

            self._send_json(404, {"error": "Not found"})

    srv = ThreadingHTTPServer((host, port), ConnectorHandler)
    sys.stderr.write(
        f"SNU Web AI Connector & MCP Server started on {effective_url}\n"
        f"  - Remote MCP endpoint (Claude.ai / ChatGPT MCP): {effective_url}/mcp\n"
        f"  - OpenAPI 3.1 schema (ChatGPT Custom GPT Actions): {effective_url}/openapi.json\n"
    )
    if require_auth:
        sys.stderr.write(
            f"  - Auth token stored in: {paths.connector_secret_file()} (pass `snu serve --show-token` to view)\n"
        )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
