"""
Optional notification / file-delivery adapters.

Core tools always return pure structured data (paths, text, base64 images, URLs)
so CLI agents, MCP clients, and Website AI Connectors work with zero Discord coupling.
Discord delivery runs ONLY when explicitly requested on local CLI.
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .. import __version__, security

MAX_DISCORD_UPLOAD_BYTES = 9_500_000  # Leave headroom under 10 MB limit
TRUSTED_DISCORD_HOSTS = {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}
_TRUTHY_ENV_VALUES = {"1", "true", "yes", "on"}


def is_auto_webhook_enabled() -> bool:
    """Return True ONLY when `SNU_DISCORD_AUTO_WEBHOOK` is explicitly `1`/`true`/`yes`/`on`."""
    flag = os.environ.get("SNU_DISCORD_AUTO_WEBHOOK", "").strip().lower()
    wh = os.environ.get("SNU_DISCORD_WEBHOOK_URL", "").strip()
    return bool(wh and flag in _TRUTHY_ENV_VALUES)


def _multipart_body(fields: dict[str, str], files: list[Path]) -> tuple[bytes, str]:
    boundary = f"----snuBoundary{uuid.uuid4().hex}"
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode(
                "utf-8"
            )
        )
    for idx, fp in enumerate(files[:10]):
        ctype = mimetypes.guess_type(fp.name)[0] or "application/octet-stream"
        safe_fn = fp.name.replace('"', "_")
        header = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="files[{idx}]"; '
            f'filename="{safe_fn}"\r\nContent-Type: {ctype}\r\n\r\n'
        ).encode("utf-8")
        parts.append(header + fp.read_bytes() + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _validate_discord_webhook_url(url: str) -> str:
    clean = security.validate_external_url(url)
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() not in TRUSTED_DISCORD_HOSTS:
        raise security.SecurityPolicyError("디스코드 웹훅 주소는 공식 https://discord.com 도메인만 허용돼.")
    if not parsed.path.startswith("/api/webhooks/"):
        raise security.SecurityPolicyError("올바른 디스코드 웹훅 경로(/api/webhooks/...)가 아니야.")
    return clean


def send_to_discord_if_requested(
    *,
    channel_id: str = "",
    webhook_url: str = "",
    message: str = "",
    files: list[Path] | None = None,
) -> dict[str, Any]:
    file_list = [f for f in (files or []) if f.exists()][:10]
    total_bytes = sum(f.stat().st_size for f in file_list)
    if total_bytes > MAX_DISCORD_UPLOAD_BYTES:
        return {
            "delivered": False,
            "skipped": True,
            "reason": f"첨부 총 크기({round(total_bytes / 1048576, 2)} MB)가 디스코드 전송 한도(10MB)를 넘어 파일 전송만 건너뛰었어.",
        }

    opener = security.build_safe_opener()
    wh = (webhook_url or os.environ.get("SNU_DISCORD_WEBHOOK_URL", "")).strip()
    if wh and (channel_id == "webhook" or webhook_url or (not channel_id and is_auto_webhook_enabled())):
        safe_wh = _validate_discord_webhook_url(wh)
        body, ctype = _multipart_body(
            {"payload_json": json.dumps({"content": message}, ensure_ascii=False)},
            file_list,
        )
        req = urllib.request.Request(
            safe_wh,
            data=body,
            headers={"Content-Type": ctype, "User-Agent": f"snu-skill/{__version__}"},
            method="POST",
        )
        with opener.open(req, timeout=45) as r:
            return {"delivered": True, "via": "discord_webhook", "status": r.status}

    if not channel_id:
        return {"delivered": False}

    if not re.fullmatch(r"\d{15,22}", channel_id.strip()):
        return {"delivered": False, "error": "유효하지 않은 디스코드 채널 ID 형식이야(웹훅 전송은 `--discord-channel webhook`을 지정해 줘)."}
    cid = channel_id.strip()

    bot_token = os.environ.get("SNU_DISCORD_BOT_TOKEN", "").strip()
    if bot_token:
        body, ctype = _multipart_body(
            {"payload_json": json.dumps({"content": message}, ensure_ascii=False)},
            file_list,
        )
        req = urllib.request.Request(
            f"https://discord.com/api/v10/channels/{cid}/messages",
            data=body,
            headers={
                "Content-Type": ctype,
                "Authorization": f"Bot {bot_token}",
                "User-Agent": f"DiscordBot (https://github.com/snu-skill, {__version__})",
            },
            method="POST",
        )
        with opener.open(req, timeout=45) as r:
            return {"delivered": True, "via": "discord_bot_api", "status": r.status}

    if shutil.which("discord-api"):
        cmd = [
            "discord-api",
            "POST",
            f"/channels/{cid}/messages",
            json.dumps({"content": message}, ensure_ascii=False),
        ]
        for fp in file_list:
            cmd.extend(["--file", str(fp)])
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
        )
        if proc.returncode != 0:
            return {"delivered": False, "error": (proc.stderr or proc.stdout).strip()[:200]}
        return {"delivered": True, "via": "discord_cli"}

    return {
        "delivered": False,
        "error": "디스코드 전송을 위해 `SNU_DISCORD_WEBHOOK_URL`(+ `--discord-channel webhook`) 또는 `SNU_DISCORD_BOT_TOKEN`을 설정해 줘.",
    }
