"""
Optional notification / file-delivery adapters.

Core tools always return pure structured data (paths, text, base64 images, URLs)
so CLI agents, MCP clients, and Website AI Connectors work with zero Discord coupling.
Discord delivery runs ONLY when explicitly requested via `--discord-channel` or webhook env.
"""

from __future__ import annotations

import json
import mimetypes
import os
import shutil
import subprocess
import urllib.request
import uuid
from pathlib import Path
from typing import Any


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
        header = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="files[{idx}]"; '
            f'filename="{fp.name}"\r\nContent-Type: {ctype}\r\n\r\n'
        ).encode("utf-8")
        parts.append(header + fp.read_bytes() + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def send_to_discord_if_requested(
    *,
    channel_id: str = "",
    webhook_url: str = "",
    message: str = "",
    files: list[Path] | None = None,
) -> dict[str, Any]:
    file_list = [f for f in (files or []) if f.exists()][:10]
    wh = webhook_url or os.environ.get("SNU_DISCORD_WEBHOOK_URL", "").strip()

    # 1. Standard Discord Webhook URL (works on ANY user's laptop or server!)
    if wh:
        body, ctype = _multipart_body(
            {"payload_json": json.dumps({"content": message}, ensure_ascii=False)},
            file_list,
        )
        req = urllib.request.Request(
            wh,
            data=body,
            headers={"Content-Type": ctype, "User-Agent": "snu-skill/0.2"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=45) as r:
            return {"delivered": True, "via": "discord_webhook", "status": r.status}

    if not channel_id:
        return {"delivered": False}

    # 2. Standard Discord Bot Token (`SNU_DISCORD_BOT_TOKEN`)
    bot_token = os.environ.get("SNU_DISCORD_BOT_TOKEN", "").strip()
    if bot_token:
        body, ctype = _multipart_body(
            {"payload_json": json.dumps({"content": message}, ensure_ascii=False)},
            file_list,
        )
        req = urllib.request.Request(
            f"https://discord.com/api/v10/channels/{channel_id}/messages",
            data=body,
            headers={
                "Content-Type": ctype,
                "Authorization": f"Bot {bot_token}",
                "User-Agent": "DiscordBot (https://github.com/snu-skill, 0.2)",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=45) as r:
            return {"delivered": True, "via": "discord_bot_api", "status": r.status}

    # 3. Optional local `discord-api` CLI helper if available on PATH
    if shutil.which("discord-api"):
        cmd = [
            "discord-api",
            "POST",
            f"/channels/{channel_id}/messages",
            json.dumps({"content": message}, ensure_ascii=False),
        ]
        for fp in file_list:
            cmd.extend(["--file", str(fp)])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        if proc.returncode != 0:
            raise RuntimeError(f"디스코드 전송 실패: {(proc.stderr or proc.stdout).strip()}")
        return {"delivered": True, "via": "discord_cli"}

    raise RuntimeError(
        "디스코드 전송을 요청했지만 `SNU_DISCORD_WEBHOOK_URL` 또는 `SNU_DISCORD_BOT_TOKEN`이 설정되어 있지 않아."
    )
