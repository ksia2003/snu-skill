#!/usr/bin/env -S python3 -B
"""
Cross-platform installer for `snu-skill` (macOS / Windows / Linux).

Installs `snu` as:
1. CLI Agent Skill (`SKILL.md` + `scripts/snu`) for Claude Code, Codex CLI, Gemini CLI / Antigravity
2. Local MCP Server entry for Claude Desktop and Cursor
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
LAUNCHER = REPO_ROOT / "scripts" / "snu"


def _link_or_copy_skill(dest: Path, copy_mode: bool = False) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink() or dest.exists():
        if dest.is_symlink() or dest.is_file():
            dest.unlink()
        else:
            shutil.rmtree(dest)

    if not copy_mode:
        try:
            dest.symlink_to(REPO_ROOT, target_is_directory=True)
            return f"symlinked -> {dest}"
        except OSError:
            pass

    shutil.copytree(
        REPO_ROOT,
        dest,
        ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".state"),
    )
    return f"copied -> {dest}"


def _register_mcp_json(config_path: Path) -> str:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict = {}
    if config_path.exists():
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    servers = data.setdefault("mcpServers", {})
    servers["snu"] = {
        "command": sys.executable,
        "args": ["-B", str(LAUNCHER), "mcp"],
    }
    config_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return f"registered MCP -> {config_path}"


def _claude_desktop_config() -> Path:
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library/Application Support/Claude/claude_desktop_config.json"
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else (home / "AppData/Roaming")
        return base / "Claude/claude_desktop_config.json"
    return home / ".config/Claude/claude_desktop_config.json"


def main() -> int:
    ap = argparse.ArgumentParser(description="Install snu-skill for CLI AIs and MCP clients")
    ap.add_argument(
        "--target",
        choices=["auto", "all", "claude", "agents", "codex", "claude-desktop", "cursor"],
        default="auto",
        help="설치 대상 (기본 auto: 현재 컴퓨터에 있는 AI 도구 폴더에 자동 설치)",
    )
    ap.add_argument("--copy", action="store_true", help="심볼릭 링크 대신 파일 복사로 설치")
    args = ap.parse_args()

    home = Path.home()
    skill_targets = {
        "claude": (home / ".claude", home / ".claude/skills/snu"),
        "agents": (home / ".agents", home / ".agents/skills/snu"),
        "codex": (home / ".codex", home / ".codex/skills/snu"),
    }

    actions: list[str] = []
    if args.target in ("auto", "all", "claude", "agents", "codex"):
        for key, (root_dir, skill_dest) in skill_targets.items():
            if args.target == key or args.target == "all" or (args.target == "auto" and root_dir.exists()):
                actions.append(f"[{key}] {_link_or_copy_skill(skill_dest, copy_mode=args.copy)}")

        # auto 모드에서 아무 폴더도 아직 없으면 표준 .agents/skills/snu 와 .claude/skills/snu 에 기본 설치
        if args.target == "auto" and not actions:
            for key in ("claude", "agents"):
                actions.append(f"[{key}] {_link_or_copy_skill(skill_targets[key][1], copy_mode=args.copy)}")

    if args.target in ("all", "claude-desktop"):
        actions.append(f"[claude-desktop] {_register_mcp_json(_claude_desktop_config())}")

    if args.target in ("all", "cursor") or (args.target == "auto" and (home / ".cursor").exists()):
        actions.append(f"[cursor] {_register_mcp_json(home / '.cursor/mcp.json')}")

    print("snu-skill 설치 완료:")
    for line in actions:
        print(f"  - {line}")
    print("\n웹사이트 AI(Claude 웹 커스텀 커넥터 / ChatGPT Actions) 연결은 아래 명령으로 실행할 수 있어:")
    print(f"  {sys.executable} -B {LAUNCHER} serve --port 8765")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
