#!/usr/bin/env python3
"""
Cross-platform installer for `snu-skill` (macOS / Windows / Linux).

Safely installs `snu` without deleting unrelated directories or corrupting existing MCP configs.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

REPO_ROOT = Path(__file__).resolve().parent
LAUNCHER = REPO_ROOT / "scripts" / "snu"


def _link_or_copy_skill(dest: Path, *, copy_mode: bool = False, force: bool = False) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)

    # Guard 1: never delete the repository itself if cloned directly into the target skill path!
    if dest.exists():
        try:
            if dest.resolve() == REPO_ROOT.resolve():
                if dest.is_symlink():
                    return f"already linked -> {dest}"
                return f"in-place repository detected -> {dest}"
        except OSError:
            pass

    if dest.is_symlink():
        dest.unlink()
    elif dest.exists():
        if not force:
            return (
                f"skipped (existing folder at {dest}; re-run with `--force` to back up and replace)"
            )
        backup = dest.with_name(f"{dest.name}.bak.{int(time.time())}")
        dest.rename(backup)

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
        raw = config_path.read_text(encoding="utf-8").strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    return f"skipped (non-object JSON in {config_path})"
                data = parsed
            except json.JSONDecodeError as e:
                return f"skipped (failed to parse existing {config_path}: {e}; refused to overwrite)"
        shutil.copy2(config_path, config_path.with_suffix(config_path.suffix + ".bak"))

    servers = data.setdefault("mcpServers", {})
    servers["snu"] = {
        "command": sys.executable,
        "args": ["-B", str(LAUNCHER), "mcp"],
        "env": {"PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"},
    }

    fd, tmp_name = tempfile.mkstemp(dir=str(config_path.parent), prefix=".mcp.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_name, config_path)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise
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
        choices=["auto", "all", "claude", "agents", "codex", "gemini", "antigravity", "claude-desktop", "cursor"],
        default="auto",
        help="설치 대상 (기본 auto: 현재 컴퓨터에 있는 AI 도구 폴더에 자동 설치)",
    )
    ap.add_argument("--copy", action="store_true", help="심볼릭 링크 대신 파일 복사로 설치")
    ap.add_argument("--force", action="store_true", help="기존 폴더가 있을 때 .bak 백업 후 교체")
    args = ap.parse_args()

    home = Path.home()
    skill_targets = {
        "claude": (home / ".claude", home / ".claude/skills/snu"),
        "agents": (home / ".agents", home / ".agents/skills/snu"),
        "codex": (home / ".codex", home / ".codex/skills/snu"),
        "gemini": (home / ".gemini", home / ".gemini/skills/snu"),
        "antigravity": (home / ".gemini/config", home / ".gemini/config/skills/snu"),
    }

    actions: list[str] = []
    if args.target in ("auto", "all", "claude", "agents", "codex", "gemini", "antigravity"):
        for key, (root_dir, skill_dest) in skill_targets.items():
            if args.target == key or args.target == "all" or (args.target == "auto" and root_dir.exists()):
                actions.append(
                    f"[{key}] {_link_or_copy_skill(skill_dest, copy_mode=args.copy, force=args.force)}"
                )

        if args.target == "auto" and not actions:
            for key in ("claude", "agents"):
                actions.append(
                    f"[{key}] {_link_or_copy_skill(skill_targets[key][1], copy_mode=args.copy, force=args.force)}"
                )

    if args.target in ("all", "claude-desktop"):
        actions.append(f"[claude-desktop] {_register_mcp_json(_claude_desktop_config())}")

    if args.target in ("all", "cursor") or (args.target == "auto" and (home / ".cursor").exists()):
        actions.append(f"[cursor] {_register_mcp_json(home / '.cursor/mcp.json')}")

    print("snu-skill 설치 처리 결과:")
    for line in actions:
        print(f"  - {line}")
    print("\n웹사이트 AI(Claude 웹 커스텀 커넥터 / ChatGPT Actions) 연결은 아래 명령으로 실행할 수 있어:")
    print(f'  "{sys.executable}" -B "{LAUNCHER}" serve --port 8765')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
