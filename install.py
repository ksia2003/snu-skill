#!/usr/bin/env python3
"""
Cross-platform installer for `snu-skill` (macOS / Windows / Linux).

Hardened through Round 4:
- Compares the ENTIRE `mcpServers.snu` object before writing: leaves identical entries untouched,
  and refuses to overwrite ANY customized field (`command`, `env`, `disabled`, etc.) without `--force`.
- Uses nanosecond-precision unique backup names (`.bak.<time_ns>`) so rapid repeated `--force` runs
  never collide or overwrite existing `.bak` backups.
- Detects Windows directory junctions on Python 3.10+ via `st_file_attributes & 0x400`.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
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
DIST_ITEMS = (
    "SKILL.md",
    "README.md",
    "pyproject.toml",
    "install.py",
    "scripts",
    "snu_core",
    "references",
    "tests",
)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _is_link(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
        is_junc = getattr(p, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        if os.name == "nt":
            st = os.lstat(p)
            if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
                return True
    except OSError:
        return False
    return False


def _unique_backup_path(target: Path, *, prefer_plain_bak: bool = False) -> Path:
    if prefer_plain_bak:
        plain = target.with_suffix(target.suffix + ".bak")
        if not plain.exists() and not _is_link(plain):
            return plain
    while True:
        cand = target.with_name(f"{target.name}.bak.{time.time_ns()}")
        if not cand.exists() and not _is_link(cand):
            return cand


def _stage_clean_copy(staging_dir: Path) -> None:
    staging_dir.mkdir(parents=True, exist_ok=True)
    ignore_fn = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".DS_Store", "*.bak*")
    for item_name in DIST_ITEMS:
        src = REPO_ROOT / item_name
        if not src.exists():
            continue
        dst = staging_dir / item_name
        if src.is_dir():
            shutil.copytree(src, dst, ignore=ignore_fn)
        else:
            shutil.copy2(src, dst)
    (staging_dir / ".snu-skill-managed").write_text("snu-skill\n", encoding="utf-8")


def _link_or_copy_skill(
    dest: Path, *, copy_mode: bool = False, force: bool = False
) -> tuple[str, Path | None]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    exists_or_link = dest.exists() or _is_link(dest)

    if exists_or_link:
        try:
            if dest.resolve() == REPO_ROOT.resolve():
                if _is_link(dest) and not copy_mode:
                    return f"already linked -> {dest}", dest / "scripts" / "snu"
                if not _is_link(dest):
                    return f"in-place repository detected -> {dest}", LAUNCHER
        except OSError:
            pass

        if not force:
            kind = "symlink" if _is_link(dest) else "folder"
            return (
                f"skipped (existing {kind} at {dest}; re-run with `--force` to back up and replace)",
                None,
            )

    if not copy_mode:
        backup_link: Path | None = None
        if exists_or_link:
            backup_link = _unique_backup_path(dest)
            dest.rename(backup_link)
        try:
            dest.symlink_to(REPO_ROOT, target_is_directory=True)
            return f"symlinked -> {dest}", LAUNCHER
        except OSError:
            if backup_link is not None and backup_link.exists() and not dest.exists():
                backup_link.rename(dest)
                exists_or_link = True

    tmp_stage = Path(tempfile.mkdtemp(dir=str(dest.parent), prefix=f".{dest.name}.stage."))
    backup_dir: Path | None = None
    try:
        stage_target = tmp_stage / "snu"
        _stage_clean_copy(stage_target)
        if exists_or_link:
            backup_dir = _unique_backup_path(dest)
            dest.rename(backup_dir)
        stage_target.rename(dest)
        return f"copied -> {dest}", dest / "scripts" / "snu"
    except Exception:
        if backup_dir is not None and backup_dir.exists() and not dest.exists():
            try:
                backup_dir.rename(dest)
            except OSError:
                pass
        raise
    finally:
        shutil.rmtree(tmp_stage, ignore_errors=True)


def _register_mcp_json(config_path: Path, *, launcher_path: Path, force: bool = False) -> str:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict = {}
    had_existing = config_path.exists()
    if had_existing:
        raw = config_path.read_text(encoding="utf-8").strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    return f"skipped (non-object JSON in {config_path})"
                data = parsed
            except json.JSONDecodeError as e:
                return f"skipped (failed to parse existing {config_path}: {e}; refused to overwrite)"

    if "mcpServers" in data and not isinstance(data["mcpServers"], dict):
        return f"skipped (`mcpServers` in {config_path} is not a JSON object)"

    servers = data.setdefault("mcpServers", {})
    desired_entry = {
        "command": sys.executable,
        "args": ["-B", str(launcher_path), "mcp"],
        "env": {"PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"},
    }
    if "snu" in servers:
        if servers["snu"] == desired_entry:
            return f"already up-to-date -> {config_path}"
        if not force:
            return (
                f"skipped (existing customized `mcpServers.snu` in {config_path}; "
                "re-run with `--force` to back up and replace)"
            )

    if had_existing:
        bak_path = _unique_backup_path(config_path, prefer_plain_bak=True)
        shutil.copy2(config_path, bak_path)

    servers["snu"] = desired_entry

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


_PLAIN_WIN_PATH = re.compile(r"[\w.:\\/-]+")


def _snu_commands(launcher: Path, *, windows: bool | None = None) -> list[tuple[str, str]]:
    """How to run the skill, ready to paste: [(shell name or "", command prefix)]."""
    if not (os.name == "nt" if windows is None else windows):
        return [("", f"{shlex.quote(sys.executable)} -B {shlex.quote(str(launcher))}")]
    cmd = launcher.with_name("snu.cmd")
    if cmd.exists():
        try:
            rel: Path | None = cmd.relative_to(Path.cwd())
        except ValueError:
            rel = None
        program = str(rel) if rel is not None and _PLAIN_WIN_PATH.fullmatch(str(rel)) else str(cmd)
        if rel is not None and program == str(rel) and len(rel.parts) == 1:
            program = ".\\" + program  # PowerShell runs a file in the current folder only as .\name
        paths: list[str] = []
    else:
        program, paths = sys.executable, [str(launcher)]
    flags = ["-B"] if paths else []
    if all(_PLAIN_WIN_PATH.fullmatch(w) for w in [program, *paths]):
        # "scripts\\snu.cmd" or a plain path runs as is in both cmd and PowerShell
        return [("", " ".join([program, *flags, *paths]))]
    # Spaces, "&", "$" and the like: PowerShell takes a single-quoted program after "&" (a "'" is
    # doubled) and expands nothing inside; cmd takes it in double quotes, where "&" is plain text.
    def ps(w: str) -> str:
        return "'" + w.replace("'", "''") + "'"

    return [
        ("PowerShell", " ".join(["&", ps(program), *flags, *map(ps, paths)])),
        ("명령 프롬프트(cmd)", " ".join([f'"{program}"', *flags, *(f'"{w}"' for w in paths)])),
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install snu-skill for CLI AIs and MCP clients")
    ap.add_argument(
        "--target",
        choices=["auto", "all", "claude", "agents", "codex", "gemini", "antigravity", "claude-desktop", "cursor"],
        default="auto",
        help="설치 대상 (기본 auto: 현재 컴퓨터에 있는 AI 도구 폴더에 자동 설치)",
    )
    ap.add_argument("--copy", action="store_true", help="심볼릭 링크 대신 파일 복사로 설치")
    ap.add_argument("--force", action="store_true", help="기존 폴더/설정이 있을 때 .bak 백업 후 교체")
    args = ap.parse_args(argv)

    home = Path.home()
    skill_targets = {
        "claude": (home / ".claude", home / ".claude/skills/snu"),
        "agents": (home / ".agents", home / ".agents/skills/snu"),
        "codex": (home / ".codex", home / ".codex/skills/snu"),
        "gemini": (home / ".gemini", home / ".gemini/skills/snu"),
        "antigravity": (home / ".gemini/config", home / ".gemini/config/skills/snu"),
    }

    actions: list[str] = []
    effective_launcher = LAUNCHER

    if args.target in ("auto", "all", "claude", "agents", "codex", "gemini", "antigravity"):
        for key, (root_dir, skill_dest) in skill_targets.items():
            if args.target == key or args.target == "all" or (args.target == "auto" and root_dir.exists()):
                msg, installed_launcher = _link_or_copy_skill(
                    skill_dest, copy_mode=args.copy, force=args.force
                )
                actions.append(f"[{key}] {msg}")
                if args.copy and installed_launcher is not None and installed_launcher.exists():
                    effective_launcher = installed_launcher

        if args.target == "auto" and not actions:
            for key in ("claude", "agents"):
                msg, installed_launcher = _link_or_copy_skill(
                    skill_targets[key][1], copy_mode=args.copy, force=args.force
                )
                actions.append(f"[{key}] {msg}")
                if args.copy and installed_launcher is not None and installed_launcher.exists():
                    effective_launcher = installed_launcher

    if args.target in ("all", "claude-desktop"):
        actions.append(
            f"[claude-desktop] {_register_mcp_json(_claude_desktop_config(), launcher_path=effective_launcher, force=args.force)}"
        )

    if args.target in ("all", "cursor") or (args.target == "auto" and (home / ".cursor").exists()):
        actions.append(
            f"[cursor] {_register_mcp_json(home / '.cursor/mcp.json', launcher_path=effective_launcher, force=args.force)}"
        )

    print("snu-skill 설치 처리 결과:")
    for line in actions:
        print(f"  - {line}")
    print("\n다음 단계: 쓰던 AI 도구를 다시 시작해.")
    print("도서관 대출·eTL 같은 개인 기능은 처음 한 번 서울대 로그인이 필요해. AI에게 \"서울대 로그인해 줘\"라고 하면 돼.")
    print("직접 하려면 아래 두 줄을 차례로 실행해 (통합아이디 자리에 본인 아이디, 휴대폰 앱에서 번호만 승인):")
    for shell, run in _snu_commands(effective_launcher):
        if shell:
            print(f"  [{shell}]")
        print(f"  {run} auth login --mobile --id 통합아이디")
        print(f"  {run} auth save")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
