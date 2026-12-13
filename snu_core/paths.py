"""OS-standard secure storage paths strictly outside any Git repository."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any


def _real_user_home() -> Path:
    if os.name != "nt":
        try:
            import pwd

            pw_dir = pwd.getpwuid(os.getuid()).pw_dir
            if pw_dir:
                return Path(pw_dir)
        except Exception:
            pass
    return Path.home()


def get_data_dir() -> Path:
    """Return OS-native private user data directory (never inside the Git repo)."""
    override = os.environ.get("SNU_DATA_DIR", "").strip()
    if override:
        base = Path(override).expanduser().resolve()
    elif sys.platform == "darwin":
        base = _real_user_home() / "Library" / "Application Support" / "snu"
    elif os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        base = (Path(local_app) if local_app else (_real_user_home() / "AppData" / "Local")) / "snu"
    else:
        xdg = os.environ.get("XDG_DATA_HOME", "").strip()
        base = (Path(xdg) if xdg else (_real_user_home() / ".local" / "share")) / "snu"

    for sub in (base, base / "downloads", base / "views"):
        sub.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(sub, 0o700)
            except OSError:
                pass
    return base


def auth_file() -> Path:
    return get_data_dir() / "auth.json"


def guest_jwt_file() -> Path:
    return get_data_dir() / "guest_jwt.json"


def browser_state_file() -> Path:
    return get_data_dir() / "browser_state.json"


def local_browser_session_file() -> Path:
    return get_data_dir() / "local_browser.json"


def browser_lock_file() -> Path:
    return get_data_dir() / "browser.lock"


def connector_secret_file() -> Path:
    return get_data_dir() / "connector_secret.json"


def downloads_dir() -> Path:
    return get_data_dir() / "downloads"


def views_dir() -> Path:
    return get_data_dir() / "views"


def chrome_profile_dir() -> Path:
    d = get_data_dir() / "chrome-profile"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def is_safe_media_file(candidate: Path) -> bool:
    """Allow public/remote serving ONLY for .pdf/.png inside downloads/ or views/."""
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return False
    if not resolved.is_file():
        return False
    if resolved.suffix.lower() not in (".pdf", ".png"):
        return False
    dl_root = downloads_dir().resolve()
    vw_root = views_dir().resolve()
    return resolved.is_relative_to(dl_root) or resolved.is_relative_to(vw_root)


def write_private_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def read_private_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
