"""
OS-standard secure storage paths strictly outside the Git repository.

Hardened through Round 4:
- Rejects `SNU_DATA_DIR` / `XDG_DATA_HOME` paths inside the skill repository.
- Detects symlinks and Windows directory junctions / reparse points on Python 3.10+ (`st_file_attributes & 0x400`).
- Provides separate `chrome-profile` and `chrome-login-profile` directories so opening a visible
  login window never forces termination of a running headless `web-view` reader browser.
- Re-entrant cross-thread and cross-process file lock (`msvcrt.LK_NBLCK` bounded retry on Windows,
  `fcntl.flock` on POSIX).
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
_THREAD_HELD_LOCKS = threading.local()
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _is_link_or_junction(p: Path) -> bool:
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
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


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


def _assert_not_symlink_or_inside_repo(p: Path) -> None:
    if _is_link_or_junction(p):
        raise PermissionError(f"보안을 위해 데이터 폴더에는 심볼릭 링크/연결점을 허용하지 않아: {p}")
    resolved_repo = REPO_ROOT.resolve()
    resolved_target = p.resolve() if p.exists() else p.parent.resolve() / p.name
    if resolved_target == resolved_repo or resolved_target.is_relative_to(resolved_repo):
        raise PermissionError("보안을 위해 데이터 폴더는 스킬 Git 저장소 바깥이어야 해.")


def get_data_dir() -> Path:
    """Return OS-native private user data directory (strictly outside the Git repo)."""
    override = os.environ.get("SNU_DATA_DIR", "").strip()
    if override:
        cand = Path(override).expanduser()
        if not cand.is_absolute():
            raise PermissionError("`SNU_DATA_DIR`는 절대 경로여야 해.")
        base = cand
    elif sys.platform == "darwin":
        base = _real_user_home() / "Library" / "Application Support" / "snu"
    elif os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        root = (
            Path(local_app)
            if (local_app and Path(local_app).is_absolute())
            else (_real_user_home() / "AppData" / "Local")
        )
        base = root / "snu"
    else:
        xdg = os.environ.get("XDG_DATA_HOME", "").strip()
        root = (
            Path(xdg)
            if (xdg and Path(xdg).is_absolute())
            else (_real_user_home() / ".local" / "share")
        )
        base = root / "snu"

    _assert_not_symlink_or_inside_repo(base)
    for sub in (base, base / "downloads", base / "views"):
        if sub.exists() and _is_link_or_junction(sub):
            raise PermissionError(f"보호 폴더가 심볼릭 링크/연결점으로 변경되어 거부했어: {sub}")
        sub.mkdir(mode=0o700, parents=True, exist_ok=True)
        if _is_link_or_junction(sub):
            raise PermissionError(f"보호 폴더 심볼릭 링크 감지: {sub}")
        if os.name != "nt":
            try:
                os.chmod(sub, 0o700)
            except OSError:
                pass
    resolved_base = base.resolve()
    resolved_repo = REPO_ROOT.resolve()
    if resolved_base == resolved_repo or resolved_base.is_relative_to(resolved_repo):
        raise PermissionError("보안을 위해 데이터 폴더는 스킬 Git 저장소 바깥이어야 해.")
    return resolved_base


def auth_file() -> Path:
    return get_data_dir() / "auth.json"


def etl_auth_file() -> Path:
    return get_data_dir() / "etl_auth.json"


def guest_jwt_file() -> Path:
    return get_data_dir() / "guest_jwt.json"


def browser_state_file() -> Path:
    return get_data_dir() / "browser_state.json"


def mysnu_state_file() -> Path:
    """Cached mySNU/SHINE session cookies (`0600`), tied to the SSO session they were opened from."""
    return get_data_dir() / "mysnu_state.json"


def library_seat_state_file() -> Path:
    """Cached library seat-booking site (k-rsv) session cookies (`0600`), tied to the SSO session they came from."""
    return get_data_dir() / "library_seat_state.json"


def local_browser_session_file() -> Path:
    return get_data_dir() / "local_browser.json"


def local_login_browser_session_file() -> Path:
    return get_data_dir() / "local_login_browser.json"


def browser_lock_file() -> Path:
    return get_data_dir() / "browser.lock"


@contextlib.contextmanager
def login_state_lock() -> Iterator[None]:
    """Held briefly around every write of the saved login and of site sessions tied to it (and the
    check that the login is still the one they belong to). Never held while waiting on a site or a
    browser; taken after `browser_operation_lock` when both are held."""
    with file_lock(get_data_dir() / "login_state.lock", timeout_sec=30.0):
        yield


def connector_secret_file() -> Path:
    return get_data_dir() / "connector_secret.json"


def connector_secret_lock_file() -> Path:
    return get_data_dir() / "connector_secret.lock"


def downloads_dir() -> Path:
    return get_data_dir() / "downloads"


def views_dir() -> Path:
    return get_data_dir() / "views"


def _ensure_private_profile_dir(name: str) -> Path:
    d = get_data_dir() / name
    if d.exists() and _is_link_or_junction(d):
        raise PermissionError("크롬 프로필 폴더에는 심볼릭 링크를 사용할 수 없어.")
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def chrome_profile_dir() -> Path:
    return _ensure_private_profile_dir("chrome-profile")


def chrome_login_profile_dir() -> Path:
    return _ensure_private_profile_dir("chrome-login-profile")


_PATH_LOCKS: dict[str, threading.Lock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _thread_lock_for(key: str) -> threading.Lock:
    with _PATH_LOCKS_GUARD:
        return _PATH_LOCKS.setdefault(key, threading.Lock())


@contextlib.contextmanager
def file_lock(lock_path: Path, *, timeout_sec: float = 60.0) -> Iterator[None]:
    """Re-entrant cross-thread and cross-process exclusive file lock.

    Each lock file has its own thread lock, so holding one (the browser, while a phone approval is
    awaited) never holds up another (the short login-state lock); both waits honour `timeout_sec`."""
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = str(lock_path.resolve())
    held: dict[str, int] | None = getattr(_THREAD_HELD_LOCKS, "counts", None)
    if held is None:
        held = {}
        _THREAD_HELD_LOCKS.counts = held

    if held.get(key, 0) > 0:
        held[key] += 1
        try:
            yield
        finally:
            held[key] -= 1
        return

    deadline = time.monotonic() + max(1.0, timeout_sec)
    too_long = f"다른 작업이 잠금을 쓰고 있어서 기다리다 멈췄어({timeout_sec:.0f}초, {lock_path.name}). 잠시 뒤 다시 해 줘."
    thread_lock = _thread_lock_for(key)
    if not thread_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
        raise TimeoutError(too_long)
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        locked = False
        try:
            while True:
                try:
                    if os.name == "nt":
                        import msvcrt  # type: ignore

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(too_long) from None
                    time.sleep(0.15)

            held[key] = 1
            try:
                yield
            finally:
                held.pop(key, None)
        finally:
            if locked:
                try:
                    if os.name == "nt":
                        import msvcrt  # type: ignore

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
                except Exception:
                    pass
            os.close(fd)
    finally:
        thread_lock.release()


@contextlib.contextmanager
def browser_operation_lock() -> Iterator[None]:
    with file_lock(browser_lock_file(), timeout_sec=90.0):
        yield


SAFE_SERVABLE_DOWNLOAD_EXTS = (
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".pptx",
    ".ppt",
    ".docx",
    ".doc",
    ".xlsx",
    ".xls",
    ".csv",
    ".txt",
    ".md",
    ".hwp",
    ".hwpx",
    ".ipynb",
    ".py",
    ".zip",
)


def is_safe_media_file(candidate: Path) -> bool:
    """Allow public/remote serving ONLY for real non-symlink safe attachments inside downloads/ or .png in views/."""
    try:
        data_root = get_data_dir()
        dl_root = downloads_dir()
        vw_root = views_dir()
        if _is_link_or_junction(candidate):
            return False
        cur = candidate
        for _ in range(8):
            if _is_link_or_junction(cur):
                return False
            if cur == data_root or cur.parent == cur:
                break
            cur = cur.parent
        resolved = candidate.resolve(strict=True)
    except (OSError, PermissionError):
        return False
    if not resolved.is_file():
        return False
    if not resolved.is_relative_to(data_root):
        return False
    ext = resolved.suffix.lower()
    if resolved.is_relative_to(vw_root):
        return ext == ".png"
    if resolved.is_relative_to(dl_root):
        return ext in SAFE_SERVABLE_DOWNLOAD_EXTS
    return False


def write_private_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists() and _is_link_or_junction(path):
        raise PermissionError(f"심볼릭 링크 파일에는 쓸 수 없어: {path}")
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


def write_private_bytes(path: Path, data: bytes) -> None:
    """Write `data` to `path` readable only by the owner (0600), via a temp file and rename.

    A rename replaces an existing file instead of keeping its old permissions, and a symlink at
    `path` is refused rather than followed.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if _is_link_or_junction(path):
        raise PermissionError(f"심볼릭 링크 파일에는 쓸 수 없어: {path}")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".part")
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


@contextlib.contextmanager
def private_temp_json(payload: dict[str, Any]) -> Iterator[Path]:
    """A short-lived owner-only JSON file in the data folder (e.g. cookies handed to a browser), removed after."""
    fd, name = tempfile.mkstemp(dir=str(get_data_dir()), prefix=".tmp_state.", suffix=".json")
    os.close(fd)
    fp = Path(name)
    try:
        write_private_json(fp, payload)
        yield fp
    finally:
        fp.unlink(missing_ok=True)


def read_private_json(path: Path) -> dict[str, Any] | None:
    if not path.exists() or _is_link_or_junction(path):
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def is_valid_browser_state_file(fp: Path) -> bool:
    """Return True only if `fp` is a non-empty regular JSON file containing well-formed cookie objects."""
    try:
        if not fp.exists() or _is_link_or_junction(fp) or fp.stat().st_size <= 0:
            return False
        data = json.loads(fp.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return False
        cookies = data.get("cookies")
        if not isinstance(cookies, list):
            return False
        for item in cookies:
            if not isinstance(item, dict):
                return False
            name = item.get("name")
            val = item.get("value")
            dom = item.get("domain")
            if not (
                isinstance(name, str)
                and bool(name.strip())
                and isinstance(val, str)
                and isinstance(dom, str)
                and bool(dom.strip())
            ):
                return False
        return True
    except Exception:
        return False


# Every temp file that holds session cookies. A late browser dump (see `save_browser_state`) can
# land after we removed the file, so leftovers are swept by name. Versions before 1.4.0 opened each
# site in the browser and wrote `.<site>_capture.*.tmp` / `.etl_state.*.json`; those are swept too,
# so an upgrade leaves no cookies behind.
_OLD_CAPTURE_LABELS = ("mysnu", "career", "sugang", "krsv", "extra", "ssims", "sfims")
_STATE_TEMP_GLOBS = (
    ".cand_state.*.json",
    ".tmp_state.*.json",
    ".primo_pair.*.json",
    *(f".{label}_capture.*.tmp" for label in _OLD_CAPTURE_LABELS),
    ".etl_state.*.json",
)
LATE_STATE_WAIT_SEC = 60.0
STALE_STATE_TEMP_SEC = 600.0


def remove_stale_state_temps(data_dir: Path | None = None, *, max_age_sec: float = STALE_STATE_TEMP_SEC) -> None:
    """Delete state dumps a late browser write left behind; they hold session cookies."""
    base = data_dir or get_data_dir()
    now = time.time()
    for pattern in _STATE_TEMP_GLOBS:
        for fp in base.glob(pattern):
            try:
                if fp.is_file() and not _is_link_or_junction(fp) and now - fp.stat().st_mtime > max_age_sec:
                    fp.unlink()
            except OSError:
                pass


def wait_for_browser_state(fp: Path, *, wait_sec: float, sleep_fn: Callable[[float], None] | None = None) -> bool:
    """True once `fp` holds a valid state dump, polling up to `wait_sec` for a write that lands late."""
    sleep = sleep_fn or time.sleep
    deadline = time.monotonic() + max(0.0, wait_sec)
    while True:
        if is_valid_browser_state_file(fp):
            return True
        if time.monotonic() >= deadline:
            return False
        sleep(1.0)


def save_browser_state(browser: Any, fp: Path) -> bool:
    """Dump the browser's cookies into `fp` (a private temp file); True when a valid dump is there.

    A browser that may write late (the server browser) is given LATE_STATE_WAIT_SEC more after its
    save call gave up, so a busy server doesn't look like a lost login. Older leftovers are swept.
    """
    from . import security  # security imports paths

    remove_stale_state_temps(fp.parent)
    try:
        saved = bool(browser.save_state(fp))
    except security.SecurityPolicyError:  # a PermissionError, so an OSError: keep it fail-closed
        raise
    except (OSError, subprocess.SubprocessError):
        saved = False
    if saved and is_valid_browser_state_file(fp):
        return True
    late = getattr(browser, "state_may_land_late", False) is True
    return wait_for_browser_state(fp, wait_sec=LATE_STATE_WAIT_SEC if late else 0.0)


# Site sessions opened from a login; a new login makes them all stale.
_SITE_SESSION_FILES = (
    "mysnu_state.json", "library_seat_state.json", "career_state.json", "extra_session.json",
    "sugang_state.json", "facility_state.json",
)


def commit_login_state(state: dict[str, Any]) -> None:
    """Replace the saved login with one the student just finished (already checked alive).

    The previous login's library pass and site sessions go first, so nothing of one account is
    ever used with the other's cookies; the new state is then written in one rename."""
    if not isinstance(state, dict) or not isinstance(state.get("cookies"), list):
        raise ValueError("login state without cookies")
    with browser_operation_lock(), login_state_lock():
        data_dir = get_data_dir()
        auth_file().unlink(missing_ok=True)
        for name in _SITE_SESSION_FILES:
            (data_dir / name).unlink(missing_ok=True)
        write_private_json(browser_state_file(), {"cookies": state["cookies"], "origins": state.get("origins") or []})


def merge_site_cookies(cookies: list[dict[str, Any]], hosts: frozenset[str] | set[str], *, opened_from: str) -> None:
    """Put one site's fresh cookies into the saved login, replacing that site's old ones only, and
    only while the saved login is still `opened_from` (the login the site was opened with)."""
    from . import sso  # sso imports paths

    hosts = {h.lower() for h in hosts}

    def host(c: dict[str, Any]) -> str:
        return str(c.get("domain") or "").lower().lstrip(".")

    with login_state_lock():
        state = sso.read_saved_state() or {}
        if not opened_from or sso.fingerprint(sso.sso_cookies(state)) != opened_from:
            raise sso.LoginChanged()
        kept = [c for c in state.get("cookies") or [] if isinstance(c, dict) and host(c) not in hosts]
        new = [c for c in cookies if isinstance(c, dict) and host(c) in hosts]
        write_private_json(browser_state_file(), {"cookies": kept + new, "origins": state.get("origins") or []})


def commit_primo_state_pair(cookies: list[dict[str, Any]], jwt_token: str, *, opened_from: str | None = None) -> bool:
    """Save the library walk's cookies and the new library pass together, rolling back on failure;
    with `opened_from`, only while the saved login is still the one the walk started from."""
    with login_state_lock():
        if opened_from is not None:
            from . import sso  # sso imports paths

            if sso.fingerprint() != opened_from:
                raise sso.LoginChanged()
        return _commit_primo_state_pair(cookies, jwt_token)


_LIBRARY_COOKIE_HOSTS = ("exlibrisgroup.com", "lib.snu.ac.kr", "library.snu.ac.kr")


def _is_library_cookie(c: dict[str, Any]) -> bool:
    host = str(c.get("domain") or "").lower().lstrip(".")
    return any(host == h or host.endswith("." + h) for h in _LIBRARY_COOKIE_HOSTS)


def _commit_primo_state_pair(cookies: list[dict[str, Any]], jwt_token: str) -> bool:
    if not isinstance(cookies, list) or not all(
        isinstance(c, dict) and isinstance(c.get("name"), str) and c["name"].strip()
        and isinstance(c.get("value"), str) and isinstance(c.get("domain"), str) and c["domain"].strip()
        for c in cookies
    ):
        return False  # a malformed walk result is never written
    data_dir = get_data_dir()
    state_fp = browser_state_file()
    auth_fp = auth_file()
    prev_state_bytes = state_fp.read_bytes() if (state_fp.exists() and not _is_link_or_junction(state_fp)) else None
    fd, tmp_name = tempfile.mkstemp(dir=str(data_dir), prefix=".primo_pair.", suffix=".json")
    os.close(fd)
    tmp_state = Path(tmp_name)
    try:
        # only the library's own cookies come from the walk; everything else (the SSO login, an eTL
        # session saved meanwhile for the same login) stays as the saved file has it now
        latest = read_private_json(state_fp) or {}
        kept = [c for c in latest.get("cookies") or [] if isinstance(c, dict) and not _is_library_cookie(c)]
        fresh = [c for c in cookies if isinstance(c, dict) and _is_library_cookie(c)]
        write_private_json(tmp_state, {"cookies": kept + fresh, "origins": latest.get("origins") or []})
        if not is_valid_browser_state_file(tmp_state):
            return False
        os.replace(tmp_state, state_fp)
        try:
            write_private_json(auth_fp, {"jwt": jwt_token, "saved_at": int(time.time())})
        except Exception:
            try:
                if prev_state_bytes is not None:
                    write_private_json(state_fp, json.loads(prev_state_bytes.decode("utf-8")))
                else:
                    state_fp.unlink(missing_ok=True)
            except Exception:
                state_fp.unlink(missing_ok=True)
                auth_fp.unlink(missing_ok=True)
            raise
        return True
    finally:
        tmp_state.unlink(missing_ok=True)
