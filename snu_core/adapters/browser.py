"""
Pluggable Browser Adapter (zero required third-party dependencies).

Hardened after security & portability review:
- Removed `--remote-allow-origins=*` so local web pages cannot hijack the CDP port.
- RFC 6455 WebSocket validates `Sec-WebSocket-Accept`, sends properly masked `pong` frames
  with payload, keeps a persistent connection with hard deadlines, and pins `targetId`.
- Reattaches to an active local Chrome session (`local_browser.json`) across `open -> next`
  and `auth login --no-wait -> auth save`, with thread-safe locking.
- Preserves session cookies (`expires <= 0` omitted on `Network.setCookies`).
- Uses `stdin=subprocess.DEVNULL` and `encoding="utf-8"` on all child processes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .. import paths

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_BROWSER_LOCK = threading.RLock()


def _validate_nav_url(url: str) -> str:
    u = (url or "").strip()
    if u.startswith(("http://", "https://", "about:blank")):
        return u
    if u.startswith("file:///") and u.lower().split("#", 1)[0].endswith(".pdf"):
        return u
    raise ValueError(f"허용되지 않는 브라우저 이동 주소 형식이야: {u[:60]}")


class _LocalWebSocket:
    """RFC 6455 WebSocket client for 127.0.0.1 Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: float = 25.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        resource = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

        self._sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        handshake = (
            f"GET {resource} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(handshake.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket handshake closed unexpectedly.")
            buf += chunk
        header_bytes, self._leftover = buf.split(b"\r\n\r\n", 1)
        lines = header_bytes.decode("latin-1", "replace").split("\r\n")
        if " 101 " not in lines[0]:
            raise RuntimeError(f"CDP WebSocket handshake failed: {lines[0]}")
        hdrs = {
            k.strip().lower(): v.strip()
            for line in lines[1:]
            if ":" in line
            for k, v in [line.split(":", 1)]
        }
        if hdrs.get("sec-websocket-accept") != expected_accept:
            self.close()
            raise RuntimeError("CDP WebSocket Sec-WebSocket-Accept mismatch.")

    def settimeout(self, timeout: float) -> None:
        self._sock.settimeout(timeout)

    def _recv_exact(self, n: int) -> bytes:
        data = self._leftover[:n]
        self._leftover = self._leftover[n:]
        while len(data) < n:
            chunk = self._sock.recv(max(4096, n - len(data)))
            if not chunk:
                raise EOFError("CDP WebSocket connection closed.")
            need = n - len(data)
            data += chunk[:need]
            if len(chunk) > need:
                self._leftover += chunk[need:]
        return data

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise EOFError("CDP WebSocket closed by browser.")
            if opcode == 0x9:
                # RFC 6455: Pong frame MUST echo the Ping application data, masked from client
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x0, 0x1, 0x2):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8", "replace")

    def close(self) -> None:
        try:
            self._sock.close()
        except Exception:
            pass


def find_local_browser_executable() -> str | None:
    override = os.environ.get("SNU_CHROME_PATH", "").strip()
    if override and Path(override).exists():
        return override

    candidates: list[str] = []
    if sys.platform == "darwin":
        candidates.extend(
            [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
            ]
        )
    elif os.name == "nt":
        for root_env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            root = os.environ.get(root_env)
            if not root:
                continue
            candidates.extend(
                [
                    str(Path(root) / "Google/Chrome/Application/chrome.exe"),
                    str(Path(root) / "Microsoft/Edge/Application/msedge.exe"),
                    str(Path(root) / "BraveSoftware/Brave-Browser/Application/brave.exe"),
                ]
            )
    for bin_name in (
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "brave-browser",
    ):
        found = shutil.which(bin_name)
        if found:
            candidates.append(found)

    for c in candidates:
        if Path(c).exists():
            return c
    return None


class LocalCDPBrowserAdapter:
    """Cross-platform local browser controller (macOS / Windows / Linux)."""

    name = "local-cdp"

    def __init__(self, headless: bool = True, keep_alive: bool = False) -> None:
        self.headless = headless
        self.keep_alive = keep_alive
        self._proc: subprocess.Popen[bytes] | None = None
        self._port: int | None = None
        self._target_id: str | None = None
        self._ws: _LocalWebSocket | None = None
        self._msg_id = 0

    @staticmethod
    def _pick_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    @staticmethod
    def _cdp_alive(port: int) -> bool:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1.2) as r:
                return r.status == 200
        except Exception:
            return False

    @staticmethod
    def _kill_pid(pid: int) -> None:
        if pid <= 0:
            return
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5,
                )
            else:
                os.kill(pid, signal.SIGTERM)
        except Exception:
            pass

    def _close_ws(self) -> None:
        if self._ws is not None:
            self._ws.close()
            self._ws = None

    def _try_reattach_saved(self, want_headless: bool) -> bool:
        saved = paths.read_private_json(paths.local_browser_session_file())
        if not saved:
            return False
        port = int(saved.get("port") or 0)
        pid = int(saved.get("pid") or 0)
        saved_headless = bool(saved.get("headless", True))
        if port and self._cdp_alive(port):
            # If user needs a visible login window (`want_headless=False`) while headless is running, restart
            if (not want_headless) and saved_headless:
                self._kill_pid(pid)
                paths.local_browser_session_file().unlink(missing_ok=True)
                time.sleep(0.5)
                return False
            self._port = port
            self._target_id = saved.get("target_id") or None
            self.headless = saved_headless
            self.keep_alive = True
            return True
        paths.local_browser_session_file().unlink(missing_ok=True)
        return False

    def _ensure_started(self, headless: bool | None = None) -> int:
        with _BROWSER_LOCK:
            want_headless = self.headless if headless is None else headless
            if self._port and self._cdp_alive(self._port):
                if want_headless == self.headless or not (not want_headless and self.headless):
                    return self._port
                self.stop_persistent()

            if self._try_reattach_saved(want_headless):
                assert self._port is not None
                return self._port

            exe = find_local_browser_executable()
            if not exe:
                raise RuntimeError(
                    "로컬 컴퓨터에서 Chrome / Edge / Chromium 브라우저를 찾지 못했어. "
                    "Chrome을 설치하거나 `SNU_CHROME_PATH` 환경변수에 브라우저 경로를 지정해 줘."
                )

            # Remove stale SingletonLock if previous browser crashed
            prof = paths.chrome_profile_dir()
            for lock_name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
                lp = prof / lock_name
                if lp.is_symlink() or lp.exists():
                    try:
                        lp.unlink()
                    except OSError:
                        pass

            self.headless = want_headless
            port = self._pick_free_port()
            args = [
                exe,
                f"--remote-debugging-port={port}",
                f"--user-data-dir={prof}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-blink-features=AutomationControlled",
                "--password-store=basic",
                "--use-mock-keychain",
                "--window-size=1280,860",
            ]
            if want_headless:
                args.append("--headless=new")
            args.append("about:blank")

            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if os.name == "nt":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                popen_kwargs["start_new_session"] = True

            self._proc = subprocess.Popen(args, **popen_kwargs)
            self._port = port
            deadline = time.time() + 15.0
            while time.time() < deadline:
                if self._cdp_alive(port):
                    if self.keep_alive:
                        self._save_session_record()
                    return port
                time.sleep(0.25)
            raise RuntimeError("로컬 브라우저 디버깅 포트 연결 시간이 초과됐어.")

    def _save_session_record(self) -> None:
        if not self._port:
            return
        pid = self._proc.pid if self._proc is not None else (
            (paths.read_private_json(paths.local_browser_session_file()) or {}).get("pid") or 0
        )
        paths.write_private_json(
            paths.local_browser_session_file(),
            {
                "pid": pid,
                "port": self._port,
                "target_id": self._target_id or "",
                "headless": self.headless,
                "updated_at": int(time.time()),
            },
        )

    def _resolve_page_ws_url(self) -> str:
        port = self._ensure_started()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
            targets = json.loads(r.read().decode("utf-8"))
        pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]

        if self._target_id:
            for t in pages:
                if t.get("id") == self._target_id:
                    return t["webSocketDebuggerUrl"]

        if pages:
            self._target_id = pages[0].get("id")
            if self.keep_alive:
                self._save_session_record()
            return pages[0]["webSocketDebuggerUrl"]

        req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")
        with urllib.request.urlopen(req, timeout=5) as r:
            created = json.loads(r.read().decode("utf-8"))
        self._target_id = created.get("id")
        if self.keep_alive:
            self._save_session_record()
        return created["webSocketDebuggerUrl"]

    def _cdp_call(
        self, method: str, params: dict[str, Any] | None = None, timeout: float = 25.0
    ) -> dict[str, Any]:
        with _BROWSER_LOCK:
            for attempt in range(2):
                try:
                    if self._ws is None:
                        self._ws = _LocalWebSocket(self._resolve_page_ws_url(), timeout=timeout)
                    self._ws.settimeout(timeout)
                    self._msg_id += 1
                    cid = self._msg_id
                    self._ws.send_text(
                        json.dumps({"id": cid, "method": method, "params": params or {}})
                    )
                    deadline = time.time() + timeout
                    while time.time() < deadline:
                        msg = json.loads(self._ws.recv_text())
                        if msg.get("id") == cid:
                            if "error" in msg:
                                raise RuntimeError(f"CDP {method} error: {msg['error']}")
                            return msg.get("result") or {}
                    raise TimeoutError(f"CDP {method} timed out after {timeout}s")
                except (EOFError, OSError, BrokenPipeError):
                    self._close_ws()
                    if attempt == 1:
                        raise
            raise RuntimeError(f"CDP {method} failed")

    def load_state(self, state_path: Path) -> bool:
        if not state_path.exists():
            return False
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            raw_cookies = data.get("cookies") or []
            clean_cookies: list[dict[str, Any]] = []
            allowed_keys = {
                "name",
                "value",
                "domain",
                "path",
                "secure",
                "httpOnly",
                "sameSite",
                "expires",
            }
            for c in raw_cookies:
                if not isinstance(c, dict) or not c.get("name") or not c.get("domain"):
                    continue
                item = {k: v for k, v in c.items() if k in allowed_keys and v is not None}
                # Omit negative/zero expires so session cookies stay alive instead of expiring immediately
                exp = item.get("expires")
                if not isinstance(exp, (int, float)) or exp <= 0:
                    item.pop("expires", None)
                clean_cookies.append(item)
            if clean_cookies:
                self._cdp_call("Network.enable")
                self._cdp_call("Network.setCookies", {"cookies": clean_cookies})
            return True
        except Exception:
            return False

    def save_state(self, state_path: Path) -> bool:
        try:
            self._cdp_call("Network.enable")
            res = self._cdp_call("Network.getAllCookies")
            paths.write_private_json(state_path, {"cookies": res.get("cookies") or []})
            return True
        except Exception:
            return False

    def open_url(self, url: str, wait_sec: float = 3.0) -> None:
        safe_u = _validate_nav_url(url)
        self._cdp_call("Page.enable")
        self._cdp_call("Page.navigate", {"url": safe_u})
        if wait_sec > 0:
            time.sleep(min(wait_sec, 15.0))

    def get_url(self) -> str:
        return str(self.eval_js("location.href") or "")

    def eval_js(self, expression: str, await_promise: bool = True) -> Any:
        res = self._cdp_call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": await_promise,
            },
            timeout=35.0,
        )
        return (res.get("result") or {}).get("value")

    def press_key(self, key: str) -> None:
        key_map = {
            "ArrowRight": ("ArrowRight", "ArrowRight", 39),
            "ArrowLeft": ("ArrowLeft", "ArrowLeft", 37),
            "PageDown": ("PageDown", "PageDown", 34),
        }
        k, code, vk = key_map.get(key, (key, key, 0))
        for ev_type in ("keyDown", "keyUp"):
            self._cdp_call(
                "Input.dispatchKeyEvent",
                {"type": ev_type, "key": k, "code": code, "windowsVirtualKeyCode": vk},
            )

    def screenshot(self, out_path: Path) -> bool:
        res = self._cdp_call("Page.captureScreenshot", {"format": "png"})
        b64 = res.get("data")
        if not b64:
            return False
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(base64.b64decode(b64))
        return True

    def interactive_login(
        self,
        login_url: str,
        *,
        user_id: str = "",
        minutes: int = 15,
        wait_for_completion: bool = True,
    ) -> dict[str, Any]:
        safe_u = _validate_nav_url(login_url)
        self.keep_alive = not wait_for_completion
        self._ensure_started(headless=False)
        self.load_state(paths.browser_state_file())
        self.open_url(safe_u, wait_sec=2.0)

        if not wait_for_completion:
            self._save_session_record()
            return {
                "mode": "local_window",
                "opened": True,
                "authenticated": False,
                "message": "로컬 브라우저 창을 열었어. 서울대 통합 로그인을 마친 뒤 `auth_save`(`snu auth save`)를 호출해 줘.",
            }

        deadline = time.time() + max(1, min(minutes, 30)) * 60
        while time.time() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                break
            try:
                jwt_raw = self.eval_js('sessionStorage.getItem("primoExploreJwt")')
                if isinstance(jwt_raw, str) and "." in jwt_raw:
                    val = json.loads(jwt_raw) if jwt_raw.startswith('"') else jwt_raw
                    parts = val.split(".")
                    if len(parts) >= 2:
                        b64 = parts[1].replace("-", "+").replace("_", "/")
                        b64 += "=" * ((4 - len(b64) % 4) % 4)
                        pl = json.loads(base64.b64decode(b64).decode("utf-8"))
                        if pl.get("user") and pl.get("user") != "guest" and pl.get("userName"):
                            self.save_state(paths.browser_state_file())
                            paths.write_private_json(
                                paths.auth_file(), {"jwt": val, "saved_at": int(time.time())}
                            )
                            self.stop_persistent()
                            return {
                                "mode": "local_window",
                                "authenticated": True,
                                "user_name": pl.get("userName"),
                                "message": f"로그인 완료 및 세션 자동 저장됨: {pl.get('userName')}",
                            }
            except Exception:
                pass
            time.sleep(1.5)

        return {
            "mode": "local_window",
            "authenticated": False,
            "message": "로그인 대기 시간이 끝났거나 브라우저 창이 닫혔어.",
        }

    def stop_persistent(self) -> None:
        self._close_ws()
        saved = paths.read_private_json(paths.local_browser_session_file())
        if saved and saved.get("pid"):
            self._kill_pid(int(saved["pid"]))
        paths.local_browser_session_file().unlink(missing_ok=True)
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
        self._proc = None
        self._port = None
        self._target_id = None

    def close(self) -> None:
        self._close_ws()
        if self.keep_alive:
            self._save_session_record()
            return
        self.stop_persistent()


class ServerBrowserAdapter:
    """Optional adapter for headless Linux environments providing `server-browser`."""

    name = "server-browser"

    def __init__(self, profile: str | None = None, keep_alive: bool = True) -> None:
        self.profile = profile or os.environ.get("SNU_BROWSER_PROFILE", "snu")
        self.keep_alive = keep_alive

    def _run(
        self, args: list[str], timeout: int = 45, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["server-browser", "--profile", self.profile, *args],
            input=stdin_text,
            stdin=(None if stdin_text is not None else subprocess.DEVNULL),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )

    def load_state(self, state_path: Path) -> bool:
        if not state_path.exists():
            return False
        return self._run(["state", "load", str(state_path)], timeout=20).returncode == 0

    def save_state(self, state_path: Path) -> bool:
        proc = self._run(["state", "save", str(state_path)], timeout=20)
        if proc.returncode == 0 and state_path.exists():
            try:
                os.chmod(state_path, 0o600)
            except OSError:
                pass
            return True
        return False

    def open_url(self, url: str, wait_sec: float = 3.0) -> None:
        safe_u = _validate_nav_url(url)
        self._run(["open", safe_u], timeout=45)
        if wait_sec > 0:
            time.sleep(min(wait_sec, 15.0))

    def get_url(self) -> str:
        return (self._run(["get", "url"], timeout=10).stdout or "").strip()

    def eval_js(self, expression: str, await_promise: bool = True) -> Any:
        proc = self._run(["eval", "--stdin"], timeout=35, stdin_text=expression)
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        raw = proc.stdout.strip()
        try:
            return json.loads(raw)
        except Exception:
            return raw

    def press_key(self, key: str) -> None:
        self._run(["press", key], timeout=10)

    def screenshot(self, out_path: Path) -> bool:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        self._run(["screenshot", str(out_path)], timeout=20)
        return out_path.exists()

    def interactive_login(
        self,
        login_url: str,
        *,
        user_id: str = "",
        minutes: int = 15,
        wait_for_completion: bool = False,
    ) -> dict[str, Any]:
        safe_u = _validate_nav_url(login_url)
        cmd = [
            "server-browser",
            "view",
            safe_u,
            "--profile",
            self.profile,
            "--minutes",
            str(max(1, min(minutes, 30))),
        ]
        if user_id:
            cmd.extend(
                [
                    "--for",
                    user_id,
                    "--note",
                    "서울대 통합 로그인 화면이야. 로그인 완료 후 화면 닫기를 눌러 줘!",
                ]
            )
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout).strip())
        try:
            return {"mode": "remote_card", **json.loads(proc.stdout.strip())}
        except Exception:
            return {"mode": "remote_card", "raw": proc.stdout.strip()}

    def stop_interactive_view(self) -> None:
        subprocess.run(
            ["server-browser", "view-stop", "--profile", self.profile],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def close(self) -> None:
        pass


def get_browser_adapter(
    headless: bool = True, keep_alive: bool = False
) -> LocalCDPBrowserAdapter | ServerBrowserAdapter:
    backend = os.environ.get("SNU_BROWSER_BACKEND", "auto").strip().lower()
    if backend == "server-browser":
        return ServerBrowserAdapter(keep_alive=keep_alive)
    if backend in ("local", "cdp", "chrome"):
        return LocalCDPBrowserAdapter(headless=headless, keep_alive=keep_alive)

    has_gui = sys.platform == "darwin" or os.name == "nt" or bool(
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    )
    if not has_gui and shutil.which("server-browser"):
        return ServerBrowserAdapter(keep_alive=keep_alive)
    return LocalCDPBrowserAdapter(headless=headless, keep_alive=keep_alive)
