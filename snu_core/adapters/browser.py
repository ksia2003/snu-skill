"""
Pluggable Browser Adapter (zero required third-party dependencies).

Supports:
1. LocalCDPBrowserAdapter (macOS, Windows, Linux desktop):
   Drives the user's installed Chrome / Edge / Brave / Chromium directly over
   local Chrome DevTools Protocol (HTTP + RFC 6455 WebSocket in pure Python stdlib).
   Opens a visible browser window for SNU 2FA login, or runs headless for background tasks.
2. ServerBrowserAdapter (optional remote headless server adapter):
   Used automatically only on headless Linux servers that provide `server-browser`,
   or when `SNU_BROWSER_BACKEND=server-browser` is explicitly configured.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .. import paths


class _LocalWebSocket:
    """Minimal RFC 6455 WebSocket client for 127.0.0.1 Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: float = 25.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        resource = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

        self._sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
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
        header, self._leftover = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in header.splitlines()[0]:
            raise RuntimeError(f"CDP WebSocket handshake failed: {header.splitlines()[0]!r}")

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

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x81])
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
                # Reply pong
                pong = bytearray([0x8A, 0x80 | len(payload)]) + os.urandom(4)
                self._sock.sendall(bytes(pong))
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

    def __init__(self, headless: bool = True) -> None:
        self.headless = headless
        self._proc: subprocess.Popen[bytes] | None = None
        self._port: int | None = None
        self._msg_id = 0

    @staticmethod
    def _pick_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _ensure_started(self, headless: bool | None = None) -> int:
        want_headless = self.headless if headless is None else headless
        if self._proc is not None and self._proc.poll() is None and self._port:
            if want_headless == self.headless:
                return self._port
            self.close()

        exe = find_local_browser_executable()
        if not exe:
            raise RuntimeError(
                "로컬 컴퓨터에서 Chrome / Edge / Chromium 브라우저를 찾지 못했어. "
                "Chrome을 설치하거나 `SNU_CHROME_PATH` 환경변수에 브라우저 경로를 지정해 줘."
            )

        self.headless = want_headless
        port = self._pick_free_port()
        args = [
            exe,
            f"--remote-debugging-port={port}",
            "--remote-allow-origins=*",
            f"--user-data-dir={paths.chrome_profile_dir()}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-blink-features=AutomationControlled",
            "--window-size=1280,860",
        ]
        if want_headless:
            args.append("--headless=new")
        args.append("about:blank")

        self._proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._port = port
        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1.5) as r:
                    if r.status == 200:
                        return port
            except Exception:
                time.sleep(0.25)
        raise RuntimeError("로컬 브라우저 디버깅 포트 연결 시간이 초과됐어.")

    def _page_ws_url(self) -> str:
        port = self._ensure_started()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
            targets = json.loads(r.read().decode("utf-8"))
        for t in targets:
            if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                return t["webSocketDebuggerUrl"]
        req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")
        with urllib.request.urlopen(req, timeout=5) as r:
            created = json.loads(r.read().decode("utf-8"))
        return created["webSocketDebuggerUrl"]

    def _cdp_call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 25.0) -> dict[str, Any]:
        ws = _LocalWebSocket(self._page_ws_url(), timeout=timeout)
        try:
            self._msg_id += 1
            cid = self._msg_id
            ws.send_text(json.dumps({"id": cid, "method": method, "params": params or {}}))
            while True:
                msg = json.loads(ws.recv_text())
                if msg.get("id") == cid:
                    if "error" in msg:
                        raise RuntimeError(f"CDP {method} error: {msg['error']}")
                    return msg.get("result") or {}
        finally:
            ws.close()

    def load_state(self, state_path: Path) -> bool:
        if not state_path.exists():
            return False
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            cookies = data.get("cookies") or []
            if cookies:
                self._cdp_call("Network.enable")
                self._cdp_call("Network.setCookies", {"cookies": cookies})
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
        self._cdp_call("Page.enable")
        self._cdp_call("Page.navigate", {"url": url})
        time.sleep(wait_sec)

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
        """Pop open a real visible Chrome/Edge window on the user's laptop for SNU 2FA login."""
        self._ensure_started(headless=False)
        self.load_state(paths.browser_state_file())
        self.open_url(login_url, wait_sec=2.0)

        if not wait_for_completion:
            return {
                "mode": "local_window",
                "opened": True,
                "message": "로컬 브라우저 로그인 창을 열었어. 서울대 통합 로그인 완료 후 `snu auth save`를 실행해 줘.",
            }

        deadline = time.time() + minutes * 60
        while time.time() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                break
            try:
                jwt_raw = self.eval_js('sessionStorage.getItem("primoExploreJwt")')
                if isinstance(jwt_raw, str) and "." in jwt_raw:
                    val = json.loads(jwt_raw) if jwt_raw.startswith('"') else jwt_raw
                    # Verify non-guest user token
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

    def close(self) -> None:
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


class ServerBrowserAdapter:
    """Optional adapter for headless servers providing `server-browser`."""

    name = "server-browser"

    def __init__(self, profile: str | None = None) -> None:
        self.profile = profile or os.environ.get("SNU_BROWSER_PROFILE", "snu")

    def _run(self, args: list[str], timeout: int = 45, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["server-browser", "--profile", self.profile, *args],
            input=stdin_text,
            capture_output=True,
            text=True,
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
        self._run(["open", url], timeout=45)
        if wait_sec > 0:
            time.sleep(wait_sec)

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
        cmd = [
            "server-browser",
            "view",
            login_url,
            "--profile",
            self.profile,
            "--minutes",
            str(minutes),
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
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout).strip())
        try:
            return {"mode": "remote_card", **json.loads(proc.stdout.strip())}
        except Exception:
            return {"mode": "remote_card", "raw": proc.stdout.strip()}

    def stop_interactive_view(self) -> None:
        subprocess.run(
            ["server-browser", "view-stop", "--profile", self.profile],
            capture_output=True,
            text=True,
        )

    def close(self) -> None:
        pass


def get_browser_adapter(headless: bool = True) -> LocalCDPBrowserAdapter | ServerBrowserAdapter:
    backend = os.environ.get("SNU_BROWSER_BACKEND", "auto").strip().lower()
    if backend == "server-browser":
        return ServerBrowserAdapter()
    if backend in ("local", "cdp", "chrome"):
        return LocalCDPBrowserAdapter(headless=headless)

    # Auto-detect: on headless Linux server where `server-browser` exists and no GUI display is attached
    has_gui = sys.platform == "darwin" or os.name == "nt" or bool(
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    )
    if not has_gui and shutil.which("server-browser"):
        return ServerBrowserAdapter()
    return LocalCDPBrowserAdapter(headless=headless)
