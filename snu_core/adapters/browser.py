"""
Pluggable Browser Adapter (zero required third-party dependencies).

Hardened through Round 4:
- Fail-closed CDP network security policy (`_apply_network_security_policy`): checked before
  every CDP command; if `Network.setBlockedURLs` or `Fetch.enable` fails, the WebSocket is
  immediately closed and `security.SecurityPolicyError` is raised (never swallowed by `load_state`).
- Active CDP sessions intercept HTTP(S)/file requests via `Fetch.requestPaused` (`security.validate_external_url`)
  before Chrome transmits them; detached `keep_alive` interactive windows disable `Fetch` pause
  only while Python is disconnected so manual user login remains responsive.
- Dedicated `chrome-login-profile` for interactive `login` role windows so opening a visible
  login window never terminates a running headless `web-view` reader session.
- Ownership-verified process management (`_is_our_browser_process`) prevents recycled OS PIDs
  from ever being signaled.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .. import paths, security

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_BROWSER_LOCK = threading.RLock()
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
MAX_WS_HANDSHAKE_BYTES = 16_384
MAX_WS_MESSAGE_BYTES = 32 * 1024 * 1024
_COOKIE_HOST_RE = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_VALID_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


def _is_safe_cookie_host(host: str) -> bool:
    h = (host or "").strip().lstrip(".").lower()
    if not h or h == "localhost" or h.endswith(".localhost") or not _COOKIE_HOST_RE.fullmatch(h):
        return False
    labels = h.split(".")
    if any(not lbl or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        return False
    # Reject all WHATWG numeric/octal/hex IPv4 forms (`127.1`, `0177.0.0.1`, `0x7f.1`, etc.)
    if not _VALID_TLD_RE.fullmatch(labels[-1]):
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        return True


def _is_core_snu_cookie_domain(domain: str) -> bool:
    h = (domain or "").strip().lstrip(".").lower()
    return (
        h == "snu.ac.kr"
        or h.endswith(".snu.ac.kr")
        or h == "exlibrisgroup.com"
        or h.endswith(".exlibrisgroup.com")
    )

_CDP_BLOCKED_URL_PATTERNS = [
    "file://*",
    "ftp://*",
    "ws://localhost*",
    "wss://localhost*",
    "ws://127.*",
    "wss://127.*",
    "http://localhost*",
    "https://localhost*",
    "http://127.*",
    "https://127.*",
    "http://0.0.0.0*",
    "https://0.0.0.0*",
    "http://10.*",
    "https://10.*",
    "http://192.168.*",
    "https://192.168.*",
    "http://169.254.*",
    "https://169.254.*",
    "http://[::1]*",
    "https://[::1]*",
]


def _validate_nav_url(url: str) -> str:
    u = (url or "").strip()
    if u == "about:blank":
        return u
    return security.validate_external_url(u)


_DUMP_STALL_SEC = 31.0  # how long the server browser stops answering after a state dump
_LOAD_FAILED = "페이지를 불러오지 못했어(학교나 출판사 서버가 답하지 않았어). 로그인 문제는 아니니 잠시 뒤 다시 해 줘."


def _preflight_validate_redirect_chain(url: str) -> None:
    """Pre-check URL and HTTP 30x redirects via DNS-pinned `build_safe_opener`."""
    if url == "about:blank":
        return
    security.validate_external_url(url)
    opener = security.build_safe_opener()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=8) as resp:
            final_u = resp.geturl()
            if final_u:
                security.validate_external_url(final_u)
    except security.SecurityPolicyError:
        raise
    except urllib.error.HTTPError as he:
        if he.url:
            security.validate_external_url(he.url)
    except Exception:
        pass


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
            )
            return str(pid) in (proc.stdout or "")
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_our_browser_process(pid: int, prof: Path) -> bool:
    """Verify `pid` is actually a browser instance launched with our `prof` directory."""
    if pid <= 0 or not _pid_is_alive(pid):
        return False
    prof_marker = str(prof)

    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.exists():
        try:
            raw = proc_cmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
            return (prof_marker in raw) and ("--remote-debugging-port=" in raw)
        except OSError:
            return False

    if os.name != "nt":
        try:
            res = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
            )
            cmd_str = res.stdout or ""
            return (prof_marker in cmd_str) and ("--remote-debugging-port=" in cmd_str)
        except Exception:
            return False

    try:
        ps_cmd = f"(Get-CimInstance Win32_Process -Filter 'ProcessId = {int(pid)}').CommandLine"
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        cmd_str = res.stdout or ""
        return (prof_marker.lower() in cmd_str.lower()) and ("--remote-debugging-port=" in cmd_str)
    except Exception:
        return False


def _profile_has_live_singleton_owner(prof: Path) -> bool:
    lock_p = prof / "SingletonLock"
    if os.name != "nt" and lock_p.is_symlink():
        try:
            target = os.readlink(lock_p)
            if "-" in target:
                host_part, pid_part = target.rsplit("-", 1)
                if pid_part.isdigit() and host_part == socket.gethostname():
                    return _is_our_browser_process(int(pid_part), prof)
        except OSError:
            pass
    return False


class _LocalWebSocket:
    """RFC 6455 WebSocket client strictly bound to 127.0.0.1 Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: float = 25.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme not in ("ws",):
            raise security.SecurityPolicyError("CDP WebSocket은 로컬 ws:// 프로토콜만 허용돼.")
        host = (parsed.hostname or "").lower()
        if host != "127.0.0.1":
            raise security.SecurityPolicyError(f"CDP WebSocket은 127.0.0.1에만 연결할 수 있어: {host}")
        port = parsed.port
        if not port or not (1 <= port <= 65535):
            raise RuntimeError("유효하지 않은 CDP WebSocket 포트야.")
        resource = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

        deadline = time.monotonic() + max(1.0, timeout)
        self._sock = socket.create_connection((host, port), timeout=max(1.0, timeout))
        self._leftover = b""
        try:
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
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("CDP WebSocket handshake timed out.")
                self._sock.settimeout(rem)
                chunk = self._sock.recv(4096)
                if not chunk:
                    raise RuntimeError("CDP WebSocket handshake closed unexpectedly.")
                buf += chunk
                if len(buf) > MAX_WS_HANDSHAKE_BYTES:
                    raise RuntimeError("CDP WebSocket handshake header exceeded 16 KB limit.")

            header_bytes, self._leftover = buf.split(b"\r\n\r\n", 1)
            lines = header_bytes.decode("latin-1", "replace").split("\r\n")
            status_parts = lines[0].split()
            if len(status_parts) < 2 or status_parts[1] != "101":
                raise RuntimeError(f"CDP WebSocket handshake failed: {lines[0][:120]}")
            hdrs = {
                k.strip().lower(): v.strip()
                for line in lines[1:]
                if ":" in line
                for k, v in [line.split(":", 1)]
            }
            if hdrs.get("upgrade", "").lower() != "websocket":
                raise RuntimeError("CDP WebSocket missing Upgrade: websocket header.")
            conn_tokens = {tok.strip().lower() for tok in hdrs.get("connection", "").split(",")}
            if "upgrade" not in conn_tokens:
                raise RuntimeError("CDP WebSocket missing Connection: Upgrade header.")
            if hdrs.get("sec-websocket-accept") != expected_accept:
                raise RuntimeError("CDP WebSocket Sec-WebSocket-Accept mismatch.")
        except Exception:
            self.close()
            raise

    def _recv_exact(self, n: int, deadline: float) -> bytes:
        data = self._leftover[:n]
        self._leftover = self._leftover[n:]
        while len(data) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("CDP WebSocket receive deadline exceeded.")
            self._sock.settimeout(rem)
            chunk = self._sock.recv(min(65536, max(4096, n - len(data))))
            if not chunk:
                raise EOFError("CDP WebSocket connection closed.")
            need = n - len(data)
            data += chunk[:need]
            if len(chunk) > need:
                self._leftover += chunk[need:]
        return data

    def _send_frame(self, opcode: int, payload: bytes, deadline: float | None = None) -> None:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("CDP WebSocket send deadline exceeded.")
            self._sock.settimeout(rem)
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

    def send_text(self, text: str, deadline: float | None = None) -> None:
        self._send_frame(0x1, text.encode("utf-8"), deadline=deadline)

    def recv_text(self, deadline: float) -> str:
        fragments: list[bytes] = []
        total_len = 0
        expecting_continuation = False

        while True:
            b1, b2 = self._recv_exact(2, deadline)
            fin = bool(b1 & 0x80)
            rsv = b1 & 0x70
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            if rsv:
                raise RuntimeError("Unexpected WebSocket RSV bits set by server.")
            if masked:
                raise RuntimeError("RFC 6455 violation: server-to-client frame must not be masked.")

            length = b2 & 0x7F
            if opcode >= 0x8 and (not fin or length > 125):
                raise RuntimeError("RFC 6455 violation: fragmented or oversized control frame.")

            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2, deadline))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8, deadline))[0]

            if length > MAX_WS_MESSAGE_BYTES or (total_len + length) > MAX_WS_MESSAGE_BYTES:
                raise RuntimeError("CDP WebSocket message exceeded 32 MB safety limit.")

            payload = self._recv_exact(length, deadline)

            if opcode == 0x8:
                try:
                    self._send_frame(0x8, payload[:2], deadline=time.monotonic() + 1.0)
                except Exception:
                    pass
                self.close()
                raise EOFError("CDP WebSocket closed by browser.")
            if opcode == 0x9:
                self._send_frame(0xA, payload, deadline=deadline)
                continue
            if opcode == 0xA:
                continue

            if opcode in (0x1, 0x2):
                if expecting_continuation:
                    raise RuntimeError("RFC 6455 violation: new data frame before continuation finished.")
                fragments.append(payload)
                total_len += len(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8", "replace")
                expecting_continuation = True
                continue

            if opcode == 0x0:
                if not expecting_continuation:
                    raise RuntimeError("RFC 6455 violation: unexpected continuation frame.")
                fragments.append(payload)
                total_len += len(payload)
                if fin:
                    expecting_continuation = False
                    return b"".join(fragments).decode("utf-8", "replace")
                continue

            raise RuntimeError(f"Unsupported WebSocket opcode: {opcode}")

    def close(self) -> None:
        try:
            self._sock.close()
        except Exception:
            pass


def find_local_browser_executable() -> str | None:
    override = os.environ.get("SNU_CHROME_PATH", "").strip()
    if override and Path(override).is_file():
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
        if Path(c).is_file():
            return c
    return None


class LocalCDPBrowserAdapter:
    """Cross-platform local browser controller with per-role isolation and fail-closed CDP SSRF guard."""

    name = "local-cdp"

    def __init__(
        self,
        headless: bool = True,
        keep_alive: bool = False,
        *,
        tab_role: str = "ephemeral",
        require_existing_tab: bool = False,
    ) -> None:
        self.headless = headless
        self.keep_alive = keep_alive
        self.tab_role = tab_role  # "ephemeral" | "reader" | "login" | "web" (snu web's own kept tab)
        self.require_existing_tab = require_existing_tab
        self._proc: subprocess.Popen[bytes] | None = None
        self._port: int | None = None
        self._target_id: str | None = None
        self._attached_existing_browser = False
        self._created_ephemeral_tab = False
        self._ws: _LocalWebSocket | None = None
        self._network_policy_applied = False
        self._blocked_ssrf_urls: list[str] = []
        self._msg_id = 0

    def _profile_dir(self) -> Path:
        if self.tab_role == "login":
            return paths.chrome_login_profile_dir()
        return paths.chrome_profile_dir()

    def _session_file(self) -> Path:
        if self.tab_role == "login":
            return paths.local_login_browser_session_file()
        return paths.local_browser_session_file()

    @staticmethod
    def _pick_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    @staticmethod
    def _cdp_alive(port: int) -> bool:
        try:
            with _LOOPBACK_OPENER.open(f"http://127.0.0.1:{port}/json/version", timeout=1.2) as r:
                return r.status == 200
        except Exception:
            return False

    @staticmethod
    def _kill_verified_browser_pid(pid: int, prof: Path) -> None:
        if not _is_our_browser_process(pid, prof):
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
                for _ in range(12):
                    if not _pid_is_alive(pid):
                        return
                    time.sleep(0.15)
                if _is_our_browser_process(pid, prof):
                    os.kill(pid, signal.SIGKILL)
        except Exception:
            pass

    def _close_ws(self) -> None:
        if self._ws is not None:
            # Only send explicit Fetch.disable before detaching from a visible interactive login window;
            # Chromium automatically cleans up per-session CDP state on socket close while headless
            # `reader` tabs have no user input between Python calls and re-install policy on attach.
            if self._network_policy_applied and (not self.headless):
                try:
                    self._msg_id += 1
                    self._ws.send_text(
                        json.dumps({"id": self._msg_id, "method": "Fetch.disable", "params": {}}),
                        deadline=time.monotonic() + 1.0,
                    )
                except Exception:
                    pass
            self._ws.close()
            self._ws = None
        self._network_policy_applied = False

    def _read_session_record(self) -> dict[str, Any]:
        return paths.read_private_json(self._session_file()) or {}

    def _save_session_record(self) -> None:
        if not self._port:
            return
        prev = self._read_session_record()
        pid = self._proc.pid if self._proc is not None else int(prev.get("pid") or 0)
        rec = {
            "pid": pid,
            "port": self._port,
            "headless": self.headless,
            "reader_target_id": prev.get("reader_target_id") or "",
            "login_target_id": prev.get("login_target_id") or "",
            "web_target_id": prev.get("web_target_id") or "",
            "updated_at": int(time.time()),
        }
        if self.tab_role in ("reader", "login", "web") and self._target_id is not None:
            rec[f"{self.tab_role}_target_id"] = self._target_id
        paths.write_private_json(self._session_file(), rec)

    def _try_reattach_saved(self, want_headless: bool) -> bool:
        saved = self._read_session_record()
        if not saved:
            return False
        port = int(saved.get("port") or 0)
        pid = int(saved.get("pid") or 0)
        saved_headless = bool(saved.get("headless", True))
        prof = self._profile_dir()
        if port and self._cdp_alive(port):
            if (not want_headless) and saved_headless:
                self._kill_verified_browser_pid(pid, prof)
                self._session_file().unlink(missing_ok=True)
                time.sleep(0.4)
                return False
            self._port = port
            self._attached_existing_browser = True
            self.headless = saved_headless
            if self.tab_role in ("reader", "login", "web"):
                self._target_id = saved.get(f"{self.tab_role}_target_id") or None
            return True
        if not _is_our_browser_process(pid, prof):
            self._session_file().unlink(missing_ok=True)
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

            if self.require_existing_tab:
                raise security.InputValidationError(
                    "현재 실행 중인 웹 열람기 세션이 없어. 먼저 `action='open'`으로 자료를 열어 줘."
                )

            exe = find_local_browser_executable()
            if not exe:
                raise RuntimeError(
                    "로컬 컴퓨터에서 Chrome / Edge / Chromium 브라우저를 찾지 못했어. "
                    "Chrome을 설치하거나 `SNU_CHROME_PATH` 환경변수에 브라우저 경로를 지정해 줘."
                )

            prof = self._profile_dir()
            saved = self._read_session_record()
            saved_pid = int(saved.get("pid") or 0)
            if _is_our_browser_process(saved_pid, prof) or _profile_has_live_singleton_owner(prof):
                raise RuntimeError(
                    "동일한 크롬 프로필을 사용 중인 브라우저 프로세스가 이미 실행 중이야. 잠시 후 다시 시도해 줘."
                )
            self._session_file().unlink(missing_ok=True)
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
            self._attached_existing_browser = False
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if self._cdp_alive(port):
                    if self.keep_alive:
                        self._save_session_record()
                    return port
                time.sleep(0.25)
            self._terminate_own_proc()
            raise RuntimeError("로컬 브라우저 디버깅 포트 연결 시간이 초과됐어.")

    def _create_new_tab(self, port: int) -> dict[str, Any]:
        for method in ("PUT", "GET"):
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/json/new?about:blank", method=method
                )
                with _LOOPBACK_OPENER.open(req, timeout=5) as r:
                    return json.loads(r.read().decode("utf-8"))
            except Exception:
                continue
        raise RuntimeError("브라우저 새 작업 탭을 열지 못했어.")

    def _close_tab(self, port: int, target_id: str) -> None:
        if not port or not target_id:
            return
        try:
            with _LOOPBACK_OPENER.open(
                f"http://127.0.0.1:{port}/json/close/{target_id}", timeout=3
            ):
                pass
        except Exception:
            pass

    def _resolve_page_ws_url(self) -> str:
        port = self._ensure_started()
        with _LOOPBACK_OPENER.open(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
            targets = json.loads(r.read().decode("utf-8"))
        pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]

        if self._target_id:
            for t in pages:
                if t.get("id") == self._target_id:
                    return t["webSocketDebuggerUrl"]
            if self.require_existing_tab:
                raise security.InputValidationError(
                    "열려 있던 웹 열람기 탭이 닫혔어. 먼저 `action='open'`으로 자료를 다시 열어 줘."
                )
            self._target_id = None

        if self.require_existing_tab:
            raise security.InputValidationError(
                "현재 열려 있는 지정 탭이 없어. 먼저 `action='open'`으로 자료를 열어 줘."
            )

        saved = self._read_session_record()
        reserved_ids = {
            saved.get("reader_target_id") or "",
            saved.get("login_target_id") or "",
            saved.get("web_target_id") or "",
        } - {""}

        if self.tab_role == "ephemeral" and (self._attached_existing_browser or reserved_ids):
            created = self._create_new_tab(port)
            self._target_id = created.get("id")
            self._created_ephemeral_tab = True
            return created["webSocketDebuggerUrl"]

        for t in pages:
            if t.get("id") not in reserved_ids:
                self._target_id = t.get("id")
                if self.keep_alive:
                    self._save_session_record()
                return t["webSocketDebuggerUrl"]

        created = self._create_new_tab(port)
        self._target_id = created.get("id")
        if self.tab_role == "ephemeral":
            self._created_ephemeral_tab = True
        if self.keep_alive:
            self._save_session_record()
        return created["webSocketDebuggerUrl"]

    def _handle_fetch_request_paused(self, params: dict[str, Any]) -> None:
        if self._ws is None:
            return
        req_id = params.get("requestId")
        if not req_id:
            return
        req_url = str((params.get("request") or {}).get("url") or "").strip()
        allow = False
        if req_url in ("about:blank",) or req_url.startswith(("data:", "blob:")):
            allow = True
        elif req_url.startswith(("http://", "https://")):
            try:
                security.validate_external_url(req_url)
                allow = True
            except Exception:
                allow = False

        self._msg_id += 1
        if allow:
            payload = {
                "id": self._msg_id,
                "method": "Fetch.continueRequest",
                "params": {"requestId": req_id},
            }
        else:
            self._blocked_ssrf_urls.append(req_url[:200])
            payload = {
                "id": self._msg_id,
                "method": "Fetch.failRequest",
                "params": {"requestId": req_id, "errorReason": "BlockedByClient"},
            }
        try:
            self._ws.send_text(json.dumps(payload), deadline=time.monotonic() + 3.0)
        except Exception:
            pass

    def _apply_network_security_policy(self) -> None:
        if self._network_policy_applied:
            return
        if self._ws is None:
            raise security.SecurityPolicyError("브라우저 제어 채널이 열려 있지 않아.")
        self._cdp_call_raw("Network.enable", {}, timeout=8.0)
        self._cdp_call_raw(
            "Network.setBlockedURLs", {"urls": _CDP_BLOCKED_URL_PATTERNS}, timeout=8.0
        )
        self._cdp_call_raw(
            "Fetch.enable",
            {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]},
            timeout=8.0,
        )
        self._network_policy_applied = True

    def _cdp_call_raw(
        self, method: str, params: dict[str, Any] | None = None, timeout: float = 25.0
    ) -> dict[str, Any]:
        assert self._ws is not None
        deadline = time.monotonic() + max(1.0, timeout)
        self._msg_id += 1
        cid = self._msg_id
        self._ws.send_text(
            json.dumps({"id": cid, "method": method, "params": params or {}}),
            deadline=deadline,
        )
        while time.monotonic() < deadline:
            msg = json.loads(self._ws.recv_text(deadline=deadline))
            if msg.get("method") == "Fetch.requestPaused":
                self._handle_fetch_request_paused(msg.get("params") or {})
                continue
            if msg.get("id") == cid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result") or {}
        raise TimeoutError(f"CDP {method} timed out after {timeout}s")

    def wait(self, seconds: float) -> None:
        """Pump CDP events (including `Fetch.requestPaused`) while waiting for page activity."""
        end = time.monotonic() + max(0.0, min(seconds, 15.0))
        with _BROWSER_LOCK:
            while time.monotonic() < end:
                if self._ws is None:
                    time.sleep(min(0.1, max(0.0, end - time.monotonic())))
                    continue
                slice_deadline = min(end, time.monotonic() + 0.15)
                try:
                    msg = json.loads(self._ws.recv_text(deadline=slice_deadline))
                    if msg.get("method") == "Fetch.requestPaused":
                        self._handle_fetch_request_paused(msg.get("params") or {})
                except TimeoutError:
                    continue
                except Exception:
                    break

    def _cdp_call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float = 25.0,
        *,
        retryable: bool = True,
    ) -> dict[str, Any]:
        with _BROWSER_LOCK:
            max_attempts = 2 if retryable else 1
            for attempt in range(max_attempts):
                try:
                    if self._ws is None:
                        self._ws = _LocalWebSocket(self._resolve_page_ws_url(), timeout=timeout)
                    if not self._network_policy_applied:
                        try:
                            self._apply_network_security_policy()
                        except Exception as pol_err:
                            self._close_ws()
                            raise security.SecurityPolicyError(
                                f"브라우저 네트워크 보안 정책 설치에 실패해 탐색을 중단했어: {pol_err}"
                            ) from pol_err
                    return self._cdp_call_raw(method, params=params, timeout=timeout)
                except security.SecurityPolicyError:
                    self._close_ws()
                    raise
                except TimeoutError:
                    self._close_ws()
                    raise
                except (EOFError, BrokenPipeError, ConnectionResetError, OSError):
                    self._close_ws()
                    if attempt + 1 >= max_attempts:
                        raise
            raise RuntimeError(f"CDP {method} failed")

    def load_state(self, state_path: Path) -> bool:
        if not state_path.exists() or paths._is_link_or_junction(state_path):
            return False
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return False
            raw_cookies = data.get("cookies") or []
            if not isinstance(raw_cookies, list):
                return False
            now_ts = time.time()
            clean_cookies: list[dict[str, Any]] = []
            for c in raw_cookies:
                if not isinstance(c, dict):
                    continue
                name = str(c.get("name") or "").strip()
                dom = str(c.get("domain") or "").strip()
                val = c.get("value")
                if (
                    not name
                    or not dom
                    or not isinstance(val, str)
                    or any(ch in name or ch in dom for ch in ("\r", "\n", "\x00"))
                    or "\x00" in val
                    or not _is_safe_cookie_host(dom)
                ):
                    continue
                exp = c.get("expires")
                if isinstance(exp, (int, float)) and exp > 0:
                    if exp <= now_ts:
                        continue
                    exp_num: float | None = float(exp)
                else:
                    exp_num = None

                path_val = str(c.get("path") or "/").strip() or "/"
                if not path_val.startswith("/"):
                    path_val = "/" + path_val
                secure = bool(c.get("secure")) or name.startswith(("__Secure-", "__Host-"))
                item: dict[str, Any] = {
                    "name": name,
                    "value": val,
                    "secure": secure,
                    "httpOnly": bool(c.get("httpOnly")),
                }
                if dom.startswith(".") and not name.startswith("__Host-"):
                    item["domain"] = dom
                    item["path"] = path_val
                else:
                    scheme = "https" if secure else "http"
                    item["url"] = f"{scheme}://{dom.lstrip('.')}{path_val}"
                    if not name.startswith("__Host-"):
                        item["path"] = path_val
                same_site = str(c.get("sameSite") or "").strip()
                if same_site in ("Strict", "Lax") or (same_site == "None" and secure):
                    item["sameSite"] = same_site
                if exp_num is not None:
                    item["expires"] = exp_num
                clean_cookies.append(item)

            try:
                self._cdp_call("Network.enable")
                self._cdp_call("Network.clearBrowserCookies")
            except security.SecurityPolicyError:  # a PermissionError, so an OSError: keep it fail-closed
                raise
            except (OSError, EOFError) as e:
                # a dropped or timed-out debugging connection: the saved login is still fine
                raise _browser_unavailable() from e
            except RuntimeError as e:
                # Chrome missing, its profile in use, or it never came up: keep that message, but
                # as a browser problem, not as a lost login
                raise _browser_unavailable(str(e)) from e
            if clean_cookies:
                try:
                    self._cdp_call("Network.setCookies", {"cookies": clean_cookies})
                except security.SecurityPolicyError:
                    raise
                except (OSError, EOFError) as e:
                    raise _browser_unavailable() from e
                except Exception as e:
                    if _cdp_browser_gone(e):
                        raise _browser_unavailable() from e
                    # some cookie was refused: set the others one by one
                    loaded_any = False
                    for single in clean_cookies:
                        try:
                            self._cdp_call("Network.setCookies", {"cookies": [single]})
                            loaded_any = True
                        except security.SecurityPolicyError:
                            raise
                        except (OSError, EOFError) as e:
                            raise _browser_unavailable() from e
                        except Exception as e:
                            if _cdp_browser_gone(e):
                                raise _browser_unavailable() from e
                            continue
                    if not loaded_any:
                        return False
            return True
        except security.SecurityPolicyError:
            raise
        except (OSError, ValueError, TypeError, AttributeError):
            # an unreadable or malformed saved state (browser failures were turned into
            # BrowserUnavailableError above, which is not caught here)
            return False

    def save_state(self, state_path: Path) -> bool:
        try:
            self._cdp_call("Network.enable")
            res = self._cdp_call("Network.getAllCookies")
            paths.write_private_json(
                state_path, {"cookies": res.get("cookies") or [], "origins": []}
            )
            return True
        except security.SecurityPolicyError:
            raise
        except Exception:
            return False

    def open_url(self, url: str, wait_sec: float = 3.0) -> None:
        safe_u = _validate_nav_url(url)
        self._blocked_ssrf_urls.clear()
        self._cdp_call("Page.enable")
        self._cdp_call("Page.navigate", {"url": safe_u}, retryable=False)
        end_wait = time.monotonic() + max(0.2, min(wait_sec, 15.0))
        while time.monotonic() < end_wait:
            self.wait(min(0.35, max(0.05, end_wait - time.monotonic())))
            try:
                state = self.eval_js("document.readyState", await_promise=False)
                if state == "complete" and (end_wait - time.monotonic()) < (wait_sec * 0.5):
                    break
            except Exception:
                pass
        cur = self.get_url()
        if cur and cur != "about:blank":
            if cur.startswith("chrome-error://") and self._blocked_ssrf_urls:
                blocked = self._blocked_ssrf_urls[-1]
                self._cdp_call("Page.navigate", {"url": "about:blank"}, retryable=False)
                raise security.SecurityPolicyError(f"내부망 또는 비허용 리디렉션이 차단됐어: {blocked}")
            if cur.startswith("chrome-error://"):
                # the browser's own error page: the page did not load (nothing was blocked)
                self._cdp_call("Page.navigate", {"url": "about:blank"}, retryable=False)
                raise RuntimeError(_LOAD_FAILED)
            try:
                _validate_nav_url(cur)
            except Exception:
                try:
                    self._cdp_call("Page.navigate", {"url": "about:blank"}, retryable=False)
                except Exception:
                    pass
                raise

    def get_url(self) -> str:
        return str(self.eval_js("location.href", await_promise=False) or "")

    def eval_js(
        self, expression: str, await_promise: bool = True, *, mutating: bool = False
    ) -> Any:
        res = self._cdp_call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": await_promise,
            },
            timeout=35.0,
            retryable=(not mutating),
        )
        if "exceptionDetails" in res:
            return None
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
                retryable=False,
            )

    def screenshot(self, out_path: Path) -> bool:
        res = self._cdp_call("Page.captureScreenshot", {"format": "png"})
        b64 = res.get("data")
        if not b64:
            return False
        out_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        out_path.write_bytes(base64.b64decode(b64))
        return True

    def interactive_login(
        self,
        login_url: str,
        *,
        user_id: str = "",
        minutes: int = 15,
        wait_for_completion: bool = True,
        verify_browser_fn: Callable[[Any], dict[str, Any] | None] | None = None,
    ) -> dict[str, Any]:
        safe_u = _validate_nav_url(login_url)
        self.tab_role = "login"
        self.keep_alive = not wait_for_completion
        self._ensure_started(headless=False)
        self.load_state(paths.browser_state_file())
        self.open_url(safe_u, wait_sec=2.0)

        if not wait_for_completion:
            self._save_session_record()
            return {
                "ok": True,
                "mode": "local_window",
                "opened": True,
                "authenticated": False,
                "message": "로컬 브라우저 창을 열었어. 서울대 통합 로그인을 마친 뒤 \ue000auth_save\ue001\ue002(`snu auth save`)\ue003를 호출해 줘.",
            }

        # Done when the window has left the SSO login screen for a school page and the SSO itself
        # says the login is alive (`verify_browser_fn` checks and saves it; `references/login.md` §2).
        deadline = time.monotonic() + max(1, min(minutes, 30)) * 60
        last_checked = ""
        checked_at = 0.0
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                break
            try:
                cur_url = self.get_url() or ""
                parsed_cur = urllib.parse.urlparse(cur_url)
                cur_host = (parsed_cur.hostname or "").lower()
                on_school_page = parsed_cur.scheme == "https" and (
                    cur_host.endswith(".snu.ac.kr") or cur_host == "snu-primo.hosted.exlibrisgroup.com"
                ) and cur_host != "nsso.snu.ac.kr"
                # a page that stays put is asked again now and then: one check can fail on the network
                if verify_browser_fn is not None and on_school_page and (
                    cur_url != last_checked or time.monotonic() - checked_at >= 10.0
                ):
                    last_checked, checked_at = cur_url, time.monotonic()
                    saved = verify_browser_fn(self)
                    if saved:
                        self.close_role_tab_and_maybe_browser()
                        return {
                            "ok": True,
                            "mode": "local_window",
                            "authenticated": True,
                            "user_name": saved.get("user_name"),
                            "message": "로그인을 확인하고 저장했어." + (f" ({saved.get('user_name')})" if saved.get("user_name") else ""),
                            **{k: saved[k] for k in ("library", "etl") if k in saved},
                        }
            except security.SecurityPolicyError:
                raise
            except Exception:
                pass
            self.wait(1.5)

        return {
            "ok": False,
            "mode": "local_window",
            "authenticated": False,
            "message": "로그인 대기 시간이 끝났거나 브라우저 창이 닫혔어.",
        }

    def _terminate_own_proc(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=2)
                except Exception:
                    pass
        self._proc = None

    def page_cookies(self) -> list[dict[str, Any]] | None:
        """The cookies the current page sees."""
        try:
            res = self._cdp_call("Network.getCookies")
        except security.SecurityPolicyError:
            raise
        except Exception:  # noqa: BLE001 - none to hand over: the caller keeps nothing
            return None
        items = res.get("cookies") if isinstance(res, dict) else None
        return [c for c in items if isinstance(c, dict)] if isinstance(items, list) else None

    def close_role_tab_and_maybe_browser(self) -> None:
        port = self._port
        tid = self._target_id
        self._close_ws()
        if port and tid:
            self._close_tab(port, tid)
        saved = self._read_session_record()
        if self.tab_role in ("reader", "login", "web"):
            saved[f"{self.tab_role}_target_id"] = ""
        if saved.get("reader_target_id") or saved.get("login_target_id") or saved.get("web_target_id"):
            paths.write_private_json(self._session_file(), saved)
            self._target_id = None
        else:
            self.stop_persistent()

    def stop_persistent(self) -> None:
        self._close_ws()
        saved = self._read_session_record()
        if saved.get("pid"):
            self._kill_verified_browser_pid(int(saved["pid"]), self._profile_dir())
        self._session_file().unlink(missing_ok=True)
        self._terminate_own_proc()
        self._port = None
        self._target_id = None

    def close(self) -> None:
        port = self._port
        tid = self._target_id
        self._close_ws()
        if self._created_ephemeral_tab and port and tid:
            self._close_tab(port, tid)
            self._created_ephemeral_tab = False
        if self.keep_alive:
            if self._port:
                self._save_session_record()
            return
        if self._attached_existing_browser:
            return
        if self._proc is not None:
            self._session_file().unlink(missing_ok=True)
            self._terminate_own_proc()
        self._port = None
        self._target_id = None


class ServerBrowserAdapter:
    """Optional adapter for headless Linux environments providing `server-browser`."""

    name = "server-browser"
    # `state save` can finish after our call timed out, writing its dump to the file late.
    state_may_land_late = True

    def __init__(
        self,
        profile: str | None = None,
        keep_alive: bool = True,
        *,
        tab_role: str = "ephemeral",
        require_existing_tab: bool = False,
    ) -> None:
        self.profile = profile or os.environ.get("SNU_BROWSER_PROFILE", "snu")
        self.keep_alive = keep_alive
        self.tab_role = tab_role
        self.require_existing_tab = require_existing_tab

    def _busy_file(self) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in self.profile)[:60]
        return paths.get_data_dir() / f"server_browser_busy.{safe}.json"

    def _wait_until_free(self) -> None:
        """A state dump leaves the server browser's daemon unable to answer for ~30 s (measured
        2026-12-18): a command sent meanwhile would hang or fail, so it waits out the rest first."""
        try:
            until = float((paths.read_private_json(self._busy_file()) or {}).get("until") or 0)
        except (TypeError, ValueError, OSError):
            return
        left = until - time.time()
        if 0 < left <= _DUMP_STALL_SEC + 5:
            time.sleep(left)

    def _run(
        self, args: list[str], timeout: int = 45, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self._wait_until_free()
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

    def wait(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(min(seconds, 15.0))

    def load_state(self, state_path: Path) -> bool:
        if not state_path.exists() or paths._is_link_or_junction(state_path):
            return False
        if not paths.is_valid_browser_state_file(state_path):
            return False
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            raw_cookies = data.get("cookies") or []
            now_ts = time.time()
            all_cmds: list[list[str]] = []
            core_cmds: list[list[str]] = []
            for c in raw_cookies:
                if not isinstance(c, dict):
                    continue
                name = str(c.get("name") or "").strip()
                dom = str(c.get("domain") or "").strip()
                val = c.get("value")
                if (
                    not name
                    or not dom
                    or not isinstance(val, str)
                    or any(ch in name or ch in dom for ch in ("\r", "\n", "\x00"))
                    or "\x00" in val
                    or not _is_safe_cookie_host(dom)
                ):
                    continue
                exp = c.get("expires")
                if isinstance(exp, (int, float)) and exp > 0:
                    if exp <= now_ts:
                        continue
                    exp_arg: str | None = str(int(exp))
                else:
                    exp_arg = None

                path_val = str(c.get("path") or "/").strip() or "/"
                if not path_val.startswith("/"):
                    path_val = "/" + path_val
                secure = bool(c.get("secure")) or name.startswith(("__Secure-", "__Host-"))
                cmd = ["cookies", "set", name, val]
                if dom.startswith(".") and not name.startswith("__Host-"):
                    cmd.extend(["--domain", dom, "--path", path_val])
                else:
                    scheme = "https" if secure else "http"
                    cmd.extend(["--url", f"{scheme}://{dom.lstrip('.')}{path_val}"])
                    if not name.startswith("__Host-"):
                        cmd.extend(["--path", path_val])
                if bool(c.get("httpOnly")):
                    cmd.append("--http-only")
                if secure:
                    cmd.append("--secure")
                same_site = str(c.get("sameSite") or "").strip()
                if same_site in ("Strict", "Lax") or (same_site == "None" and secure):
                    cmd.extend(["--same-site", same_site])
                if exp_arg is not None:
                    cmd.extend(["--expires", exp_arg])
                all_cmds.append(cmd)
                if _is_core_snu_cookie_domain(dom):
                    core_cmds.append(cmd)

            clear_cmd: list[str] = ["cookies", "clear"]
            if not all_cmds:
                proc_clear = self._run_or_unavailable(["cookies", "clear"], timeout=15)
                return proc_clear.returncode == 0
            proc = self._run_or_unavailable(
                ["batch"],
                timeout=25,
                stdin_text=json.dumps([clear_cmd, *all_cmds], ensure_ascii=False),
            )
            if _server_run_ok(proc):
                return True
            if core_cmds:
                proc_core = self._run_or_unavailable(
                    ["batch"],
                    timeout=25,
                    stdin_text=json.dumps([clear_cmd, *core_cmds], ensure_ascii=False),
                )
                return _server_run_ok(proc_core)
            return False
        except Exception as e:
            from ..auth import BrowserUnavailableError

            if isinstance(e, BrowserUnavailableError):
                raise
            return False

    def _run_or_unavailable(
        self, args: list[str], timeout: int, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """`_run`, but a browser that times out, is missing or whose daemon stops answering raises
        BrowserUnavailableError: the saved login is fine then, and trying again at once on the
        same stuck daemon only doubles the wait."""
        try:
            proc = self._run(args, timeout=timeout, stdin_text=stdin_text)
        except security.SecurityPolicyError:
            raise
        except (subprocess.TimeoutExpired, OSError) as e:
            raise _browser_unavailable() from e
        if not _server_run_ok(proc) and _server_daemon_failed(proc):
            raise _browser_unavailable()
        return proc

    def save_state(self, state_path: Path, *, limit_sec: float = 90.0) -> bool:
        """Dump the browser's cookies into `state_path` (a fresh, empty temp file).

        The server browser writes the file within a second or two, but its command often goes on
        waiting ~30 s for the daemon's reply and then reports a failure. So the file is watched
        while the command runs, and taken as soon as it holds a complete state."""
        # start from an empty file: only what this dump writes can count as complete
        state_path.write_text("", encoding="utf-8")
        self._wait_until_free()
        started = time.time()
        proc = subprocess.Popen(
            ["server-browser", "--profile", self.profile, "state", "save", str(state_path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + limit_sec
        try:
            while time.monotonic() < deadline:
                done = proc.poll() is not None
                if paths.is_valid_browser_state_file(state_path):  # parses whole: never a half-written file
                    break
                if done:
                    break
                time.sleep(0.2)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                # the daemon goes on stalling after its client is stopped: later commands wait it out
                try:
                    paths.write_private_json(self._busy_file(), {"until": started + _DUMP_STALL_SEC})
                except OSError:
                    pass
        if paths.is_valid_browser_state_file(state_path):
            try:
                os.chmod(state_path, 0o600)
            except OSError:
                pass
            return True
        return False

    def open_url(self, url: str, wait_sec: float = 3.0) -> None:
        safe_u = _validate_nav_url(url)
        _preflight_validate_redirect_chain(safe_u)
        self._run(["open", "--", safe_u], timeout=45)
        if wait_sec > 0:
            time.sleep(min(wait_sec, 15.0))
        cur = self.get_url()
        if cur and cur != "about:blank":
            if cur.startswith("chrome-error://"):
                # the browser's own error page: the page did not load (nothing was blocked)
                self._run(["open", "--", "about:blank"], timeout=15)
                raise RuntimeError(_LOAD_FAILED)
            try:
                _validate_nav_url(cur)
            except Exception:
                self._run(["open", "--", "about:blank"], timeout=15)
                raise

    def get_url(self) -> str:
        return (self._run(["get", "url"], timeout=10).stdout or "").strip()

    def eval_js(
        self, expression: str, await_promise: bool = True, *, mutating: bool = False
    ) -> Any:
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
        out_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._run(["screenshot", str(out_path)], timeout=20)
        return out_path.exists()

    def interactive_login(
        self,
        login_url: str,
        *,
        user_id: str = "",
        minutes: int = 15,
        wait_for_completion: bool = False,
        verify_browser_fn: Callable[[Any], dict[str, Any] | None] | None = None,
    ) -> dict[str, Any]:
        safe_u = _validate_nav_url(login_url)
        _preflight_validate_redirect_chain(safe_u)
        self._wait_until_free()
        cmd = [
            "server-browser",
            "view",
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
        cmd.extend(["--", safe_u])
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
            return {"ok": True, "mode": "remote_card", **json.loads(proc.stdout.strip())}
        except Exception:
            return {"ok": True, "mode": "remote_card", "raw": proc.stdout.strip()}

    def stop_interactive_view(self) -> None:
        self._wait_until_free()
        subprocess.run(
            ["server-browser", "view-stop", "--profile", self.profile],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def page_cookies(self) -> list[dict[str, Any]] | None:
        """The cookies the current page sees (no state dump: answers at once, no stall afterwards)."""
        proc = self._run(["cookies", "get", "--json"], timeout=20)
        if proc.returncode != 0:
            return None
        try:
            data = json.loads(proc.stdout or "{}")
        except ValueError:
            return None
        items = data.get("data") if isinstance(data, dict) else None
        if isinstance(items, dict):
            items = items.get("cookies")
        return [c for c in items if isinstance(c, dict)] if isinstance(items, list) else None

    def close_role_tab_and_maybe_browser(self) -> None:
        self.stop_interactive_view()

    def close(self) -> None:
        pass


def _browser_unavailable(message: str = "") -> Exception:
    from ..auth import BrowserUnavailableError, browser_unavailable_message

    return BrowserUnavailableError(message or browser_unavailable_message())


def _cdp_browser_gone(e: BaseException) -> bool:
    """A CDP error reply that means the tab or browser went away, not that a cookie was refused."""
    text = str(e).lower()
    return any(m in text for m in ("target closed", "session closed", "disconnected", "no target with given id"))


def _server_run_ok(proc: subprocess.CompletedProcess[str]) -> bool:
    return proc.returncode == 0 and "✗" not in (proc.stdout or "") and "✗" not in (proc.stderr or "")


# What server-browser prints when its daemon or Chrome itself fails, as opposed to one cookie
# being refused ("✗ CDP error (Network.setCookies): Invalid cookie fields"), which means the saved
# state itself is unusable.
_SERVER_DAEMON_FAILURES = (
    "✗ failed to read",
    "✗ failed to connect",
    "connection refused",
    "(os error",
    "timed out",
    "disconnected",
    "target closed",
)


def _server_daemon_failed(proc: subprocess.CompletedProcess[str]) -> bool:
    text = f"{proc.stdout or ''}\n{proc.stderr or ''}".lower()
    if "invalid cookie" in text and not any(m in text for m in ("target closed", "disconnected", "(os error")):
        return False  # a refused cookie: the state is the problem, and the core-cookie retry may still work
    return any(m in text for m in _SERVER_DAEMON_FAILURES)


def get_browser_adapter(
    headless: bool = True,
    keep_alive: bool = False,
    *,
    tab_role: str = "ephemeral",
    require_existing_tab: bool = False,
    server_profile: str | None = None,
) -> LocalCDPBrowserAdapter | ServerBrowserAdapter:
    backend = os.environ.get("SNU_BROWSER_BACKEND", "auto").strip().lower()
    if backend == "server-browser":
        return ServerBrowserAdapter(
            profile=server_profile,
            keep_alive=keep_alive,
            tab_role=tab_role,
            require_existing_tab=require_existing_tab,
        )
    if backend in ("local", "cdp", "chrome"):
        return LocalCDPBrowserAdapter(
            headless=headless,
            keep_alive=keep_alive,
            tab_role=tab_role,
            require_existing_tab=require_existing_tab,
        )

    has_gui = sys.platform == "darwin" or os.name == "nt" or bool(
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    )
    if not has_gui and shutil.which("server-browser"):
        return ServerBrowserAdapter(
            profile=server_profile,
            keep_alive=keep_alive,
            tab_role=tab_role,
            require_existing_tab=require_existing_tab,
        )
    return LocalCDPBrowserAdapter(
        headless=headless,
        keep_alive=keep_alive,
        tab_role=tab_role,
        require_existing_tab=require_existing_tab,
    )
