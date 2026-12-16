"""Lifecycle of the local Streamlit server. No UI code here, so any shell can reuse it."""

from __future__ import annotations

import ctypes
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

HOST = "127.0.0.1"  # loopback only: attack-graph data must not be reachable from the LAN
DEFAULT_PORT = 8501
PORT_ATTEMPTS = 20
ROOT = Path(__file__).resolve().parent.parent
RUN_DIR = ROOT / ".run"


class LauncherError(Exception):
    """Carries an i18n key so the UI can show the message in the user's language."""

    def __init__(self, key: str, **params: object) -> None:
        super().__init__(key)
        self.key = key
        self.params = params


def is_port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((HOST, port))
        except OSError:
            return False
    return True


def find_free_port(start: int = DEFAULT_PORT, attempts: int = PORT_ATTEMPTS) -> int:
    for port in range(start, start + attempts):
        if is_port_free(port):
            return port
    raise LauncherError("launcher_err_port", first=start, last=start + attempts - 1)


def is_healthy(port: int, timeout: float = 1.0) -> bool:
    # Empty ProxyHandler: a corporate system proxy must not intercept loopback requests
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{HOST}:{port}/_stcore/health", timeout=timeout) as resp:
            return resp.status == 200 and resp.read(16).strip() == b"ok"
    except (OSError, ValueError):
        return False


def build_command(port: int) -> list[str]:
    # The launcher runs under pythonw.exe; use python.exe so server output reaches the log
    python = Path(sys.executable)
    if python.name.lower() == "pythonw.exe":
        python = python.with_name("python.exe")
    return [
        str(python), "-m", "streamlit", "run", str(ROOT / "app.py"),
        "--server.address", HOST,
        "--server.port", str(port),
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
    ]  # fmt: skip


def _kill_on_exit_job() -> int | None:
    """Windows job object: the OS ends the server even if the launcher crashes."""
    if os.name != "nt":
        return None
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
    ]  # fmt: skip
    job = kernel32.CreateJobObjectW(None, None)
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    extended_limit_information = 9
    if not job or not kernel32.SetInformationJobObject(
        job, extended_limit_information, ctypes.byref(limits), ctypes.sizeof(limits)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return job


def _assign_to_job(job: int, proc: subprocess.Popen) -> None:
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    if not kernel32.AssignProcessToJobObject(job, int(proc._handle)):
        raise ctypes.WinError(ctypes.get_last_error())


class StreamlitServer:
    """Owns one server process. Only ever stops the process it started itself."""

    def __init__(self, run_dir: Path = RUN_DIR) -> None:
        self.run_dir = run_dir
        self.log_path = run_dir / "streamlit.log"
        self.port_path = run_dir / "port"
        self.port: int | None = None
        self._proc: subprocess.Popen | None = None
        self._job: int | None = None
        self._closed = False
        self._lock = threading.Lock()

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}"

    @property
    def running(self) -> bool:
        proc = self._proc
        return proc is not None and proc.poll() is None

    def start(self, timeout: float = 60.0) -> str:
        """Start the server if needed, wait until it answers, and return its URL."""
        with self._lock:
            if self._closed:
                raise LauncherError("launcher_err_exited")
            if not self.running:
                self._spawn()
            proc, port = self._proc, self.port

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                self.stop()
                raise LauncherError("launcher_err_exited")
            if is_healthy(port):
                self.port_path.write_text(str(port), encoding="ascii")
                return self.url
            time.sleep(0.25)
        self.stop()
        raise LauncherError("launcher_err_timeout", seconds=int(timeout))

    def _spawn(self) -> None:
        port = find_free_port(self.port or DEFAULT_PORT)
        try:
            self.run_dir.mkdir(exist_ok=True)
            if self._job is None:
                self._job = _kill_on_exit_job()
            with open(self.log_path, "wb") as log:
                proc = subprocess.Popen(
                    build_command(port),
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            self._proc, self.port = proc, port
            if self._job is not None:
                _assign_to_job(self._job, proc)
        except OSError as exc:
            self._terminate()
            raise LauncherError("launcher_err_spawn", exc=exc) from exc

    def _terminate(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None and proc.poll() is None:
            # venv's python.exe is a stub whose own job object takes the real interpreter with it
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            # The interpreter behind the stub releases the port slightly later
            deadline = time.monotonic() + 5
            while not is_port_free(self.port) and time.monotonic() < deadline:
                time.sleep(0.05)
        self.port_path.unlink(missing_ok=True)

    def stop(self) -> None:
        with self._lock:
            self._terminate()

    def close(self) -> None:
        """Stop for good: a start() still queued on another thread can no longer spawn."""
        with self._lock:
            self._closed = True
            self._terminate()


def running_instance_url(run_dir: Path = RUN_DIR) -> str | None:
    """URL of the server another launcher window is already running, if it answers."""
    try:
        port = int((run_dir / "port").read_text(encoding="ascii"))
    except (OSError, ValueError):
        return None
    if 0 < port < 65536 and is_healthy(port):
        return f"http://{HOST}:{port}"
    return None
