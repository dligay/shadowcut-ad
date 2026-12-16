import socket
import subprocess
import sys

import pytest

from launcher import server
from launcher.server import LauncherError, StreamlitServer


@pytest.fixture
def fake_server(tmp_path, monkeypatch):
    """StreamlitServer whose child process is the given Python snippet."""

    def make(code: str) -> StreamlitServer:
        monkeypatch.setattr(server, "build_command", lambda port: [sys.executable, "-c", code])
        return StreamlitServer(run_dir=tmp_path / "run")

    return make


def test_command_binds_loopback_only():
    command = server.build_command(8501)
    assert command[command.index("--server.address") + 1] == "127.0.0.1"
    assert command[command.index("--server.port") + 1] == "8501"
    assert command[command.index("--server.headless") + 1] == "true"


def test_find_free_port_skips_busy_port():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        assert not server.is_port_free(port)
        with pytest.raises(LauncherError) as err:
            server.find_free_port(port, attempts=1)
    assert err.value.key == "launcher_err_port"


def test_start_reports_early_exit_and_keeps_log(fake_server):
    srv = fake_server("print('boom'); raise SystemExit(1)")
    with pytest.raises(LauncherError) as err:
        srv.start(timeout=20)
    assert err.value.key == "launcher_err_exited"
    assert "boom" in srv.log_path.read_text()
    assert not srv.running


def test_start_timeout_stops_the_process(fake_server):
    srv = fake_server("import time; time.sleep(60)")
    with pytest.raises(LauncherError) as err:
        srv.start(timeout=1)
    assert err.value.key == "launcher_err_timeout"
    assert not srv.running


def test_start_reports_missing_interpreter(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "build_command", lambda port: [str(tmp_path / "no-python")])
    with pytest.raises(LauncherError) as err:
        StreamlitServer(run_dir=tmp_path / "run").start()
    assert err.value.key == "launcher_err_spawn"


def test_closed_server_cannot_start_again(fake_server, monkeypatch):
    srv = fake_server("")
    srv.close()
    srv.stop()  # stopping twice is harmless
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("spawned after close"))
    with pytest.raises(LauncherError):
        srv.start()


@pytest.mark.parametrize("content", ["", "abc", "0", "99999"])
def test_running_instance_ignores_bad_port_file(tmp_path, content):
    assert server.running_instance_url(tmp_path) is None
    (tmp_path / "port").write_text(content)
    assert server.running_instance_url(tmp_path) is None


def test_real_server_start_restart_stop(tmp_path):
    srv = StreamlitServer(run_dir=tmp_path / "run")
    try:
        url = srv.start()
        port = srv.port
        assert server.is_healthy(port)
        assert server.running_instance_url(srv.run_dir) == url
        srv.stop()
        assert not server.is_healthy(port)
        assert server.running_instance_url(srv.run_dir) is None
        assert srv.start() == url  # a restart keeps the port, so an open tab reconnects
    finally:
        srv.close()
    assert server.is_port_free(port)
