"""The --no-web switch for --service."""
from leetha.cli import build_parser


def test_service_no_web():
    args = build_parser().parse_args(["--service", "--no-web"])
    assert args.service is True
    assert args.no_web is True


def test_service_keeps_web_by_default():
    args = build_parser().parse_args(["--service"])
    assert args.no_web is False


def test_notify_systemd_ready(monkeypatch):
    import socket
    import tempfile
    from leetha.cli import _notify_systemd_ready

    # macOS limits Unix socket paths to 104 bytes, so not pytest's long tmp_path.
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        address = f"{folder}/notify"
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
            server.bind(address)
            monkeypatch.setenv("NOTIFY_SOCKET", address)
            _notify_systemd_ready()
            assert server.recv(64) == b"READY=1"


def test_no_web_exits_when_start_fails(tmp_path):
    import os
    import subprocess
    import sys

    child = """
import sys
import aiosqlite
import leetha.app
import leetha.cli

async def failing_start(self):
    self.leftover = await aiosqlite.connect(":memory:")
    raise RuntimeError("start failed on purpose")

leetha.app.LeethaApp.start = failing_start
sys.argv = ["leetha", "--service", "--no-web"]
leetha.cli.main()
"""
    env = dict(os.environ, LEETHA_DATA_DIR=str(tmp_path), LEETHA_CACHE_DIR=str(tmp_path / "cache"))
    env.pop("NOTIFY_SOCKET", None)
    result = subprocess.run([sys.executable, "-c", child], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 1
    assert "start failed on purpose" in result.stderr
