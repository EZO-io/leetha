"""The --no-web switch for --service, and the --no-sightings switch."""
import os
import subprocess
import sys

from leetha.cli import build_parser


def test_service_no_web():
    args = build_parser().parse_args(["--service", "--no-web"])
    assert args.service is True
    assert args.no_web is True


def test_service_keeps_web_by_default():
    args = build_parser().parse_args(["--service"])
    assert args.no_web is False


def test_no_sightings_alone():
    args = build_parser().parse_args(["--no-sightings"])
    assert args.no_sightings is True
    assert args.no_web is False
    assert args.service is False


def test_service_keeps_sightings_by_default():
    args = build_parser().parse_args(["--service"])
    assert args.no_sightings is False


def test_service_no_web_no_sightings():
    args = build_parser().parse_args(["--service", "--no-web", "--no-sightings"])
    assert args.service is True
    assert args.no_web is True
    assert args.no_sightings is True


def _run_leetha(tmp_path, patch, argv):
    """Runs leetha.cli.main() in a child Python, after the given patch code."""
    child = f"""
import sys
import leetha.app
import leetha.cli
import leetha.ui.web.app
from leetha.config import get_config

{patch}
sys.argv = {argv!r}
leetha.cli.main()
"""
    env = dict(os.environ, LEETHA_DATA_DIR=str(tmp_path), LEETHA_CACHE_DIR=str(tmp_path / "cache"))
    env.pop("NOTIFY_SOCKET", None)
    return subprocess.run([sys.executable, "-c", child], env=env, capture_output=True, text=True, timeout=30)


STOP_AT_APP_START = """
async def failing_start(self):
    print("record_sightings=" + str(get_config().record_sightings), flush=True)
    raise RuntimeError("stopped at start")

leetha.app.LeethaApp.start = failing_start
"""


def test_service_no_web_no_sightings_starts_without_sightings(tmp_path):
    result = _run_leetha(tmp_path, STOP_AT_APP_START, ["leetha", "--service", "--no-web", "--no-sightings"])
    assert result.returncode == 1
    assert "record_sightings=False" in result.stdout


def test_service_no_web_keeps_sightings(tmp_path):
    result = _run_leetha(tmp_path, STOP_AT_APP_START, ["leetha", "--service", "--no-web"])
    assert result.returncode == 1
    assert "record_sightings=True" in result.stdout


def test_service_no_sightings_keeps_web(tmp_path):
    patch = """
def fake_run_web(**kwargs):
    print("run_web record_sightings=" + str(get_config().record_sightings))

leetha.ui.web.app.run_web = fake_run_web
"""
    result = _run_leetha(tmp_path, patch, ["leetha", "--service", "--no-sightings"])
    assert result.returncode == 0
    assert "run_web record_sightings=False" in result.stdout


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
