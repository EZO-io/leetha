"""The console's sudo re-run passes --no-sightings on."""
from leetha.capture.interfaces import InterfaceConfig
from leetha.console import LeethaConsole


def _sudo_args(monkeypatch, record_sightings):
    console = LeethaConsole(interfaces=[InterfaceConfig(name="eth0")])
    monkeypatch.setattr(console.config, "record_sightings", record_sightings)
    captured = {}
    monkeypatch.setattr("os.execvp", lambda file, args: captured.update(args=args))
    console._reexec_under_sudo()
    return captured["args"]


def test_sudo_rerun_passes_no_sightings(monkeypatch):
    assert "--no-sightings" in _sudo_args(monkeypatch, record_sightings=False)


def test_sudo_rerun_without_no_sightings(monkeypatch):
    assert "--no-sightings" not in _sudo_args(monkeypatch, record_sightings=True)
