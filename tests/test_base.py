from boottrace.collectors import base


def test_readonly_runner_rejects_commands_outside_allowlist(monkeypatch):
    monkeypatch.setattr(base.shutil, "which", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not resolve")))
    result = base.run_readonly(["sh", "-c", "echo unsafe"])
    assert result.ok is False
    assert result.available is False
    assert "not allow-listed" in result.error


def test_readonly_runner_uses_standard_path_and_clean_environment(monkeypatch, tmp_path):
    executable = tmp_path / "dmesg"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    seen = {}

    def fake_which(name, path=None):
        seen["which"] = (name, path)
        return str(executable)

    monkeypatch.setattr(base.shutil, "which", fake_which)
    monkeypatch.setattr(base.Path, "resolve", lambda self, strict=False: executable)

    class Completed:
        returncode = 0
        stdout = "ok"
        stderr = ""

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return Completed()

    monkeypatch.setattr(base.subprocess, "run", fake_run)
    result = base.run_readonly(["dmesg", "--time-format=raw"])
    assert result.ok is True
    assert seen["which"] == ("dmesg", base.SAFE_PATH)
    assert seen["argv"] == [str(executable), "--time-format=raw"]
    assert seen["kwargs"]["shell"] is False
    assert seen["kwargs"]["env"]["PATH"] == base.SAFE_PATH
    assert "HOME" not in seen["kwargs"]["env"]


def test_readonly_runner_rejects_invalid_timeout():
    assert base.run_readonly(["dmesg"], timeout=0).ok is False
    assert base.run_readonly(["dmesg"], timeout=float("nan")).ok is False


from boottrace.collectors import base


def test_readonly_runner_rejects_group_or_world_writable_executable(monkeypatch, tmp_path):
    executable = tmp_path / "dmesg"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o777)
    monkeypatch.setattr(base.shutil, "which", lambda *a, **k: str(executable))
    result = base.run_readonly(["dmesg"])
    assert result.ok is False
    assert result.available is False
    assert "unsafe executable permissions" in result.error
