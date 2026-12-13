"""Safety net: no test may touch the real credential store, show a real dialog,
or talk to a real security key, now or after the user enrolls.

Tests that exercise those code paths patch the same low-level calls themselves,
which overrides these guards.
"""

import pytest


@pytest.fixture(autouse=True)
def _isolate_from_real_user_state(tmp_path, monkeypatch):
    # Inherited by subprocesses, so `python -m tapgate` in tests also sees an empty store.
    monkeypatch.setenv("TAPGATE_HOME", str(tmp_path / "tapgate-home"))

    from fido2.hid import CtapHidDevice

    from tapgate import prompt

    real_run = prompt.subprocess.run

    def guarded_run(cmd, *args, **kwargs):
        if cmd and cmd[0] == prompt.OSASCRIPT:
            raise AssertionError("test tried to run the real osascript")
        return real_run(cmd, *args, **kwargs)

    def no_hid(cls):
        raise AssertionError("test tried to enumerate real security keys")

    import inspect
    import os
    import subprocess

    expected_home = str(tmp_path / "tapgate-home")
    real_popen_init = subprocess.Popen.__init__
    sig = inspect.signature(real_popen_init)

    def checked_popen_init(self, *args, **kwargs):
        env = sig.bind(self, *args, **kwargs).arguments.get("env")
        child_home = (env if env is not None else os.environ).get("TAPGATE_HOME")
        if child_home != expected_home:
            raise AssertionError(
                f"child process would not see the test TAPGATE_HOME (got {child_home!r}); "
                "it could read or modify the real credential store"
            )
        real_popen_init(self, *args, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", checked_popen_init)
    monkeypatch.setattr(prompt.subprocess, "run", guarded_run)
    monkeypatch.setattr(CtapHidDevice, "list_devices", classmethod(no_hid))
