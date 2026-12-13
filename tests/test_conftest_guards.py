import subprocess
import sys

import pytest


def test_child_with_explicit_env_lacking_tapgate_home_is_refused():
    with pytest.raises(AssertionError, match="TAPGATE_HOME"):
        subprocess.run([sys.executable, "-c", "pass"], env={"PATH": "/usr/bin"})


def test_child_with_wrong_tapgate_home_is_refused():
    with pytest.raises(AssertionError, match="TAPGATE_HOME"):
        subprocess.run([sys.executable, "-c", "pass"], env={"TAPGATE_HOME": "/home/real/.config/tapgate"})


def test_child_inheriting_the_environment_is_allowed():
    assert subprocess.run([sys.executable, "-c", "pass"]).returncode == 0
