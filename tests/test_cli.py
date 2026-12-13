import io
import os
import subprocess
import sys

import pytest

from softkey import SoftKey
from tapgate import cli, fido
from tapgate.fido import FidoError, Store


def run(argv, store, factory=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, auth_factory=factory, store=store, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t")


def test_enroll_happy_path(store):
    key = SoftKey(counter=3)
    events = []

    def factory():
        events.append("device opened")
        return key

    code, out, err = run(["enroll"], store, factory)
    assert code == 0 and err == ""
    assert out.startswith("Touch your security key to enroll...")
    cred = store.load_credential()
    assert f"Enrolled credential {cred.credential_id.hex()[:8]}... (signCount 3)." in out
    assert cred.credential_id.hex() not in out  # only a prefix is printed
    assert store.load_counter() == 3 and events == ["device opened"]


def test_enroll_refuses_to_replace_without_flag_and_does_not_touch_the_key(store):
    run(["enroll"], store, lambda: SoftKey())
    before = store.credential_path.read_text()
    opened = []
    code, out, err = run(["enroll"], store, lambda: opened.append(1) or SoftKey())
    assert code == 1 and "--overwrite" in err and opened == []
    assert store.credential_path.read_text() == before


def test_enroll_overwrite_replaces(store):
    run(["enroll"], store, lambda: SoftKey())
    before = store.credential_path.read_text()
    code, out, err = run(["enroll", "--overwrite"], store, lambda: SoftKey())
    assert code == 0 and "Replacing" in out
    assert store.credential_path.read_text() != before


def test_enroll_without_a_key_fails_cleanly(store):
    def none():
        raise FidoError("expected exactly one security key, found 0")

    code, out, err = run(["enroll"], store, none)
    assert code == 1 and "found 0" in err and not store.credential_path.exists()


def test_enroll_device_error_stores_nothing(store):
    k = SoftKey()
    k.raise_exc = OSError("unplugged")
    code, out, err = run(["enroll"], store, lambda: k)
    assert code == 1 and "enrollment failed" in err and not store.credential_path.exists()


def test_enroll_message_comes_before_the_device_is_opened(store):
    out = io.StringIO()
    seen = []

    def factory():
        seen.append(out.getvalue())
        return SoftKey()

    cli.main(["enroll"], auth_factory=factory, store=store, out=out, err=io.StringIO())
    assert "Touch your security key" in seen[0]


def test_enroll_default_device_path_is_the_guarded_real_one(store):
    # No factory: cli uses fido.open_authenticator, which conftest blocks. Fails closed.
    code, out, err = run(["enroll"], store)
    assert code == 1 and "cannot open security key" in err and not store.credential_path.exists()


def test_status_not_enrolled(store):
    code, out, err = run(["status"], store, lambda: pytest.fail("status must not open the key"))
    assert code == 1 and "enrolled:   no" in out


def test_status_enrolled_shows_prefix_and_counter_without_touching_the_key(store):
    run(["enroll"], store, lambda: SoftKey(counter=9))
    code, out, err = run(["status"], store, lambda: pytest.fail("status must not open the key"))
    cred = store.load_credential()
    assert code == 0
    assert "enrolled:   yes" in out and "rpId:       tapgate.local" in out
    assert f"credential: {cred.credential_id.hex()[:8]}..." in out and "signCount:  9" in out
    assert cred.credential_id.hex() not in out


def test_status_with_corrupt_state_reports_not_ready(store):
    run(["enroll"], store, lambda: SoftKey())
    store.state_path.write_text("junk")
    code, out, _ = run(["status"], store)
    assert code == 1 and "enrolled:   no" in out


@pytest.mark.parametrize("argv", [[], ["bogus"], ["enroll", "--nope"], ["status", "extra"], ["enroll", "--overwrite", "x"]])
def test_usage_errors_exit_2(store, argv):
    code, out, err = run(argv, store, lambda: pytest.fail("must not open the key"))
    assert code == 2 and "tapgate" in err


def test_help_exits_0(store):
    out, err = io.StringIO(), io.StringIO()
    # argparse prints help to stdout itself; only the exit code matters here
    code = cli.main(["--help"], store=store, out=out, err=err)
    assert code == 0


def test_python_dash_m_status_runs_without_hardware():
    # status never opens the key; TAPGATE_HOME is the empty test dir (conftest)
    p = subprocess.run([sys.executable, "-I", "-m", "tapgate", "status"], capture_output=True, text=True, timeout=30)
    assert p.returncode == 1 and "enrolled:   no" in p.stdout


def test_python_dash_m_with_unknown_args_blocks_instead_of_passing_through():
    p = subprocess.run([sys.executable, "-I", "-m", "tapgate", "--bogus"], input="{}", capture_output=True, text=True, timeout=30)
    assert p.returncode == 2 and p.stdout == ""


def test_hook_subcommand_is_the_hook():
    p = subprocess.run([sys.executable, "-I", "-m", "tapgate", "hook"], input="garbage", capture_output=True, text=True, timeout=30)
    assert p.returncode == 0 and '"permissionDecision": "deny"' in p.stdout


def test_bare_invocation_is_not_a_hook_any_more():
    p = subprocess.run([sys.executable, "-I", "-m", "tapgate"], input="{}", capture_output=True, text=True, timeout=30)
    assert p.returncode == 2 and p.stdout == "" and "usage" in p.stderr and "hook" in p.stderr


def test_hook_with_extra_arguments_is_a_usage_error_not_a_hook():
    p = subprocess.run([sys.executable, "-I", "-m", "tapgate", "hook", "x"], input="{}", capture_output=True, text=True, timeout=30)
    assert p.returncode == 2 and p.stdout == ""


def test_cli_main_refuses_hook_mode(store):
    code, out, err = run(["hook"], store)
    assert code == 2 and out == "" and "bin/tapgate-hook" in err
