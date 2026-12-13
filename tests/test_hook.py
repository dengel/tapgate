import io
import json
import shlex
import signal
import subprocess
import sys

import pytest

from tapgate import hook
from tapgate.hook import Decision, allow, decide, deny, main, passthrough


def event(**over):
    base = {
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "cwd": "/tmp",
        "tool_name": "Bash",
        "tool_use_id": "toolu_01",
        "tool_input": {"command": "ls"},
    }
    base.update(over)
    return base


def run(raw, **kw):
    out = io.StringIO()
    code = main(io.StringIO(raw), out, **kw)
    return code, out.getvalue()


def parsed(out):
    return json.loads(out)["hookSpecificOutput"]


def test_decision_json_shape():
    d = json.loads(allow("ok").to_json())["hookSpecificOutput"]
    assert d == {
        "hookEventName": "PreToolUse",
        "permissionDecision": "allow",
        "permissionDecisionReason": "ok",
    }
    assert json.loads(deny("no").to_json())["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        "[]",
        "null",
        "42",
        '"str"',
        "{",
        "[" * 100000,  # RecursionError path
        json.dumps({}),
        json.dumps(event(hook_event_name="PostToolUse")),
        json.dumps(event(tool_name=None)),
        json.dumps(event(tool_name="")),
        json.dumps(event(session_id=1)),
        json.dumps(event(tool_use_id=None)),
        json.dumps(event(tool_use_id="")),
        json.dumps(event(tool_use_id=5)),
        json.dumps(event(cwd=None)),
        json.dumps(event(tool_input="ls")),
        json.dumps(event(tool_input=None)),
    ],
)
def test_malformed_input_denies(raw):
    d = decide(raw, evaluate=lambda e: allow("should not be reached"))
    assert not d.is_allow


def test_missing_keys_deny():
    for key in ("session_id", "cwd", "tool_name", "tool_use_id", "tool_input", "hook_event_name"):
        e = event()
        del e[key]
        assert not decide(json.dumps(e), evaluate=lambda e: allow("x")).is_allow


def test_valid_event_reaches_evaluate():
    seen = []

    def ev(e):
        seen.append(e)
        return allow("fine")

    assert decide(json.dumps(event()), ev).is_allow
    assert seen[0]["tool_name"] == "Bash"


def test_default_policy_denies():
    assert not decide(json.dumps(event())).is_allow


@pytest.mark.parametrize("exc", [RuntimeError("x"), KeyError("k"), SystemExit(0), KeyboardInterrupt()])
def test_evaluate_exception_denies(exc):
    def boom(e):
        raise exc

    d = decide(json.dumps(event()), boom)
    assert not d.is_allow
    assert "internal error" in d.reason


def test_evaluate_returning_garbage_denies():
    assert not decide(json.dumps(event()), lambda e: True).is_allow
    assert not decide(json.dumps(event()), lambda e: None).is_allow


def test_evaluate_timeout_denies():
    def slow(e):
        raise hook.HookTimeout()

    d = decide(json.dumps(event()), slow)
    assert not d.is_allow and "timed out" in d.reason


def test_main_malformed_exits_0_with_deny():
    code, out = run("garbage")
    assert code == 0
    assert parsed(out)["permissionDecision"] == "deny"


def test_main_internal_exception_exits_0_with_deny():
    def boom(e):
        raise RuntimeError("boom")

    code, out = run(json.dumps(event()), evaluate=boom)
    assert code == 0
    assert parsed(out)["permissionDecision"] == "deny"
    assert out.count("\n") == 1  # exactly one JSON line


def test_main_allow_passthrough():
    code, out = run(json.dumps(event()), evaluate=lambda e: allow("yes"))
    assert code == 0
    assert parsed(out)["permissionDecision"] == "allow"


def test_main_unreadable_stdin_denies():
    class Bad:
        def read(self):
            raise OSError("closed")

    out = io.StringIO()
    assert main(Bad(), out) == 0
    assert parsed(out.getvalue())["permissionDecision"] == "deny"


def test_main_unwritable_stdout_exits_2():
    class BadOut:
        def write(self, s):
            raise OSError("broken pipe")

        def flush(self):
            pass

    assert main(io.StringIO(json.dumps(event())), BadOut()) == 2


def test_self_timeout_denies():
    import time

    def slow(e):
        time.sleep(5)
        return allow("too late")

    code, out = run(json.dumps(event()), evaluate=slow, timeout=1)
    assert code == 0
    d = parsed(out)
    assert d["permissionDecision"] == "deny" and "timed out" in d["permissionDecisionReason"]



def test_decision_validation():
    for bad in [True, 1, None, "ALLOW", "yes"]:
        with pytest.raises(TypeError):
            Decision(bad)
    with pytest.raises(TypeError):
        Decision("deny", 5)
    assert Decision("allow").is_allow
    assert not Decision("deny").is_allow and not Decision("passthrough").is_allow


def test_passthrough_prints_nothing():
    code, out = run(json.dumps(event()), evaluate=lambda e: passthrough("not gated"))
    assert code == 0 and out == ""
    assert passthrough().to_json() is None


def test_oversize_input_denies():
    big = json.dumps(event(tool_input={"command": "x" * hook.MAX_INPUT_BYTES}))
    code, out = run(big, evaluate=lambda e: allow("no"))
    assert code == 0
    d = parsed(out)
    assert d["permissionDecision"] == "deny" and "too large" in d["permissionDecisionReason"]


def test_input_at_cap_is_read():
    raw = json.dumps(event())
    assert hook.read_capped(io.StringIO(raw), limit=len(raw)) == raw
    assert hook.read_capped(io.StringIO(raw), limit=len(raw) - 1) is None
    assert hook.read_capped(io.BytesIO(raw.encode()), limit=len(raw)) == raw
    assert hook.read_capped(io.BytesIO(raw.encode()), limit=len(raw) - 1) is None


def test_invalid_utf8_bytes_deny():
    out = io.StringIO()
    assert main(io.BytesIO(b"\xff\xfe{"), out) == 0
    assert parsed(out.getvalue())["permissionDecision"] == "deny"


def test_timeout_while_reading_reports_timeout():
    class Hang:
        def read(self, n):
            raise hook.HookTimeout()

    out = io.StringIO()
    assert main(Hang(), out) == 0
    d = parsed(out.getvalue())
    assert d["permissionDecision"] == "deny" and "timed out" in d["permissionDecisionReason"]


# ---- real-process tests: fd-level behavior ----

DRIVER = """
import os, sys
from tapgate import hook
from tapgate.hook import allow, passthrough
mode = sys.argv[1]
def ev(e):
    if mode == "print":
        print("debug from library")
        return allow("ok")
    if mode == "osw":
        os.write(1, b"native noise\\n")
        return allow("ok")
    if mode == "pass":
        return passthrough()
    if mode == "sleep":
        os.write(2, b"ready\\n")
        import time
        time.sleep(30)
    return allow("ok")
code = hook.main(evaluate=ev)
sys.stdout.flush()
sys.stderr.flush()
os._exit(code)
"""


def drive(mode, raw):
    return subprocess.run(
        [sys.executable, "-c", DRIVER, mode], input=raw, capture_output=True, text=True, timeout=30
    )


@pytest.mark.parametrize("mode", ["print", "osw"])
def test_stray_stdout_cannot_corrupt_decision(mode):
    p = drive(mode, json.dumps(event()))
    assert p.returncode == 0
    lines = p.stdout.splitlines()
    assert len(lines) == 1  # only the decision
    assert parsed(lines[0])["permissionDecision"] == "allow"
    assert "noise" in p.stderr or "debug" in p.stderr  # diverted, not lost


def test_passthrough_subprocess_silent():
    p = drive("pass", json.dumps(event()))
    assert p.returncode == 0 and p.stdout == ""


def run_cli(raw):
    return subprocess.run(
        [sys.executable, "-I", "-m", "tapgate", "hook"], input=raw, capture_output=True, text=True, timeout=30
    )


def test_subprocess_end_to_end():
    # garbage, gated push, and unparseable-with-git all deny; ungated passes through silently
    for raw in ["garbage", json.dumps(event(tool_input={"command": "git  push"})),
                json.dumps(event(tool_input={"command": "git commit -m 'oops"}))]:
        p = run_cli(raw)
        assert p.returncode == 0
        assert parsed(p.stdout)["permissionDecision"] == "deny"
    p = run_cli(json.dumps(event()))  # `ls`
    assert p.returncode == 0 and p.stdout == ""


@pytest.mark.parametrize("raw", ["garbage", json.dumps(event())])
def test_closed_stdout_pipe_never_fails_open(raw):
    # `... | true`: reader exits immediately. Must be 0 or 2, never 120 etc.
    p = subprocess.run(
        ["bash", "-c", f"{shlex.quote(sys.executable)} -I -m tapgate hook | true; echo ${{PIPESTATUS[0]}}"],
        input=raw, capture_output=True, text=True, timeout=30,
    )
    assert p.stdout.strip() in ("0", "2"), p.stdout


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_termination_signals_deny(sig):
    p = subprocess.Popen(
        [sys.executable, "-c", DRIVER, "sleep"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    p.stdin.write(json.dumps(event()))
    p.stdin.close()
    assert p.stderr.readline().strip() == "ready"
    p.send_signal(sig)
    out, _ = p.communicate(timeout=30)
    assert p.returncode == 0  # not 143 / 129
    d = parsed(out)
    assert d["permissionDecision"] == "deny" and "terminated" in d["permissionDecisionReason"]


def test_closed_fd2_exits_2():
    p = subprocess.run(
        ["bash", "-c", f"{shlex.quote(sys.executable)} -I -m tapgate hook 2>&-"],
        input=json.dumps(event()), capture_output=True, text=True, timeout=30,
    )
    assert p.returncode == 2
    assert p.stdout == ""


def test_policy_import_failure_denies_in_process(monkeypatch):
    import tapgate

    monkeypatch.delattr(tapgate, "policy", raising=False)
    monkeypatch.setitem(sys.modules, "tapgate.policy", None)  # import raises ImportError
    code, out = run(json.dumps(event()), evaluate=hook.policy_evaluate)
    assert code == 0
    assert parsed(out)["permissionDecision"] == "deny"


def test_policy_import_failure_denies_in_real_process():
    prog = "import sys; sys.modules['tapgate.policy'] = None; from tapgate import hook; hook.cli()"
    p = subprocess.run(
        [sys.executable, "-I", "-c", prog], input=json.dumps(event()),
        capture_output=True, text=True, timeout=30,
    )
    assert p.returncode in (0, 2)
    assert p.returncode == 2 or parsed(p.stdout)["permissionDecision"] == "deny"
