import json
import os
import signal
import time

import pytest

from fido2.cose import ES256
from fido2.webauthn import AuthenticatorData

from softkey import SoftKey
from tapgate import fido, hook, policy
from tapgate.binding import bind
from tapgate.fido import FidoError, Store, enroll
from tapgate.gate import make_gate
from tapgate.hook import HookTerminated, HookTimeout
from tapgate.prompt import PromptError

EVENT = {
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "git push origin main"},
    "tool_use_id": "toolu_01",
    "session_id": "sess-abcdef12",
    "cwd": "/home/u/proj",
}


class Rig:
    """Fake dialog + fake key; records the order of events."""

    def __init__(self, tmp_path, answer=True, enrolled=True):
        self.store = Store(tmp_path / "t")
        self.key = SoftKey(counter=5)
        if enrolled:
            enroll(self.key, self.store)
        self.answer = answer
        self.log = []
        self.dialogs = []
        self.keys_opened = 0

    def confirm(self, title, body, seconds):
        self.log.append("dialog")
        self.dialogs.append((title, body, seconds))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def open_key(self):
        self.log.append("key")
        self.keys_opened += 1
        return self.key

    def gate(self, **kw):
        return make_gate(self.store, self.confirm, self.open_key, **kw)


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def test_happy_path_allows_after_dialog_then_tap(rig):
    d = rig.gate()(EVENT)
    assert d.is_allow and "signCount 6" in d.reason
    assert rig.log == ["dialog", "key"]  # human first, key second
    assert rig.dialogs[0][2] == 25


def test_dialog_shows_the_command_and_the_fingerprint_of_the_challenge_the_key_signs(rig):
    rig.gate()(EVENT)
    _, body, _ = rig.dialogs[0]
    assert "git push origin main" in body and "/home/u/proj" in body
    kind, rp, challenge, allow_list, kw = rig.key.calls[-1]
    assert f"Fingerprint: {challenge.hex()[:8]}" in body  # what the human saw is what was signed
    assert len(challenge) == 32


def test_each_approval_uses_a_fresh_challenge(rig):
    rig.gate()(EVENT)
    rig.gate()(EVENT)
    c1, c2 = [c[2] for c in rig.key.calls if c[0] == "get"]
    assert c1 != c2  # nonce


def test_not_enrolled_denies_without_dialog_or_key(tmp_path):
    r = Rig(tmp_path, enrolled=False)
    d = r.gate()(EVENT)
    assert d.outcome == "deny" and "enroll" in d.reason
    assert r.log == []


def test_corrupt_state_denies_without_dialog(rig):
    rig.store.state_path.write_text("junk")
    assert rig.gate()(EVENT).outcome == "deny"
    assert rig.log == []


def test_user_clicks_deny_means_no_key_call(tmp_path):
    r = Rig(tmp_path, answer=False)
    d = r.gate()(EVENT)
    assert d.outcome == "deny" and "prompt" in d.reason
    assert r.log == ["dialog"] and r.keys_opened == 0
    assert r.store.load_counter() == 5


@pytest.mark.parametrize("err", [PromptError("dialog failed (FileNotFoundError)"), PromptError("too long")])
def test_dialog_failure_denies_without_key(tmp_path, err):
    r = Rig(tmp_path, answer=err)
    d = r.gate()(EVENT)
    assert d.outcome == "deny" and r.keys_opened == 0


def test_too_long_command_denies_before_any_dialog(rig):
    ev = {**EVENT, "tool_input": {"command": "git push " + "x" * 3000}}
    d = rig.gate()(ev)
    assert d.outcome == "deny" and "too long" in d.reason
    assert rig.log == []  # no dialog, no key


def test_missing_tool_use_id_denies(rig):
    ev = {k: v for k, v in EVENT.items() if k != "tool_use_id"}
    d = rig.gate()(ev)
    assert d.outcome == "deny" and rig.log == []


@pytest.mark.parametrize("setup", [
    lambda k: setattr(k, "raise_exc", OSError("unplugged")),
    lambda k: setattr(k, "flags", AuthenticatorData.FLAG(0)),
    lambda k: setattr(k, "counter_override", 5),
    lambda k: setattr(k, "rp_id", "evil.example"),
])
def test_key_failures_deny_after_dialog(rig, setup):
    setup(rig.key)
    d = rig.gate()(EVENT)
    assert d.outcome == "deny" and "key approval failed" in d.reason
    assert rig.log == ["dialog", "key"]


def test_no_key_connected_denies(rig):
    def none():
        raise FidoError("expected exactly one security key, found 0")

    d = make_gate(rig.store, rig.confirm, none)(EVENT)
    assert d.outcome == "deny" and "found 0" in d.reason


@pytest.mark.parametrize("exc", [HookTimeout(), HookTerminated()])
def test_interrupts_propagate_so_decide_denies(rig, exc):
    rig.answer = exc
    with pytest.raises(type(exc)):
        rig.gate()(EVENT)


# ---- through policy.evaluate and hook.main ----

def run_hook(rig, event, **kw):
    import io

    evaluate = lambda e: policy.evaluate(e, gate=rig.gate())
    out = io.StringIO()
    code = hook.main(io.StringIO(json.dumps(event)), out, evaluate=evaluate, **kw)
    return code, out.getvalue()


def test_full_hook_path_allow(rig):
    code, out = run_hook(rig, EVENT)
    d = json.loads(out)["hookSpecificOutput"]
    assert code == 0 and d["permissionDecision"] == "allow"


def test_full_hook_path_deny_at_prompt(tmp_path):
    r = Rig(tmp_path, answer=False)
    _, out = run_hook(r, EVENT)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_ungated_command_passes_through_with_no_dialog_or_key(rig):
    code, out = run_hook(rig, {**EVENT, "tool_input": {"command": "ls -la"}})
    assert code == 0 and out == "" and rig.log == []


def test_disguised_push_still_needs_dialog_and_tap(rig):
    _, out = run_hook(rig, {**EVENT, "tool_input": {"command": "git -C x  push"}})
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert rig.log == ["dialog", "key"]


def test_conftest_blocks_real_dialog_and_key():
    from tapgate import prompt

    with pytest.raises(AssertionError, match="osascript"):
        prompt.confirm_osascript("t", "b", 1)
    with pytest.raises(FidoError, match="AssertionError"):  # the guard fired inside open_authenticator
        fido.open_authenticator()


def test_default_gate_uses_tapgate_home_and_denies_when_unenrolled():
    # real wiring, no fakes: TAPGATE_HOME is an empty tmp dir, so it denies before any dialog
    d = hook.policy_evaluate({**EVENT})
    assert d.outcome == "deny" and "enroll" in d.reason


# ---- the audit write, after a verified tap ----

@pytest.mark.parametrize("exc,reason", [(HookTimeout, "timed out"), (HookTerminated, "terminated by signal")])
def test_interrupt_during_audit_denies_and_keeps_the_advanced_counter(rig, monkeypatch, exc, reason):
    def interrupted(value):  # called only by Store.audit, inside its try block
        raise exc()

    monkeypatch.setattr(fido, "_redact_value", interrupted)
    code, out = run_hook(rig, EVENT)
    d = json.loads(out)["hookSpecificOutput"]
    assert code == 0 and d["permissionDecision"] == "deny" and reason in d["permissionDecisionReason"]
    assert rig.log == ["dialog", "key"]  # the tap happened and was verified first
    assert rig.store.load_counter() == 6  # not rolled back: the signCount stays spent


def test_ordinary_audit_write_failure_is_best_effort(rig):
    rig.store.log_path.mkdir()  # opening the log for append now fails with a real OSError
    _, out = run_hook(rig, EVENT)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert rig.store.load_counter() == 6


@pytest.fixture
def restore_signals():
    """hook.main installs real handlers and leaves them; put pytest's back."""
    saved = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP, signal.SIGALRM)}
    yield
    signal.alarm(0)
    for n, handler in saved.items():
        signal.signal(n, handler)


def _sigterm_self():
    os.kill(os.getpid(), signal.SIGTERM)
    time.sleep(0.5)  # the handler raises here at the latest


@pytest.mark.parametrize("interrupt,timeout,reason", [
    (_sigterm_self, hook.SELF_TIMEOUT_SECONDS, "terminated by signal"),
    (lambda: time.sleep(5), 1, "timed out"),  # main's own SIGALRM fires during the wait
], ids=["sigterm", "alarm"])
def test_real_signal_during_audit_denies(rig, monkeypatch, restore_signals, interrupt, timeout, reason):
    reached = []

    def slow_redact(value):
        reached.append(True)
        interrupt()
        return value  # only if nothing interrupted: the call would then be allowed

    monkeypatch.setattr(fido, "_redact_value", slow_redact)
    _, out = run_hook(rig, EVENT, timeout=timeout)
    d = json.loads(out)["hookSpecificOutput"]
    assert d["permissionDecision"] == "deny" and reason in d["permissionDecisionReason"]
    assert reached and rig.log == ["dialog", "key"]
    assert rig.store.load_counter() == 6


@pytest.mark.parametrize("exc,reason", [(HookTimeout, "timed out"), (HookTerminated, "terminated by signal")])
def test_interrupt_during_signature_check_is_reported_as_itself(rig, monkeypatch, exc, reason):
    def interrupted(self, message, signature):
        raise exc()

    monkeypatch.setattr(ES256, "verify", interrupted)
    _, out = run_hook(rig, EVENT)
    d = json.loads(out)["hookSpecificOutput"]
    assert d["permissionDecision"] == "deny" and reason in d["permissionDecisionReason"]
    assert rig.store.load_counter() == 5  # not verified, so not advanced


@pytest.mark.parametrize("exc,reason", [(HookTimeout, "timed out"), (HookTerminated, "terminated by signal")])
def test_interrupt_during_credential_load_is_reported_as_itself(rig, monkeypatch, exc, reason):
    def interrupted(data):
        raise exc()

    monkeypatch.setattr(fido.CoseKey, "parse", interrupted)
    _, out = run_hook(rig, EVENT)
    d = json.loads(out)["hookSpecificOutput"]
    assert d["permissionDecision"] == "deny" and reason in d["permissionDecisionReason"]
    assert rig.log == []  # no dialog, no key


# ---- one approval in flight ----

def test_approvals_are_serialized_by_the_approval_lock(tmp_path):
    import threading

    r = Rig(tmp_path)
    first_in_dialog, release_first = threading.Event(), threading.Event()
    log = []

    def confirm_a(title, body, seconds):
        log.append("A-dialog")
        first_in_dialog.set()
        assert release_first.wait(10)
        return True

    def confirm_b(title, body, seconds):
        log.append("B-dialog")
        return True

    gate_a = make_gate(r.store, confirm_a, lambda: (log.append("A-key"), r.key)[1])
    gate_b = make_gate(r.store, confirm_b, lambda: (log.append("B-key"), r.key)[1])
    results = {}
    ta = threading.Thread(target=lambda: results.setdefault("A", gate_a(EVENT)))
    tb = threading.Thread(target=lambda: results.setdefault("B", gate_b({**EVENT, "tool_use_id": "toolu_02"})))
    ta.start()
    assert first_in_dialog.wait(10)
    tb.start()
    tb.join(0.5)
    assert tb.is_alive() and log == ["A-dialog"]  # B is waiting: no second dialog is stacked
    release_first.set()
    ta.join(10)
    tb.join(10)
    assert log == ["A-dialog", "A-key", "B-dialog", "B-key"]
    assert results["A"].is_allow and results["B"].is_allow
    assert r.store.load_counter() == 7


def test_waiting_for_the_approval_lock_times_out_into_a_deny(tmp_path):
    import signal
    import threading

    r = Rig(tmp_path)
    held, release = threading.Event(), threading.Event()

    def holder():
        with r.store.approval_lock():
            held.set()
            release.wait(10)

    t = threading.Thread(target=holder)
    t.start()
    assert held.wait(10)

    def on_alarm(signum, frame):
        raise HookTimeout()

    old = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, 0.3)
    try:
        d = hook.decide(json.dumps(EVENT), lambda e: policy.evaluate(e, gate=r.gate()))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
        release.set()
        t.join(10)
    assert d.outcome == "deny" and "timed out" in d.reason
    assert r.log == []  # no dialog, no key


def test_approval_lock_is_a_separate_file_from_the_counter_lock(rig):
    with rig.store.approval_lock():
        with rig.store.lock():  # approve() takes this one inside; must not deadlock
            pass
    assert (rig.store.root / "approval.lock").exists() and (rig.store.root / "lock").exists()
