import contextlib
import hashlib
import json
import os
import signal
import stat
import threading

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256, ES384
from fido2.webauthn import AuthenticatorData

from softkey import AT, BE, BS, UP, UV, SoftKey
from tapgate import fido
from tapgate.binding import bind
from tapgate.fido import RP_ID, FidoError, Store, approve, enroll
from tapgate.hook import HookTerminated, HookTimeout

EVENT = {
    "tool_name": "Bash",
    "tool_input": {"command": "git push"},
    "tool_use_id": "toolu_01",
    "session_id": "s1",
    "cwd": "/p",
}


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "tapgate")


@pytest.fixture
def key():
    return SoftKey(counter=5)


@pytest.fixture
def enrolled(store, key):
    enroll(key, store)
    return key


def binding(**over):
    return bind({**EVENT, **over})


# ------------------------------------------------------------ enroll

def test_rp_id_is_not_a_real_domain():
    assert RP_ID == "tapgate.local"


def test_enroll_stores_credential_and_baseline_counter(store, key):
    cred = enroll(key, store)
    again = store.load_credential()
    assert again.credential_id == cred.credential_id and again.public_key == cred.public_key
    assert store.load_counter() == 5
    kind, rp, user, key_params, kw = key.calls[0]
    assert rp["id"] == RP_ID
    assert key_params == [{"type": "public-key", "alg": -7}]
    assert kw["options"] == {"rk": False}  # non-resident


def test_enroll_files_are_private(store, key):
    enroll(key, store)
    assert stat.S_IMODE(os.stat(store.root).st_mode) == 0o700
    for p in (store.credential_path, store.state_path):
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_enroll_does_not_overwrite(store, key):
    enroll(key, store)
    before = store.credential_path.read_text()
    with pytest.raises(FidoError):
        enroll(SoftKey(), store)
    assert store.credential_path.read_text() == before
    enroll(SoftKey(), store, overwrite=True)  # explicit only
    assert store.credential_path.read_text() != before


@pytest.mark.parametrize(
    "setup",
    [
        lambda k: setattr(k, "attest_rp_id", "evil.example"),
        lambda k: setattr(k, "attest_flags", AT),  # no UP
        lambda k: setattr(k, "attest_flags", UP),  # no attested credential data flag
        lambda k: setattr(k, "raise_exc", OSError("no device")),
        lambda k: setattr(k, "attest_flags", UP | AT | BE),  # backup eligible: synced passkey
        lambda k: setattr(k, "attest_flags", UP | AT | BS),
        lambda k: setattr(k, "attest_flags", UP | AT | BE | BS),
    ],
)
def test_enroll_bad_responses_fail_and_store_nothing(store, setup):
    k = SoftKey()
    setup(k)
    with pytest.raises(FidoError):
        enroll(k, store)
    assert not store.credential_path.exists()


# ------------------------------------------------------------ approve: happy path

def test_approve_happy_path(store, enrolled):
    b = binding()
    a = approve(enrolled, b, store)
    assert a.counter == 6 and store.load_counter() == 6
    assert a.challenge == b.challenge.hex()
    # assertion was requested with the challenge as clientDataHash, our rpId, and only our credential
    _, rp, cdh, allow, kw = enrolled.calls[-1]
    assert rp == RP_ID and cdh == b.challenge
    assert allow == [{"type": "public-key", "id": store.load_credential().credential_id}]


def test_signature_verifies_over_authdata_and_challenge(store, enrolled):
    b = binding()
    captured = {}
    orig = enrolled.get_assertion

    def spy(*a, **kw):
        r = orig(*a, **kw)
        captured["r"] = r
        return r

    enrolled.get_assertion = spy
    approve(enrolled, b, store)
    r = captured["r"]
    pub = store.load_credential().public_key
    # independent check, straight from the stored COSE key
    pub.verify(bytes(r.auth_data) + b.challenge, r.signature)
    with pytest.raises(Exception):
        pub.verify(bytes(r.auth_data) + hashlib.sha256(b"other").digest(), r.signature)


def test_counter_increases_across_approvals(store, enrolled):
    assert [approve(enrolled, binding(tool_use_id=f"t{i}"), store).counter for i in range(3)] == [6, 7, 8]


def test_audit_log_written_but_not_trusted(store, enrolled):
    b = binding()
    approve(enrolled, b, store)
    line = json.loads(store.log_path.read_text().splitlines()[0])
    assert line["challenge"] == b.challenge.hex() and "git push" in line["action"]["tool_input"]["command"]
    assert stat.S_IMODE(os.stat(store.log_path).st_mode) == 0o600
    # Nothing in approve() reads the log: wipe it, nothing changes
    store.log_path.write_text("garbage")
    approve(enrolled, binding(tool_use_id="t2"), store)


# ------------------------------------------------------------ approve: denials

def deny(store, key, **setup):
    for k, v in setup.items():
        setattr(key, k, v)
    before = store.load_counter()
    with pytest.raises(FidoError):
        approve(key, binding(), store)
    return before


def test_wrong_key_denies(store, enrolled):
    other = ec.generate_private_key(ec.SECP256R1())
    before = deny(store, enrolled, sign_with=other)
    assert store.load_counter() == before  # a failed attempt does not move the counter


def test_signature_over_different_challenge_denies(store, enrolled):
    deny(store, enrolled, hash_override=hashlib.sha256(b"a different action").digest())


def test_junk_signature_denies(store, enrolled):
    deny(store, enrolled, junk_signature=True)


def test_wrong_rp_id_denies(store, enrolled):
    deny(store, enrolled, rp_id="evil.example")


def test_missing_user_presence_denies(store, enrolled):
    deny(store, enrolled, flags=AuthenticatorData.FLAG(0))
    # UV without UP is still no presence
    enrolled.flags = UV
    with pytest.raises(FidoError):
        approve(enrolled, binding(), store)


def test_replayed_counter_denies(store, enrolled):
    approve(enrolled, binding(), store)  # counter 6
    deny(store, enrolled, counter_override=6)  # same value
    enrolled.counter_override = 3  # went backwards
    with pytest.raises(FidoError):
        approve(enrolled, binding(), store)
    assert store.load_counter() == 6


def test_counter_equal_to_baseline_denies(store, enrolled):
    deny(store, enrolled, counter_override=5)


def test_zero_counter_authenticator_denies(store):
    k = SoftKey(counter=0)
    enroll(k, store)
    deny(store, k, counter_override=0)


def test_different_credential_id_denies(store, enrolled):
    deny(store, enrolled, returned_id=os.urandom(32))


def test_omitted_credential_denies(store, enrolled):
    # python-fido2 requires the field; a response without it fails closed
    deny(store, enrolled, omit_credential=True)


def test_authenticator_error_denies(store, enrolled):
    deny(store, enrolled, raise_exc=OSError("unplugged"))


def test_timeout_propagates_for_hook_to_deny(store, enrolled):
    enrolled.raise_exc = HookTimeout()
    with pytest.raises(HookTimeout):
        approve(enrolled, binding(), store)


def test_not_enrolled_denies(store):
    with pytest.raises(FidoError):
        approve(SoftKey(), binding(), store)


@pytest.mark.parametrize("content", ["", "not json", "[]", "{}", '{"sign_count": "7"}',
                                      '{"sign_count": -1}', '{"sign_count": 1.5}',
                                      '{"sign_count": true}', '{"sign_count": 4294967296}'])
def test_corrupt_state_denies(store, enrolled, content):
    store.state_path.write_text(content)
    with pytest.raises(FidoError):
        approve(enrolled, binding(), store)


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(rp_id="evil.example"),
    lambda d: d.update(credential_id=""),
    lambda d: d.update(credential_id="zz"),
    lambda d: d.update(public_key="00"),
    lambda d: d.pop("public_key"),
    lambda d: d.update(public_key="a0"),
    lambda d: d.update(public_key=fido.cbor.encode(dict(ES384.from_cryptography_key(
        ec.generate_private_key(ec.SECP384R1()).public_key()))).hex()),
])
def test_corrupt_credential_denies(store, enrolled, mutate):
    d = json.loads(store.credential_path.read_text())
    mutate(d)
    store.credential_path.write_text(json.dumps(d))
    with pytest.raises(FidoError):
        approve(enrolled, binding(), store)


def test_swapping_in_attacker_public_key_needs_their_signature(store, enrolled):
    # Even if the stored key were replaced, an assertion from the real key no longer verifies.
    attacker = ec.generate_private_key(ec.SECP256R1())
    cred = store.load_credential()
    d = json.loads(store.credential_path.read_text())
    d["public_key"] = fido.cbor.encode(dict(ES256.from_cryptography_key(attacker.public_key()))).hex()
    store.credential_path.write_text(json.dumps(d))
    with pytest.raises(FidoError):
        approve(enrolled, binding(), store)
    assert cred  # silence unused


def test_signature_for_one_binding_does_not_approve_another(store, enrolled):
    # An assertion obtained for action A (e.g. read back from a log) is not an approval for B:
    # approve() always requests a fresh assertion over the new in-memory challenge.
    a, b = binding(tool_use_id="A"), binding(tool_use_id="B")
    approve(enrolled, a, store)
    stale = enrolled.get_assertion  # a device that keeps answering for A
    enrolled.get_assertion = lambda rp, cdh, allow_list=None, **kw: stale(rp, a.challenge, allow_list)
    with pytest.raises(FidoError):
        approve(enrolled, b, store)


def test_open_authenticator_requires_exactly_one_device(monkeypatch):
    from fido2.hid import CtapHidDevice

    monkeypatch.setattr(CtapHidDevice, "list_devices", classmethod(lambda cls: iter([])))
    with pytest.raises(FidoError):
        fido.open_authenticator()
    monkeypatch.setattr(CtapHidDevice, "list_devices", classmethod(lambda cls: iter([object(), object()])))
    with pytest.raises(FidoError):
        fido.open_authenticator()


# ------------------------------------------------------------ cancellation

@contextlib.contextmanager
def alarm_raises(exc_type, seconds=0.2):
    """Deliver SIGALRM that raises exc_type in the main thread, as the hook does."""
    def handler(signum, frame):
        raise exc_type()

    old = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def test_event_is_passed_to_get_assertion_and_make_credential(store, key):
    enroll(key, store)
    approve(key, binding(), store)
    assert all(isinstance(e, threading.Event) for e in key.seen_events) and len(key.seen_events) == 2
    assert not any(e.is_set() for e in key.seen_events)  # normal runs never cancel


@pytest.mark.parametrize("exc_type", [HookTimeout, HookTerminated])
def test_interrupt_during_approve_cancels_the_request(store, enrolled, exc_type):
    enrolled.block_until_cancelled = True
    with alarm_raises(exc_type):
        with pytest.raises(exc_type):
            approve(enrolled, binding(), store)
    assert enrolled.cancelled  # the event was set, so fido2 would send CTAPHID_CANCEL
    assert enrolled.seen_events[-1].is_set()
    assert store.load_counter() == 5  # nothing persisted


@pytest.mark.parametrize("exc_type", [HookTimeout, HookTerminated])
def test_interrupt_during_enroll_cancels_and_stores_nothing(store, exc_type):
    k = SoftKey()
    k.block_until_cancelled = True
    with alarm_raises(exc_type):
        with pytest.raises(exc_type):
            enroll(k, store)
    assert k.cancelled and not store.credential_path.exists()


def test_lock_is_released_after_cancel(store, enrolled):
    enrolled.block_until_cancelled = True
    with alarm_raises(HookTimeout):
        with pytest.raises(HookTimeout):
            approve(enrolled, binding(), store)
    enrolled.block_until_cancelled = False
    assert approve(enrolled, binding(tool_use_id="again"), store).counter == 6


def test_worker_exception_surfaces_as_fido_error(store, enrolled):
    enrolled.raise_exc = OSError("unplugged")
    with pytest.raises(FidoError):
        approve(enrolled, binding(), store)


# ------------------------------------------------------------ enroll ordering

def test_enroll_writes_state_before_credential(store, key, monkeypatch):
    order = []
    orig_c, orig_s = Store.save_credential, Store.save_counter
    monkeypatch.setattr(Store, "save_counter", lambda self, n: (order.append("state"), orig_s(self, n))[1])
    monkeypatch.setattr(Store, "save_credential",
                        lambda self, c, overwrite=False: (order.append("credential"), orig_c(self, c, overwrite))[1])
    enroll(key, store)
    assert order == ["state", "credential"]


def test_failed_credential_write_leaves_nothing_on_fresh_enroll(store, key, monkeypatch):
    def boom(self, cred, overwrite=False):
        raise FidoError("disk full")

    monkeypatch.setattr(Store, "save_credential", boom)
    with pytest.raises(FidoError):
        enroll(key, store)
    assert not store.credential_path.exists() and not store.state_path.exists()
    with pytest.raises(FidoError):
        approve(key, binding(), store)  # not enrolled -> deny


def test_failed_overwrite_keeps_old_credential_and_counter(store, monkeypatch):
    old = SoftKey(counter=5)
    enroll(old, store)
    approve(old, binding(), store)  # counter now 6
    cred_text = store.credential_path.read_text()

    def boom(self, cred, overwrite=False):
        raise FidoError("disk full")

    monkeypatch.setattr(Store, "save_credential", boom)
    with pytest.raises(FidoError):
        enroll(SoftKey(counter=100), store, overwrite=True)
    monkeypatch.undo()
    assert store.credential_path.read_text() == cred_text
    assert store.load_counter() == 6  # old state restored, not the new baseline 100
    assert approve(old, binding(tool_use_id="after"), store).counter == 7  # old key still works


def test_failed_state_write_leaves_no_credential(store, key, monkeypatch):
    def boom(self, n):
        raise FidoError("disk full")

    monkeypatch.setattr(Store, "save_counter", boom)
    with pytest.raises(FidoError):
        enroll(key, store)
    assert not store.credential_path.exists()


# ------------------------------------------------------------ audit redaction

@pytest.mark.parametrize(
    "text,expected",
    [
        ("git push https://user:tok3n@github.com/o/r.git", "git push https://***@github.com/o/r.git"),
        ("git push https://ghp_abc123@github.com/o/r.git main", "git push https://***@github.com/o/r.git main"),
        ("ssh://git@host.example/repo", "ssh://***@host.example/repo"),
        ("https://u:p@ss@host/x", "https://***@host/x"),  # '@' inside the password
        ("a https://u:p@h1/x and http://v:q@h2:8080/y", "a https://***@h1/x and http://***@h2:8080/y"),
        ("git+https://tok@host/r", "git+https://***@host/r"),
        ("https://host/path@notuserinfo", "https://host/path@notuserinfo"),
        ("https://host.example/r.git", "https://host.example/r.git"),
        ("git push origin main", "git push origin main"),
        ("mail me@example.com", "mail me@example.com"),
        ("", ""),
    ],
)
def test_redact_urls(text, expected):
    assert fido.redact_urls(text) == expected


def test_audit_log_has_no_url_credentials(store, enrolled):
    cmd = "git push https://alice:s3cr3t-token@github.com/o/r.git main"
    b = bind({**EVENT, "tool_input": {"command": cmd, "env": ["https://bob:hunter2@x.example/y"]}})
    approve(enrolled, b, store)
    raw = store.log_path.read_text()
    assert "s3cr3t-token" not in raw and "alice" not in raw and "hunter2" not in raw and "bob" not in raw
    line = json.loads(raw.splitlines()[0])
    assert line["action"]["tool_input"]["command"] == "git push https://***@github.com/o/r.git main"
    assert line["challenge"] == b.challenge.hex()  # the hash still refers to the unredacted action


def log_entries(store):
    return [json.loads(x) for x in store.log_path.read_text().splitlines()]


def test_unredacted_entry_verifies_end_to_end_from_the_log_line_alone(store, enrolled):
    b = binding()
    approve(enrolled, b, store)
    (e,) = log_entries(store)
    assert e["redacted"] is False
    pub = store.load_credential().public_key  # the only thing used besides the line
    assert hashlib.sha256(e["canonical"].encode("ascii")).hexdigest() == e["challenge"]
    pub.verify(bytes.fromhex(e["auth_data"]) + bytes.fromhex(e["challenge"]), bytes.fromhex(e["signature"]))
    ad = AuthenticatorData(bytes.fromhex(e["auth_data"]))
    assert ad.counter == e["counter"] and ad.rp_id_hash == fido.RP_ID_HASH and ad.flags & UP
    assert json.loads(e["canonical"])["tool_input"]["command"] == "git push"
    # tampering with the line breaks verification
    with pytest.raises(Exception):
        pub.verify(bytes.fromhex(e["auth_data"]) + hashlib.sha256(b"x").digest(), bytes.fromhex(e["signature"]))


def test_redacted_entry_has_no_canonical_and_no_secret_but_still_proves_the_signature(store, enrolled):
    cmd = "git push https://alice:s3cr3t@github.com/o/r.git"
    b = bind({**EVENT, "tool_input": {"command": cmd}})
    approve(enrolled, b, store)
    raw = store.log_path.read_text()
    (e,) = log_entries(store)
    assert e["redacted"] is True and "canonical" not in e
    assert "s3cr3t" not in raw and "alice" not in raw
    assert e["action"]["tool_input"]["command"] == "git push https://***@github.com/o/r.git"
    pub = store.load_credential().public_key
    pub.verify(bytes.fromhex(e["auth_data"]) + bytes.fromhex(e["challenge"]), bytes.fromhex(e["signature"]))
    assert e["challenge"] == b.challenge.hex()


def test_approval_carries_auth_data_and_signature(store, enrolled):
    a = approve(enrolled, binding(), store)
    ad = AuthenticatorData(bytes.fromhex(a.auth_data))
    assert ad.counter == a.counter
    store.load_credential().public_key.verify(
        bytes.fromhex(a.auth_data) + bytes.fromhex(a.challenge), bytes.fromhex(a.signature)
    )
