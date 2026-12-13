import hashlib
import json

import pytest

from tapgate.binding import VERSION, Binding, BindingError, bind, canonical_json, new_nonce

NONCE = "ab" * 32
EVENT = {
    "tool_name": "Bash",
    "tool_input": {"command": "git push origin main", "description": "push"},
    "tool_use_id": "toolu_01",
    "session_id": "sess-1",
    "cwd": "/home/u/proj",
}


def b(event=None, nonce=NONCE, ts=1_700_000_000):
    return bind(event or EVENT, nonce=nonce, timestamp=ts)


def test_deterministic():
    assert b().challenge == b().challenge
    assert len(b().challenge) == 32


def test_challenge_is_sha256_of_canonical_json():
    x = b()
    assert x.challenge == hashlib.sha256(x.canonical).digest()


def test_canonical_form_and_known_vector():
    x = b({"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "t",
           "session_id": "s", "cwd": "/"}, nonce="00" * 32, ts=1)
    expected = (
        '{"cwd":"/","nonce":"' + "00" * 32 + '","session_id":"s",'
        '"timestamp":1,"tool_input":{"command":"ls"},"tool_name":"Bash",'
        '"tool_use_id":"t","v":"tapgate-action-v1"}'
    )
    assert x.canonical == expected.encode()
    assert x.challenge.hex() == hashlib.sha256(expected.encode()).hexdigest()


def test_key_order_does_not_matter():
    e2 = {"cwd": EVENT["cwd"], "session_id": "sess-1",
          "tool_input": {"description": "push", "command": "git push origin main"},
          "tool_name": "Bash", "tool_use_id": "toolu_01"}
    assert b(e2).challenge == b().challenge


def test_unlisted_event_fields_are_not_bound():
    assert b({**EVENT, "transcript_path": "/y", "permission_mode": "default"}).challenge == b().challenge


def test_version_is_bound_and_visible():
    x = b()
    assert x.fields["v"] == VERSION == "tapgate-action-v1"
    assert b'"v":"tapgate-action-v1"' in x.canonical
    other = Binding.from_fields({**x.fields, "v": "tapgate-action-v2"})
    assert other.challenge != x.challenge


def test_tool_use_id_is_bound():
    assert b({**EVENT, "tool_use_id": "toolu_02"}).challenge != b().challenge


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: {**e, "tool_name": "Write"},
        lambda e: {**e, "session_id": "sess-2"},
        lambda e: {**e, "cwd": "/home/u/other"},
        lambda e: {**e, "tool_input": {**e["tool_input"], "command": "git push origin dev"}},
        lambda e: {**e, "tool_input": {**e["tool_input"], "command": "git  push origin main"}},
        lambda e: {**e, "tool_input": {**e["tool_input"], "description": "other"}},
        lambda e: {**e, "tool_input": {**e["tool_input"], "extra": 1}},
        lambda e: {**e, "tool_input": {"command": e["tool_input"]["command"]}},
    ],
)
def test_any_event_field_change_changes_hash(mutate):
    assert b(mutate(EVENT)).challenge != b().challenge


def test_nonce_and_timestamp_change_hash():
    base = b().challenge
    assert b(nonce="cd" * 32).challenge != base
    assert b(ts=1_700_000_001).challenge != base


def test_nested_value_changes_hash():
    e1 = {**EVENT, "tool_input": {"a": {"b": [1, 2, 3]}}}
    e2 = {**EVENT, "tool_input": {"a": {"b": [1, 2, 4]}}}
    e3 = {**EVENT, "tool_input": {"a": {"b": [1, 3, 2]}}}
    assert len({b(e1).challenge, b(e2).challenge, b(e3).challenge}) == 3


def test_unicode_is_unambiguous():
    e1 = {**EVENT, "tool_input": {"command": "echo é"}}
    e2 = {**EVENT, "tool_input": {"command": "echo é"}}  # combining accent
    assert b(e1).challenge != b(e2).challenge
    assert b(e1).canonical.isascii()


def test_no_ambiguous_concatenation():
    # session_id/cwd boundaries cannot be shifted to produce the same hash
    e1 = {**EVENT, "session_id": "ab", "cwd": "c"}
    e2 = {**EVENT, "session_id": "a", "cwd": "bc"}
    assert b(e1).challenge != b(e2).challenge


def test_random_nonces_differ_and_are_32_bytes():
    n1, n2 = new_nonce(), new_nonce()
    assert n1 != n2 and len(bytes.fromhex(n1)) == 32
    x, y = bind(EVENT, timestamp=5), bind(EVENT, timestamp=5)
    assert x.fields["nonce"] != y.fields["nonce"]
    assert x.challenge != y.challenge


def test_default_timestamp_is_recent_int():
    import time

    ts = bind(EVENT).fields["timestamp"]
    assert isinstance(ts, int) and abs(ts - time.time()) < 5


@pytest.mark.parametrize("nonce", ["", "ab", "AB" * 32, "zz" * 32, "ab" * 31, "ab" * 33, b"x", 5])
def test_bad_nonce_rejected(nonce):
    with pytest.raises(BindingError):
        bind(EVENT, nonce=nonce, timestamp=1)


@pytest.mark.parametrize("ts", [-1, 1.5, "1", True])
def test_bad_timestamp_rejected(ts):
    with pytest.raises(BindingError):
        bind(EVENT, nonce=NONCE, timestamp=ts)


@pytest.mark.parametrize("key", ["tool_name", "tool_use_id", "session_id", "cwd", "tool_input"])
def test_missing_field_rejected(key):
    e = dict(EVENT)
    del e[key]
    with pytest.raises(BindingError):
        bind(e, nonce=NONCE, timestamp=1)


@pytest.mark.parametrize("key,val", [("tool_name", ""), ("cwd", None), ("session_id", 3), ("tool_input", "x"), ("tool_use_id", ""), ("tool_use_id", None), ("tool_use_id", 7)])
def test_wrong_type_rejected(key, val):
    with pytest.raises(BindingError):
        bind({**EVENT, key: val}, nonce=NONCE, timestamp=1)


def test_unserializable_input_rejected():
    for bad in [{"x": float("nan")}, {"x": float("inf")}, {"x": object()}, {"x": {1, 2}}]:
        with pytest.raises(BindingError):
            bind({**EVENT, "tool_input": bad}, nonce=NONCE, timestamp=1)


def test_canonical_json_rejects_cycles():
    a: dict = {}
    a["a"] = a
    with pytest.raises(BindingError):
        canonical_json(a)


def test_binding_fields_roundtrip_json():
    x = b()
    assert json.loads(x.canonical) == x.fields
    assert isinstance(x, Binding)


def test_mutating_event_after_bind_changes_nothing():
    e = {**EVENT, "tool_input": {"command": "git push", "nested": {"a": [1, 2]}}}
    x = bind(e, nonce=NONCE, timestamp=1)
    canonical, challenge, fields = x.canonical, x.challenge, x.fields
    e["tool_input"]["command"] = "rm -rf /"
    e["tool_input"]["nested"]["a"].append(3)
    e["cwd"] = "/elsewhere"
    assert (x.canonical, x.challenge, x.fields) == (canonical, challenge, fields)
    x.fields["cwd"] = "/changed"  # fields is a copy
    assert x.fields == fields


def test_binding_is_frozen_and_self_checking():
    x = b()
    with pytest.raises(Exception):
        x.challenge = b"\x00" * 32
    with pytest.raises(BindingError):
        Binding(x.canonical, b"\x00" * 32)
    with pytest.raises(BindingError):
        Binding("str", x.challenge)


@pytest.mark.parametrize("nonce", [NONCE + "\n", "\n" + NONCE, NONCE + " "])
def test_nonce_trailing_newline_rejected(nonce):
    with pytest.raises(BindingError):
        bind(EVENT, nonce=nonce, timestamp=1)


@pytest.mark.parametrize(
    "bad",
    [{1: "a"}, {"a": (1, 2)}, {"a": {1: 2}}, {"a": [("x",)]}, {None: 1}, {b"k": 1},
     {"a": b"bytes"}, {"a": bytearray(b"x")}, {"a": 1 + 2j}, {"a": frozenset()}],
)
def test_strict_types_rejected(bad):
    with pytest.raises(BindingError):
        canonical_json(bad)
    with pytest.raises(BindingError):
        bind({**EVENT, "tool_input": bad}, nonce=NONCE, timestamp=1)


def test_subclasses_rejected():
    class S(str):
        pass

    class D(dict):
        pass

    with pytest.raises(BindingError):
        canonical_json({"a": S("x")})
    with pytest.raises(BindingError):
        canonical_json(D(a=1))


def test_deep_nesting_rejected():
    deep: list = []
    for _ in range(500):
        deep = [deep]
    with pytest.raises(BindingError):
        canonical_json(deep)


def test_valid_types_accepted():
    canonical_json({"a": [1, 2.5, "s", True, None, {"b": []}]})
