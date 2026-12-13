"""Wire-path tests: the real fido2.Ctap2 class over a fake CtapDevice.

Requests are CBOR-encoded by python-fido2, decoded here, and dispatched to the
software key, so argument mapping and encoding are exercised. No HID, no hardware.
"""

import pytest
from fido2 import cbor
from fido2.ctap import CtapDevice
from fido2.ctap2 import Ctap2
from fido2.hid import CAPABILITY, CTAPHID

from softkey import SoftKey
from tapgate import fido
from tapgate.binding import bind
from tapgate.fido import RP_ID, FidoError, Store, approve, enroll

CMD_MAKE_CREDENTIAL, CMD_GET_ASSERTION, CMD_GET_INFO = 0x01, 0x02, 0x04


class FakeCtapDevice(CtapDevice):
    def __init__(self, soft):
        self.soft = soft
        self.requests = []  # (ctaphid cmd, ctap cmd byte, decoded request)
        self.events = []
        self.status = 0x00  # forced status for CBOR commands (non-zero => CtapError)

    @property
    def capabilities(self):
        return CAPABILITY.CBOR

    @classmethod
    def list_devices(cls):
        return iter(())

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        assert cmd == CTAPHID.CBOR
        ctap_cmd = data[0]
        req = cbor.decode(data[1:]) if len(data) > 1 else None
        self.requests.append((cmd, ctap_cmd, req))
        self.events.append(event)
        if ctap_cmd == CMD_GET_INFO:
            info = {1: ["FIDO_2_0"], 3: b"\x00" * 16, 5: 2048}
            return b"\x00" + cbor.encode(info)
        if self.status:
            return bytes([self.status])
        if ctap_cmd == CMD_MAKE_CREDENTIAL:
            r = self.soft.make_credential(
                req[1], req[2], req[3], req[4],
                exclude_list=req.get(5), extensions=req.get(6), options=req.get(7),
            )
            return b"\x00" + cbor.encode({1: r.fmt, 2: bytes(r.auth_data), 3: r.att_stmt})
        if ctap_cmd == CMD_GET_ASSERTION:
            r = self.soft.get_assertion(
                req[1], req[2], allow_list=req.get(3), extensions=req.get(4), options=req.get(5)
            )
            return b"\x00" + cbor.encode({1: dict(r.credential), 2: bytes(r.auth_data), 3: r.signature})
        raise AssertionError(f"unexpected CTAP command {ctap_cmd:#x}")


EVENT = {"tool_name": "Bash", "tool_input": {"command": "git push"},
         "tool_use_id": "toolu_01", "session_id": "s", "cwd": "/p"}


@pytest.fixture
def wire(tmp_path):
    soft = SoftKey(counter=9)
    dev = FakeCtapDevice(soft)
    return Ctap2(dev), dev, soft, Store(tmp_path / "t")


def test_real_ctap2_class_accepts_fake_device(wire):
    ctap, dev, _, _ = wire
    assert dev.requests[0][1] == CMD_GET_INFO
    assert ctap.info.versions == ["FIDO_2_0"]


def test_enroll_request_encoding_and_argument_mapping(wire):
    ctap, dev, soft, store = wire
    cred = enroll(ctap, store)
    _, cmd, req = dev.requests[-1]
    assert cmd == CMD_MAKE_CREDENTIAL
    assert len(req[1]) == 32  # clientDataHash
    assert req[2]["id"] == RP_ID
    assert req[3]["name"] == "tapgate" and len(req[3]["id"]) == 16
    assert req[4] == [{"type": "public-key", "alg": -7}]
    assert req[7] == {"rk": False}  # options, non-resident
    assert 5 not in req and 6 not in req  # no exclude list / extensions
    assert store.load_credential().credential_id == cred.credential_id
    assert store.load_counter() == 9


def test_approve_request_encoding_and_argument_mapping(wire):
    ctap, dev, soft, store = wire
    enroll(ctap, store)
    b = bind(EVENT)
    a = approve(ctap, b, store)
    _, cmd, req = dev.requests[-1]
    assert cmd == CMD_GET_ASSERTION
    assert req[1] == RP_ID
    assert req[2] == b.challenge and len(req[2]) == 32  # clientDataHash is the binding's challenge
    assert req[3] == [{"type": "public-key", "id": store.load_credential().credential_id}]
    assert set(req) == {1, 2, 3}  # nothing else: no options, extensions, or PIN/UV params
    assert a.counter == 10 and store.load_counter() == 10


def test_full_flow_over_the_wire_checks_signature(wire):
    ctap, dev, soft, store = wire
    enroll(ctap, store)
    soft.hash_override = bytes(32)  # device signs the wrong hash
    with pytest.raises(FidoError):
        approve(ctap, bind(EVENT), store)


def test_ctap_error_status_denies(wire):
    ctap, dev, soft, store = wire
    enroll(ctap, store)
    dev.status = 0x27  # OPERATION_DENIED (user declined / timed out)
    with pytest.raises(FidoError):
        approve(ctap, bind(EVENT), store)
    assert store.load_counter() == 9


def test_wire_replay_denied(wire):
    ctap, dev, soft, store = wire
    enroll(ctap, store)
    approve(ctap, bind(EVENT), store)
    soft.counter_override = 10
    with pytest.raises(FidoError):
        approve(ctap, bind(EVENT), store)


def test_event_reaches_the_device_call(wire):
    import threading

    ctap, dev, soft, store = wire
    enroll(ctap, store)
    approve(ctap, bind(EVENT), store)
    # getInfo (no event), makeCredential and getAssertion each carry a cancel event
    assert isinstance(dev.events[-1], threading.Event) and isinstance(dev.events[-2], threading.Event)
