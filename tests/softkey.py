"""A software CTAP2 authenticator for tests, with fault injection. Never touches hardware."""

import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.ctap2.base import AssertionResponse, AttestationResponse
from fido2.webauthn import AttestedCredentialData, AuthenticatorData

UP = AuthenticatorData.FLAG.UP
AT = AuthenticatorData.FLAG.AT
UV = AuthenticatorData.FLAG.UV
BE = AuthenticatorData.FLAG.BE
BS = AuthenticatorData.FLAG.BS


class SoftKey:
    def __init__(self, counter=0):
        self.counter = counter
        self.keys = {}  # credential id -> private key
        self.calls = []
        # fault injection
        self.flags = None  # override flags on assertions
        self.rp_id = None  # use this rpId for rpIdHash instead of the requested one
        self.counter_override = None
        self.sign_with = None  # private key to sign with instead of the credential's
        self.hash_override = None  # sign over this hash instead of the requested one
        self.returned_id = None  # credential id to report in the assertion
        self.omit_credential = False
        self.raise_exc = None
        self.block_until_cancelled = False  # wait on `event` like a key waiting for a tap
        self.cancelled = False
        self.seen_events = []
        self.junk_signature = False
        self.attest_flags = UP | AT
        self.attest_rp_id = None

    def _maybe_block(self, kw):
        event = kw.get("event")
        self.seen_events.append(event)
        if self.block_until_cancelled:
            if event is not None and event.wait(10):
                self.cancelled = True
                raise RuntimeError("cancelled by host")
            raise RuntimeError("never cancelled")

    def make_credential(self, client_data_hash, rp, user, key_params, *a, **kw):
        self.calls.append(("make", rp, user, key_params, kw))
        self._maybe_block(kw)
        if self.raise_exc:
            raise self.raise_exc
        priv = ec.generate_private_key(ec.SECP256R1())
        cid = os.urandom(32)
        self.keys[cid] = priv
        cose = ES256.from_cryptography_key(priv.public_key())
        rp_hash = hashlib.sha256((self.attest_rp_id or rp["id"]).encode()).digest()
        cred_data = AttestedCredentialData.create(b"\x00" * 16, cid, cose)
        ad = AuthenticatorData.create(rp_hash, self.attest_flags, self.counter, cred_data)
        return AttestationResponse.from_dict({1: "none", 2: ad, 3: {}})

    def get_assertion(self, rp_id, client_data_hash, allow_list=None, *a, **kw):
        self.calls.append(("get", rp_id, client_data_hash, allow_list, kw))
        self._maybe_block(kw)
        if self.raise_exc:
            raise self.raise_exc
        cid = allow_list[0]["id"]
        priv = self.keys[cid]
        self.counter = self.counter + 1 if self.counter_override is None else self.counter_override
        flags = UP if self.flags is None else self.flags
        rp_hash = hashlib.sha256((self.rp_id or rp_id).encode()).digest()
        ad = AuthenticatorData.create(rp_hash, flags, self.counter)
        signer = self.sign_with or priv
        signed_hash = self.hash_override or client_data_hash
        sig = signer.sign(bytes(ad) + signed_hash, ec.ECDSA(hashes.SHA256()))
        if self.junk_signature:
            sig = b"\x00" * len(sig)
        cred = {"type": "public-key", "id": self.returned_id or cid}
        d = {2: ad, 3: sig}
        if not self.omit_credential:
            d[1] = cred
        return AssertionResponse.from_dict(d)
