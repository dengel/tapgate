"""FIDO2 enrollment and approval, talking CTAP2 directly (no WebAuthn client).

enroll(): create a non-resident ES256 credential for rpId RP_ID and store its
          id and public key under ~/.config/tapgate/ (never in the repo).
approve(): getAssertion with clientDataHash = binding.challenge, then verify,
          against the in-memory Binding this process just issued:
            - the credential id (if returned) is the enrolled one
            - rpIdHash == SHA-256(RP_ID)
            - the user-presence flag is set
            - the signature verifies over authData || challenge
            - signCount is strictly greater than the last persisted value
          Only then is the new counter persisted and an Approval returned.

Anything else raises FidoError; the caller must turn that into a deny.
A (canonical, signature) pair read from disk is never an approval: the audit
log is for humans only.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol

from fido2 import cbor
from fido2.cose import ES256, CoseKey
from fido2.webauthn import AuthenticatorData

from tapgate.binding import Binding
from tapgate.hook import HookTerminated, HookTimeout

RP_ID = "tapgate.local"
RP_ID_HASH = hashlib.sha256(RP_ID.encode()).digest()
UP = AuthenticatorData.FLAG.UP
AT = AuthenticatorData.FLAG.AT
BACKUP_FLAGS = AuthenticatorData.FLAG.BE | AuthenticatorData.FLAG.BS
MAX_COUNTER = 2**32 - 1
CANCEL_GRACE_SECONDS = 2.0


class FidoError(Exception):
    """Enrollment or approval failed. Always a deny."""


class Authenticator(Protocol):
    """The two CTAP2 calls we use; fido2.ctap2.Ctap2 satisfies this."""

    def make_credential(self, *args: Any, **kwargs: Any) -> Any: ...

    def get_assertion(self, *args: Any, **kwargs: Any) -> Any: ...


@dataclass(frozen=True)
class Credential:
    credential_id: bytes
    public_key: ES256


@dataclass(frozen=True)
class Approval:
    counter: int
    credential_id: str  # hex
    challenge: str  # hex
    auth_data: str  # hex, exactly what the key signed (with the challenge appended)
    signature: str  # hex


# ---------------------------------------------------------------- storage

# scheme://userinfo@host -> scheme://***@host. Userinfo is everything up to the last
# '@' before the first '/', so passwords containing '@' are covered too.
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)[^/\s@]*(?:@[^/\s@]*)*@")


def redact_urls(text: str) -> str:
    return _URL_USERINFO.sub(r"\1***@", text)


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_urls(value)
    if isinstance(value, list):
        return [_redact_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact_value(v) for k, v in value.items()}
    return value


def default_root() -> Path:
    env = os.environ.get("TAPGATE_HOME")
    return Path(env) if env else Path.home() / ".config" / "tapgate"


class Store:
    """Credential, last signCount and audit log. Directory 0700, files 0600."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root) if root is not None else default_root()

    @property
    def credential_path(self) -> Path:
        return self.root / "credential.json"

    @property
    def state_path(self) -> Path:
        return self.root / "state.json"

    @property
    def log_path(self) -> Path:
        return self.root / "approvals.log"

    def _ensure_dir(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)

    @contextlib.contextmanager
    def _flock(self, name: str) -> Iterator[None]:
        try:
            self._ensure_dir()
            fd = os.open(self.root / name, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise FidoError(f"cannot open store ({type(exc).__name__})") from exc
        try:
            # Blocks until free. A SIGALRM/SIGTERM handler that raises (HookTimeout,
            # HookTerminated) interrupts the wait, which the hook turns into a deny.
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)  # releases the lock

    def lock(self) -> contextlib.AbstractContextManager[None]:
        """Exclusive lock so two hooks cannot race on the counter or the key."""
        return self._flock("lock")

    def approval_lock(self) -> contextlib.AbstractContextManager[None]:
        """Held across the dialog AND the tap: one approval in flight at a time."""
        return self._flock("approval.lock")

    def _write(self, path: Path, data: dict[str, Any], exclusive: bool = False) -> None:
        self._ensure_dir()
        tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
                f.flush()
                os.fsync(f.fileno())
            if exclusive:
                os.link(tmp, path)  # fails if it exists: never overwrite silently
                os.unlink(tmp)
            else:
                os.replace(tmp, path)
        except FileExistsError as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise FidoError(f"{path.name} already exists") from exc
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise FidoError(f"cannot write {path.name} ({type(exc).__name__})") from exc

    def _read(self, path: Path) -> dict[str, Any]:
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError) as exc:
            raise FidoError(f"cannot read {path.name} ({type(exc).__name__})") from exc
        if not isinstance(data, dict):
            raise FidoError(f"{path.name} is malformed")
        return data

    def save_credential(self, cred: Credential, overwrite: bool = False) -> None:
        self._write(
            self.credential_path,
            {
                "rp_id": RP_ID,
                "credential_id": cred.credential_id.hex(),
                "public_key": cbor.encode(dict(cred.public_key)).hex(),
            },
            exclusive=not overwrite,
        )

    def load_credential(self) -> Credential:
        data = self._read(self.credential_path)
        try:
            if data["rp_id"] != RP_ID:
                raise FidoError("stored credential is for a different rpId")
            cid = bytes.fromhex(data["credential_id"])
            key = CoseKey.parse(cbor.decode(bytes.fromhex(data["public_key"])))
        except (FidoError, HookTimeout, HookTerminated):
            raise
        except Exception as exc:  # noqa: BLE001
            raise FidoError(f"stored credential is malformed ({type(exc).__name__})") from exc
        if not cid or type(key) is not ES256:
            raise FidoError("stored credential is not a usable ES256 credential")
        return Credential(cid, key)

    def save_counter(self, counter: int) -> None:
        self._write(self.state_path, {"sign_count": counter})

    def read_state_text(self) -> str | None:
        try:
            return self.state_path.read_text()
        except OSError:
            return None

    def restore_state_text(self, text: str | None) -> None:
        """Best-effort rollback of state.json after a failed enrollment."""
        with contextlib.suppress(OSError):
            if text is None:
                self.state_path.unlink(missing_ok=True)
            else:
                self.state_path.write_text(text)

    def load_counter(self) -> int:
        n = self._read(self.state_path).get("sign_count")
        if type(n) is not int or not 0 <= n <= MAX_COUNTER:
            raise FidoError("stored signCount is invalid")
        return n

    def audit(self, binding: Binding, approval: Approval) -> None:
        """Best-effort audit trail. Never used to approve anything.

        Every line carries auth_data and signature, so a checker can re-verify it
        against the enrolled public key: signature over auth_data || challenge.
        If nothing had to be redacted, the exact signed bytes ("canonical") are
        included too, so the action itself is verifiable (sha256(canonical) ==
        challenge). If something was redacted, canonical is omitted: the entry
        proves the key signed that challenge at that counter, not which action it was.

        An ordinary failure to write is ignored. HookTimeout and HookTerminated are
        not: they propagate, so the hook denies even though the tap was verified.
        The counter was already saved and stays advanced.
        """
        try:
            self._ensure_dir()
            fields = binding.fields
            shown = _redact_value(fields)
            redacted = shown != fields
            entry: dict[str, Any] = {
                "time": int(time.time()),
                "counter": approval.counter,
                "challenge": approval.challenge,
                "auth_data": approval.auth_data,
                "signature": approval.signature,
                "redacted": redacted,
                "action": shown,
            }
            if not redacted:
                entry["canonical"] = binding.canonical.decode("ascii")
            line = json.dumps(entry)
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(line + "\n")
        except (HookTimeout, HookTerminated):
            raise
        except Exception:  # noqa: BLE001 - the log never decides anything
            pass


# ---------------------------------------------------------------- device

def open_authenticator() -> Authenticator:
    """The single connected CTAP2 HID device. Used only by the real CLI/hook."""
    try:
        from fido2.ctap2 import Ctap2
        from fido2.hid import CtapHidDevice

        devices = list(CtapHidDevice.list_devices())
        if len(devices) != 1:
            raise FidoError(f"expected exactly one security key, found {len(devices)}")
        return Ctap2(devices[0])
    except FidoError:
        raise
    except (HookTimeout, HookTerminated):
        raise
    except Exception as exc:  # noqa: BLE001
        raise FidoError(f"cannot open security key ({type(exc).__name__})") from exc


# ---------------------------------------------------------------- cancellation

def _run_cancellable(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a blocking authenticator call so a timeout/SIGTERM can cancel it.

    The call runs in a worker thread with an Event. If the main thread is
    interrupted (HookTimeout, HookTerminated, anything else), the Event is set so
    fido2 sends CTAPHID_CANCEL and the key stops blinking, then the exception is
    re-raised. Without this, unwinding the main thread would abandon the request.
    """
    event = threading.Event()
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["result"] = fn(*args, event=event, **kwargs)
        except BaseException as exc:  # noqa: BLE001 - handed back to the caller
            box["error"] = exc

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    try:
        while worker.is_alive():
            worker.join(0.1)  # short joins so signal handlers run promptly
    except BaseException:
        event.set()
        worker.join(CANCEL_GRACE_SECONDS)
        raise
    if "error" in box:
        raise box["error"]
    return box["result"]


# ---------------------------------------------------------------- enroll

def enroll(auth: Authenticator, store: Store, overwrite: bool = False) -> Credential:
    """Create a non-resident ES256 credential (tap required) and store it."""
    with store.lock():
        if not overwrite and store.credential_path.exists():
            raise FidoError("a credential is already enrolled")
        try:
            resp = _run_cancellable(
                auth.make_credential,
                os.urandom(32),
                {"id": RP_ID, "name": "tapgate"},
                {"id": os.urandom(16), "name": "tapgate", "displayName": "tapgate"},
                [{"type": "public-key", "alg": ES256.ALGORITHM}],
                options={"rk": False},
            )
            ad = resp.auth_data
            cd = ad.credential_data
        except (HookTimeout, HookTerminated):
            raise
        except Exception as exc:  # noqa: BLE001
            raise FidoError(f"enrollment failed ({type(exc).__name__})") from exc
        if ad.rp_id_hash != RP_ID_HASH:
            raise FidoError("enrollment rpIdHash mismatch")
        if not (ad.flags & UP) or not (ad.flags & AT) or cd is None:
            raise FidoError("enrollment response lacks user presence or credential data")
        if ad.flags & BACKUP_FLAGS:
            raise FidoError("credential is backup-eligible or backed up (not device-bound)")
        if type(cd.public_key) is not ES256 or not cd.credential_id:
            raise FidoError("enrolled credential is not ES256")
        cred = Credential(bytes(cd.credential_id), cd.public_key)
        # Attestation is not verified: tapgate trusts whatever key the user taps.
        counter = _valid_counter(ad.counter)
        # State first, credential last: the credential file is what makes us
        # "enrolled", so a failure in between never pairs a credential with a
        # stale or missing counter. On failure, put the previous state back.
        previous = store.read_state_text()
        store.save_counter(counter)
        try:
            store.save_credential(cred, overwrite=overwrite)
        except BaseException:
            store.restore_state_text(previous)
            raise
        return cred


def _valid_counter(n: Any) -> int:
    if type(n) is not int or not 0 <= n <= MAX_COUNTER:
        raise FidoError("invalid signCount")
    return n


# ---------------------------------------------------------------- approve

def approve(auth: Authenticator, binding: Binding, store: Store) -> Approval:
    """Ask for a tap over `binding` and verify the result. Raises FidoError."""
    with store.lock():
        cred = store.load_credential()
        last = store.load_counter()
        try:
            resp = _run_cancellable(
                auth.get_assertion,
                RP_ID,
                binding.challenge,
                allow_list=[{"type": "public-key", "id": cred.credential_id}],
            )
            ad = resp.auth_data
            signature = resp.signature
            returned = resp.credential
            flags, rp_hash, counter = ad.flags, ad.rp_id_hash, ad.counter
            signed = bytes(ad) + binding.challenge
        except (HookTimeout, HookTerminated):
            raise
        except Exception as exc:  # noqa: BLE001
            raise FidoError(f"approval failed ({type(exc).__name__})") from exc

        if rp_hash != RP_ID_HASH:
            raise FidoError("rpIdHash mismatch")
        if not (flags & UP):
            raise FidoError("user presence flag not set")
        if returned is not None:
            rid = returned.get("id") if hasattr(returned, "get") else None
            if rid != cred.credential_id:
                raise FidoError("assertion is for a different credential")
        try:
            cred.public_key.verify(signed, signature)
        except (HookTimeout, HookTerminated):
            raise
        except Exception as exc:  # noqa: BLE001
            raise FidoError(f"bad signature ({type(exc).__name__})") from exc
        counter = _valid_counter(counter)
        if counter <= last:
            raise FidoError("signCount did not increase (replay or cloned key)")
        store.save_counter(counter)  # persist before anything is allowed
        approval = Approval(
            counter, cred.credential_id.hex(), binding.challenge.hex(), signed[: -len(binding.challenge)].hex(), bytes(signature).hex()
        )
    store.audit(binding, approval)
    return approval
