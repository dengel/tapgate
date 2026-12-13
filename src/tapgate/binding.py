"""Action binding: the FIDO challenge is a hash of exactly what is being approved.

challenge = SHA-256 of the canonical JSON of
    {v, tool_name, tool_input, tool_use_id, session_id, cwd, nonce, timestamp}

Canonical JSON: sorted keys, no whitespace, ASCII-only escapes, no NaN/Infinity.
`v` is a version/domain tag, so a signature made for this format cannot be
reinterpreted under another one. A signature cannot be reused for a different
tool call (tool_use_id), session, directory, or moment, and the fresh random nonce stops replay.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any

VERSION = "tapgate-action-v1"
NONCE_BYTES = 32
_NONCE_RE = re.compile(r"[0-9a-f]{%d}" % (NONCE_BYTES * 2))
MAX_DEPTH = 100


class BindingError(ValueError):
    """The action cannot be bound (bad or unserializable field)."""


def new_nonce() -> str:
    return os.urandom(NONCE_BYTES).hex()


def _check_types(obj: Any, depth: int = 0) -> None:
    """Strict walk: exact dict (str keys), list, str, int, float, bool, None only."""
    if depth > MAX_DEPTH:
        raise BindingError("action is nested too deeply (or cyclic)")
    t = type(obj)
    if t in (str, int, float, bool) or obj is None:
        return
    if t is list:
        for item in obj:
            _check_types(item, depth + 1)
    elif t is dict:
        for key, value in obj.items():
            if type(key) is not str:
                raise BindingError("action has a non-string key")
            _check_types(value, depth + 1)
    else:
        raise BindingError(f"action has an unsupported type: {t.__name__}")


def canonical_json(obj: Any) -> bytes:
    _check_types(obj)
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as exc:
        raise BindingError(f"cannot canonicalize action ({type(exc).__name__})") from exc


@dataclass(frozen=True)
class Binding:
    """What was approved: canonical bytes and their SHA-256, computed once.

    Holds no reference to caller objects, so mutating the event afterwards
    cannot change what a signature over `challenge` means.
    """

    canonical: bytes
    challenge: bytes  # 32-byte SHA-256 digest; used as the FIDO clientDataHash

    def __post_init__(self) -> None:
        if type(self.canonical) is not bytes or type(self.challenge) is not bytes:
            raise BindingError("canonical and challenge must be bytes")
        if hashlib.sha256(self.canonical).digest() != self.challenge:
            raise BindingError("challenge does not match canonical bytes")

    @classmethod
    def from_fields(cls, fields: dict[str, Any]) -> "Binding":
        canonical = canonical_json(fields)
        return cls(canonical, hashlib.sha256(canonical).digest())

    @property
    def fields(self) -> dict[str, Any]:
        """A fresh copy, derived from the canonical bytes."""
        return json.loads(self.canonical)


def bind(
    event: dict[str, Any],
    nonce: str | None = None,
    timestamp: int | None = None,
) -> Binding:
    """Bind a PreToolUse event to a fresh nonce and timestamp. Raises BindingError."""
    nonce = new_nonce() if nonce is None else nonce
    timestamp = int(time.time()) if timestamp is None else timestamp
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise BindingError("nonce must be 32 bytes as lowercase hex")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise BindingError("timestamp must be a non-negative integer (unix seconds)")
    fields: dict[str, Any] = {"v": VERSION}
    for key in ("tool_name", "tool_use_id", "session_id", "cwd"):
        value = event.get(key)
        if not isinstance(value, str) or not value:
            raise BindingError(f"missing or invalid field: {key}")
        fields[key] = value
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        raise BindingError("missing or invalid field: tool_input")
    fields["tool_input"] = tool_input
    fields["nonce"] = nonce
    fields["timestamp"] = timestamp
    return Binding.from_fields(fields)
