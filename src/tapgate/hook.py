"""PreToolUse hook I/O with a fail-closed wrapper.

Contract: at most one decision JSON line on the real stdout, exit 0.

Outcomes:
  allow        a verified tap; only this skips Claude Code's own permission prompt
  deny         block the call
  passthrough  tapgate has no opinion: exit 0, no output, normal permission flow

Anything unexpected (bad input, internal exception, self-timeout) is a deny.
If even the deny cannot be written, exit 2, which Claude Code also treats as a
block. Real runs go through cli(), which leaves via os._exit so a failed
interpreter-shutdown flush cannot change the exit code.

While evaluating, fd 1 points at stderr, so stray prints or native-library
output cannot corrupt the decision line, which goes to a saved copy of fd 1.
"""

from __future__ import annotations

import json
import os
import signal
import sys
from dataclasses import dataclass
from typing import Any, Callable

# Claude Code's configured timeout is 60s; we give up a bit earlier so that
# we deny ourselves instead of relying on the harness timeout behavior.
SELF_TIMEOUT_SECONDS = 55
MAX_INPUT_BYTES = 1024 * 1024

REQUIRED_STR_FIELDS = ("session_id", "cwd", "tool_name", "tool_use_id")
OUTCOMES = ("allow", "deny", "passthrough")


class HookInputError(ValueError):
    """The hook input was not a well-formed PreToolUse event."""


class HookTimeout(Exception):
    """The hook ran out of time."""


class HookTerminated(Exception):
    """The hook was told to stop (SIGTERM/SIGHUP). Default handling exits 143/129,
    which Claude Code treats as a non-blocking error, so we turn it into a deny."""


@dataclass(frozen=True)
class Decision:
    outcome: str
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, str) or self.outcome not in OUTCOMES:
            raise TypeError(f"invalid outcome: {self.outcome!r}")
        if not isinstance(self.reason, str):
            raise TypeError("reason must be a str")

    @property
    def is_allow(self) -> bool:
        return self.outcome == "allow"

    def to_json(self) -> str | None:
        """The decision line, or None for passthrough (print nothing)."""
        if self.outcome == "passthrough":
            return None
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": self.outcome,
                    "permissionDecisionReason": self.reason,
                }
            }
        )


def deny(reason: str) -> Decision:
    return Decision("deny", reason)


def allow(reason: str) -> Decision:
    """Only for a verified tap."""
    return Decision("allow", reason)


def passthrough(reason: str = "") -> Decision:
    return Decision("passthrough", reason)


def parse_event(raw: str) -> dict[str, Any]:
    """Parse and validate the hook's stdin. Raises HookInputError."""
    try:
        event = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise HookInputError("stdin is not valid JSON") from exc
    if not isinstance(event, dict):
        raise HookInputError("stdin JSON is not an object")
    if event.get("hook_event_name") != "PreToolUse":
        raise HookInputError("hook_event_name is not PreToolUse")
    for key in REQUIRED_STR_FIELDS:
        if not isinstance(event.get(key), str) or not event[key]:
            raise HookInputError(f"missing or invalid field: {key}")
    if not isinstance(event.get("tool_input"), dict):
        raise HookInputError("missing or invalid field: tool_input")
    return event


def default_evaluate(event: dict[str, Any]) -> Decision:
    """Placeholder policy until the real one lands: deny everything."""
    return deny("tapgate: no policy configured")


def decide(
    raw: str,
    evaluate: Callable[[dict[str, Any]], Decision] = default_evaluate,
) -> Decision:
    """Turn raw stdin into a Decision. Never raises; every failure is a deny."""
    try:
        event = parse_event(raw)
        decision = evaluate(event)
        if not isinstance(decision, Decision):
            raise TypeError("evaluate returned a non-Decision")
        return decision
    except HookInputError as exc:
        return deny(f"tapgate: bad hook input ({exc})")
    except HookTimeout:
        return deny("tapgate: timed out")
    except HookTerminated:
        return deny("tapgate: terminated by signal")
    except BaseException as exc:  # noqa: BLE001 - fail closed on everything
        return deny(f"tapgate: internal error ({type(exc).__name__})")


def read_capped(stream: Any, limit: int = MAX_INPUT_BYTES) -> str | None:
    """Read at most limit bytes; None if the input is larger than limit."""
    data = stream.read(limit + 1)
    if isinstance(data, bytes):
        if len(data) > limit:
            return None
        return data.decode("utf-8")  # UnicodeDecodeError -> caller denies
    if len(data) > limit:  # text stream: chars <= bytes, so this is lenient
        return None
    return data


def _read_and_decide(stdin: Any, evaluate: Callable[[dict[str, Any]], Decision]) -> Decision:
    try:
        raw = read_capped(stdin)
    except HookTimeout:
        return deny("tapgate: timed out")
    except HookTerminated:
        return deny("tapgate: terminated by signal")
    except BaseException as exc:  # noqa: BLE001
        return deny(f"tapgate: could not read input ({type(exc).__name__})")
    if raw is None:
        return deny("tapgate: input too large")
    return decide(raw, evaluate)


def _on_alarm(signum: int, frame: Any) -> None:
    raise HookTimeout()


def _on_term(signum: int, frame: Any) -> None:
    raise HookTerminated()


def _install_handlers(timeout: int) -> None:
    try:
        signal.signal(signal.SIGTERM, _on_term)
        signal.signal(signal.SIGHUP, _on_term)
        signal.signal(signal.SIGALRM, _on_alarm)
        signal.alarm(timeout)
    except (ValueError, AttributeError, OSError):
        pass  # not the main thread / no such signal; the harness timeout remains


def main(
    stdin: Any = None,
    stdout: Any = None,
    evaluate: Callable[[dict[str, Any]], Decision] = default_evaluate,
    timeout: int = SELF_TIMEOUT_SECONDS,
) -> int:
    """Hook entry point. Returns the exit code: 0, or 2 as a last resort.

    With stdout=None (the real run), fd 1 is redirected to stderr for the
    duration and the decision is written to a saved copy of the original fd 1.
    """
    owned = None
    try:
        if stdin is None:
            stdin = sys.stdin.buffer
        _install_handlers(timeout)
        if stdout is None:
            try:
                os.fstat(2)
            except OSError:
                return 2  # fd 2 closed: dup(1) would land on it and break isolation
            saved = os.dup(1)
            os.dup2(2, 1)
            stdout = owned = os.fdopen(saved, "w")
        try:
            decision = _read_and_decide(stdin, evaluate)
        finally:
            try:
                signal.alarm(0)
            except (ValueError, AttributeError, OSError):
                pass
        line = decision.to_json()
        if line is not None:
            stdout.write(line + "\n")
            stdout.flush()
        return 0
    except BaseException as exc:  # noqa: BLE001 - last resort
        try:
            sys.stderr.write(f"tapgate: fatal ({type(exc).__name__}); blocking\n")
            sys.stderr.flush()
        except BaseException:  # noqa: BLE001
            pass
        return 2
    finally:
        if owned is not None:
            try:
                owned.close()
            except BaseException:  # noqa: BLE001 - already failing closed
                pass


def policy_evaluate(event: dict[str, Any]) -> Decision:
    """Import the policy lazily so a failed import is a deny inside decide()."""
    from tapgate import gate, policy

    return policy.evaluate(event, gate=gate.make_gate())


def cli() -> None:
    # Isolated mode (python -I) keeps the current directory, which is the agent's
    # project, off sys.path and ignores PYTHON* environment variables. Without it an
    # agent could shadow `tapgate` or `fido2` with a file in its own working directory.
    if not sys.flags.isolated:
        try:
            sys.stderr.write("tapgate: refusing to run as a hook without python -I (isolated mode); blocking\n")
            sys.stderr.flush()
        except BaseException:  # noqa: BLE001
            pass
        os._exit(2)
    code = main(evaluate=policy_evaluate)
    try:
        sys.stdout.flush()  # fd 1 is stderr by now; keeps stray prints as diagnostics
        sys.stderr.flush()
    except BaseException:  # noqa: BLE001
        pass
    os._exit(code)  # skip interpreter shutdown flushes that could change the code
