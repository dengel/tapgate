"""Human-facing prompt: a macOS dialog showing exactly what is about to be approved.

A user-presence-only tap is blind: the key signs a hash and shows nothing. This
dialog is the only link between what the human reads and what is signed, so it
shows the FULL command with control, format and bidi characters escaped, and it
comes BEFORE any call to the key. Only the button "Tap key to approve" leads to
the key; "Deny" (the default, so Enter denies), closing the dialog, a timeout,
or any error means deny with no key call.

If the text cannot be shown in full, the answer is deny, never a truncated view.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any, Callable

from tapgate.binding import Binding

OSASCRIPT = "/usr/bin/osascript"
TITLE = "tapgate: approve this action?"
APPROVE_BUTTON = "Tap key to approve"
DENY_BUTTON = "Deny"
DIALOG_SECONDS = 25  # leaves the rest of the 55s budget for the tap itself
MAX_BODY_CHARS = 1500  # beyond this a dialog may clip or overflow: deny instead
_EXPECTED_OK = f"button returned:{APPROVE_BUTTON}, gave up:false"

# All data travels as argv items, never inside the script source, so quotes or
# AppleScript syntax in a command cannot alter the script. Deny is both the
# default and the cancel button.
_SCRIPT = (
    "on run argv",
    "set theMsg to item 1 of argv",
    "set theTitle to item 2 of argv",
    "set theSecs to (item 3 of argv) as integer",
    f'display dialog theMsg with title theTitle buttons {{"{DENY_BUTTON}", "{APPROVE_BUTTON}"}} '
    f'default button "{DENY_BUTTON}" cancel button "{DENY_BUTTON}" with icon caution '
    "giving up after theSecs",
    "end run",
)

Confirm = Callable[[str, str, int], bool]  # (title, body, seconds) -> approved


class PromptError(Exception):
    """The dialog could not be shown (or shown in full). The caller must deny."""


def escape_text(text: str) -> str:
    """Make text safe to display: every non-printable or ambiguous char is escaped.

    Backslash is escaped too, so an escape sequence in the output always means a
    real hidden character, never literal text that merely looks like one.
    Escaped: C0/C1 controls (incl. ESC, NUL, DEL, CR, LF), bidi controls (U+202A-E,
    U+2066-9, U+200E/F), zero-width and other format characters, line/paragraph
    separators, non-ASCII spaces, surrogates, private-use and unassigned code points.
    """
    out: list[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == " " or ch.isprintable():
            out.append(ch)
        else:
            o = ord(ch)
            if o < 0x100:
                out.append(f"\\x{o:02x}")
            elif o < 0x10000:
                out.append(f"\\u{o:04x}")
            else:
                out.append(f"\\U{o:08x}")
    return "".join(out)


def describe_action(event: dict[str, Any]) -> str:
    """The thing being approved, as text: the command for Bash, else the tool input."""
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if event.get("tool_name") == "Bash" and isinstance(command, str):
        return command
    return json.dumps(tool_input, sort_keys=True, ensure_ascii=False)


def build_message(event: dict[str, Any], binding: Binding) -> tuple[str, str]:
    """(title, body). The body shows the whole action, escaped; nothing is cut.

    Raises PromptError if it is too long to display in full.
    """
    action = describe_action(event)
    lines = [
        f"Tool: {escape_text(str(event.get('tool_name', '')))}",
        f"Directory: {escape_text(str(event.get('cwd', '')))}",
        f"Session: {escape_text(str(event.get('session_id', ''))[:8])}   Fingerprint: {binding.challenge.hex()[:8]}",
    ]
    if any(ord(c) > 127 for c in action):
        lines.append("WARNING: the command contains non-ASCII characters")
    lines += ["", "Command:", escape_text(action)]
    body = "\n".join(lines)
    if len(body) > MAX_BODY_CHARS:
        raise PromptError(f"too long to display in full ({len(body)} > {MAX_BODY_CHARS} chars)")
    return TITLE, body


def confirm_osascript(title: str, body: str, seconds: int = DIALOG_SECONDS) -> bool:
    """Show the dialog. True only if the user clicked "Tap key to approve".

    False if they clicked Deny, closed it, or it timed out. Raises PromptError if
    the dialog could not be shown at all (no osascript, no GUI session, ...).
    """
    cmd = [OSASCRIPT]
    for line in _SCRIPT:
        cmd += ["-e", line]
    cmd += [body, title, str(int(seconds))]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=seconds + 5, check=False, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PromptError(f"dialog failed ({type(exc).__name__})") from exc
    if proc.returncode == 0:
        # Anything but the exact expected answer (e.g. gave up:true) is a no.
        return proc.stdout.decode("utf-8", "replace").strip() == _EXPECTED_OK
    if proc.returncode == 1 and b"(-128)" in proc.stderr:
        return False  # user pressed Deny / Escape / closed the dialog
    raise PromptError(f"dialog failed (osascript exit {proc.returncode})")
