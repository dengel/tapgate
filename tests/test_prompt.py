import subprocess
import unicodedata

import pytest

from tapgate import prompt
from tapgate.binding import bind
from tapgate.prompt import PromptError, build_message, escape_text

EVENT = {
    "tool_name": "Bash",
    "tool_input": {"command": "git push origin main"},
    "tool_use_id": "toolu_01",
    "session_id": "s",
    "cwd": "/home/u/proj",
}


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("git push", "git push"),
        ("a\x1b[2Jb", "a\\x1b[2Jb"),  # ESC
        ("a\x00b", "a\\x00b"),
        ("a\x7fb", "a\\x7fb"),  # DEL
        ("a\x85b", "a\\x85b"),  # C1 NEL
        ("line1\nline2", "line1\\nline2"),
        ("a\rb", "a\\rb"),
        ("a\tb", "a\\tb"),
        ("a\\nb", "a\\\\nb"),  # a literal backslash-n is not confusable with a newline
        ("x\u202ey", "x\\u202ey"),  # RLO
        ("x\u202dy", "x\\u202dy"),  # LRO
        ("x\u202ay\u202b\u202c", "x\\u202ay\\u202b\\u202c"),
        ("x\u2066y\u2067\u2068\u2069", "x\\u2066y\\u2067\\u2068\\u2069"),  # isolates
        ("x\u200ey\u200f", "x\\u200ey\\u200f"),  # LRM/RLM
        ("x\u200by", "x\\u200by"),  # zero-width space
        ("x\u200dy", "x\\u200dy"),  # ZWJ
        ("\ufeffx", "\\ufeffx"),  # BOM
        ("x\u00a0y", "x\\xa0y"),  # no-break space
        ("x\u2028y\u2029", "x\\u2028y\\u2029"),
        ("x\u00ady", "x\\xady"),  # soft hyphen
        ("x\U000e0067y", "x\\U000e0067y"),  # tag character
        ("x\ud800y", "x\\ud800y"),  # lone surrogate
        ("x\ue000y", "x\\ue000y"),  # private use
        ("café", "café"),  # normal accents stay readable
        ("\U0001f600", "\U0001f600"),
    ],
)
def test_escape_text(raw, expected):
    assert escape_text(raw) == expected


def test_escaped_output_has_no_hidden_characters():
    nasty = "".join(chr(c) for c in list(range(0x20)) + [0x7F] + list(range(0x80, 0xA0))
                    + list(range(0x2000, 0x2070)) + [0xFEFF, 0xE0001, 0xE0020])
    out = escape_text(nasty)
    for ch in out:
        assert ch == " " or ch.isprintable(), hex(ord(ch))
        assert unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp")


def test_spoofed_command_is_visibly_different():
    spoof = "echo ok\u202e hsup tig"  # RLO makes the tail render reversed
    assert "\\u202e" in escape_text(spoof)


def test_message_shows_the_whole_command_when_it_fits():
    cmd = "git push origin main " + "x" * 1000 + " --force-with-lease"
    ev = {**EVENT, "tool_input": {"command": cmd}}
    title, body = build_message(ev, bind(ev))
    assert cmd in body  # nothing cut
    assert body.endswith("--force-with-lease")


def test_message_too_long_to_show_is_an_error_not_a_truncation():
    ev = {**EVENT, "tool_input": {"command": "git push " + "x" * 5000}}
    with pytest.raises(PromptError, match="too long"):
        build_message(ev, bind(ev))
    # escaping can make text longer: that counts against the limit too
    ev = {**EVENT, "tool_input": {"command": "\u202e" * 400}}
    with pytest.raises(PromptError):
        build_message(ev, bind(ev))


def test_message_contents_and_escaping():
    cmd = "git push\nrm -rf ~ \u202e"
    ev = {**EVENT, "tool_input": {"command": cmd}, "cwd": "/p\u202e/q", "session_id": "abcdef0123456789"}
    b = bind(ev)
    title, body = build_message(ev, b)
    lines = body.split("\n")
    assert lines[0] == "Tool: Bash"
    assert lines[1].startswith("Directory: /p") and "\\u202e" in lines[1]
    assert lines[2] == f"Session: abcdef01   Fingerprint: {b.challenge.hex()[:8]}"
    assert any(l.startswith("WARNING") for l in lines)  # U+202E is non-ASCII
    assert lines[-2:] == ["Command:", "git push\\nrm -rf ~ \\u202e"]  # one display line, escaped
    assert "approve" in title


def test_plain_ascii_command_has_no_warning():
    _, body = build_message(EVENT, bind(EVENT))
    assert "WARNING" not in body and body.endswith("git push origin main")


def test_non_bash_tool_shows_its_input_escaped():
    ev = {**EVENT, "tool_name": "Write", "tool_input": {"file_path": "/etc/x", "content": "a\x1b"}}
    _, body = build_message(ev, bind(ev))
    assert "/etc/x" in body and "\x1b" not in body and "u001b" in body


class Run:
    def __init__(self, rc=0, out=b"", err=b"", exc=None):
        self.rc, self.out, self.err, self.exc, self.calls = rc, out, err, exc, []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        if self.exc:
            raise self.exc
        return subprocess.CompletedProcess(cmd, self.rc, self.out, self.err)


OK = b"button returned:Tap key to approve, gave up:false\n"


def test_confirm_passes_text_as_argv_not_script(monkeypatch):
    run = Run(out=OK)
    monkeypatch.setattr(prompt.subprocess, "run", run)
    body = 'say "hi" & do shell script "touch /tmp/pwned" -- `x` $(y) \\'
    assert prompt.confirm_osascript("T", body, 20) is True
    (cmd, kw), = run.calls
    assert cmd[0] == "/usr/bin/osascript"
    script = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-e"]
    assert not any("pwned" in p or "touch" in p for p in script)  # script is fixed text
    assert cmd[-3:] == [body, "T", "20"]
    joined = "\n".join(script)
    assert 'default button "Deny"' in joined and 'cancel button "Deny"' in joined
    assert 'buttons {"Deny", "Tap key to approve"}' in joined and "giving up after" in joined
    assert kw["timeout"] == 25 and kw["check"] is False and not kw.get("shell")


@pytest.mark.parametrize(
    "run,expected",
    [
        (Run(out=OK), True),
        (Run(out=b"button returned:Tap key to approve, gave up:true\n"), False),  # timed out
        (Run(out=b"button returned:Deny, gave up:false\n"), False),
        (Run(out=b""), False),
        (Run(out=b"button returned:Tap key to approve, gave up:false, extra"), False),
        (Run(out=b"junk\nbutton returned:Tap key to approve, gave up:false"), False),
        (Run(rc=1, err=b"execution error: User canceled. (-128)"), False),  # Deny / Escape
    ],
)
def test_confirm_only_approves_on_the_exact_answer(monkeypatch, run, expected):
    monkeypatch.setattr(prompt.subprocess, "run", run)
    assert prompt.confirm_osascript("T", "b") is expected


@pytest.mark.parametrize(
    "run",
    [Run(rc=1, err=b"some other error"), Run(rc=255), Run(rc=2, err=b"(-128)"),
     Run(exc=FileNotFoundError()), Run(exc=subprocess.TimeoutExpired("x", 10)), Run(exc=PermissionError()),
     Run(rc=1, err=b"execution error: no window server (-1713)")],
)
def test_confirm_infrastructure_failure_raises_prompt_error(monkeypatch, run):
    monkeypatch.setattr(prompt.subprocess, "run", run)
    with pytest.raises(PromptError):
        prompt.confirm_osascript("T", "body")


def test_osascript_path_is_absolute():
    # every test above patches subprocess.run; nothing here shows a real dialog
    assert prompt.OSASCRIPT == "/usr/bin/osascript"
