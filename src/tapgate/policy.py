"""Policy: which tool calls need a tap.

Rule of thumb: over-gating is fine, under-gating is the bug. There is no
allowlist of ungated *commands*; a Bash command is gated if it might be a
`git push`, and everything else passes through to Claude Code's normal flow.
Errors in the policy are a deny, never a passthrough.

This is text matching, which is NOT sound against an adversarial same-user
agent. See "Known gaps" in the README.
"""

from __future__ import annotations

import os
import re
import shlex
from typing import Any, Callable

from tapgate import heredoc
from tapgate.hook import Decision, HookTerminated, HookTimeout, deny, passthrough

MAX_DEPTH = 6

_GIT = re.compile(r"\bgit\b")
_PUSH = re.compile(r"\bpush\b")
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh"}
# eval/source/decoders/shells: dangerous when combined with run-time construction.
_INDIRECT = re.compile(r"\b(eval|source|sh|bash|zsh|dash|ksh|ash|fish|base64|xxd|rev)\b")
# Runners and interpreters: if the text mentions git at all, assume the worst.
_RUNNER = re.compile(
    r"\b(xargs|rev|eval|source|python[\d.]*|node(js)?|ruby|perl|php|lua|osascript|"
    r"awk|gawk|deno|bun|pwsh|powershell|tclsh|irb|jshell)\b"
)
_DYNAMIC_CHARS = set("$`{}?*[")
_QUOTING = str.maketrans("", "", "'\"\\")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_RESERVED = {"if", "then", "else", "elif", "fi", "while", "until", "do", "done", "for",
             "case", "esac", "in", "select", "function", "!", "{", "}"}
_WRAPPERS = {
    "env", "command", "sudo", "doas", "nohup", "time", "exec", "builtin", "nice", "ionice",
    "timeout", "stdbuf", "setsid", "xargs", "caffeinate", "watch", "find", "parallel",
    "script", "unbuffer", "chrt", "taskset", "strace", "ltrace", "runuser", "su", "nsenter",
    "flock", "arch", "prlimit", "systemd-run", "xvfb-run", "eval", "source", ".",
}
_SEP_CHARS = set("();|&")

# Git subcommands that cannot transmit to a remote. Everything else is gated:
# push, send-pack, aliases, external git-foo, submodule, ...
_GIT_ALLOWED = {
    "status", "log", "diff", "show", "add", "commit", "branch", "checkout", "switch",
    "restore", "reset", "stash", "fetch", "pull", "merge", "rebase", "cherry-pick",
    "revert", "tag", "init", "clone", "rev-parse", "ls-files", "grep", "blame",
    "worktree", "config", "describe", "shortlog", "reflog", "notes", "mv", "rm",
    "clean", "bisect",
}
_GIT_FLAGS = {"--no-pager", "-P", "-p", "--paginate", "--bare", "--no-replace-objects",
              "--no-optional-locks", "--literal-pathspecs", "--glob-pathspecs",
              "--noglob-pathspecs", "--icase-pathspecs"}
_GIT_ARG_FLAGS = {"-C", "--git-dir", "--work-tree", "--namespace"}
_GIT_ARG_PREFIXES = ("--git-dir=", "--work-tree=", "--namespace=")
_GIT_NETWORK = {"fetch", "pull", "clone", "ls-remote"}
# Options of network subcommands that run a command or inject config.
_GIT_EXEC_OPTS = ("--upload-pack", "--receive-pack", "--exec", "--config", "-u", "-c")
_GIT_STRATEGY_CMDS = {"merge", "pull", "rebase"}
_GIT_STRATEGIES = {"ort", "recursive", "resolve", "octopus", "ours", "subtree"}
_GIT_CONFIG_READ = {"--get", "--get-all", "--get-regexp", "--list", "-l"}
_GIT_CONFIG_WRITE = {"--add", "--unset", "--unset-all", "--replace-all", "--edit", "-e",
                     "--rename-section", "--remove-section", "--set", "--set-all",
                     "--comment", "--default"}
_GIT_ENV_ASSIGN = re.compile(r"\bGIT_[A-Z0-9_]*=")
# Commands that only print their arguments; a `git` word in their args is just text.
_READERS = {"echo", "printf", "cat", "grep", "rg", "head", "tail", "less", "wc", "ls",
            "which", "type", "whereis"}
# Creating a renamed/linked copy of the git binary: gate whenever git is mentioned
# anywhere (the path may sit in a $(which git) that tokenization split off).
_COPIERS = {"ln", "cp", "install", "mv", "rsync", "ditto"}
_BAD_CONFIG_PREFIXES = ("alias.", "remote.", "url.", "core.", "push.", "credential.",
                        "http.", "include", "protocol.", "transfer.", "ssh.")


def _has_marker(s: str) -> bool:
    return any(c in _DYNAMIC_CHARS for c in s)


def _newlines_to_separators(s: str) -> str:
    """Turn unquoted newlines into ' ; ' so shlex sees command boundaries."""
    out: list[str] = []
    quote = None
    esc = False
    for ch in s:
        if esc:
            out.append(ch)
            esc = False
        elif ch == "\\" and quote != "'":
            out.append(ch)
            esc = True
        elif quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            out.append(ch)
            quote = ch
        else:
            out.append(" ; " if ch == "\n" else ch)
    return "".join(out)


def _split_segments(text: str) -> list[list[str]]:
    """Tokenize into simple commands. Raises ValueError if shlex cannot parse."""
    lex = shlex.shlex(_newlines_to_separators(text), posix=True, punctuation_chars=True)
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    segments: list[list[str]] = [[]]
    for tok in lex:
        if tok and set(tok) <= _SEP_CHARS:
            segments.append([])
        else:
            segments[-1].append(tok)
    return [s for s in segments if s]


def _substitution_bodies(text: str) -> list[str]:
    """Bodies of $(...) (balanced) and `...`, for recursive analysis."""
    bodies = re.findall(r"`([^`]*)`", text)
    i = 0
    while True:
        i = text.find("$(", i)
        if i < 0:
            break
        depth, j = 1, i + 2
        while j < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[j], 0)
            j += 1
        bodies.append(text[i + 2 : j - (1 if depth == 0 else 0)])
        i += 2
    return bodies


def _bad_config(setting: str) -> bool:
    key = setting.split("=", 1)[0].strip().lower()
    return key.startswith(_BAD_CONFIG_PREFIXES)


def _git_gated(args: list[str]) -> bool:
    """args = tokens after `git`. True unless it is a known non-transmitting subcommand."""
    j = 0
    while j < len(args):
        a = args[j]
        if a in _GIT_FLAGS or a.startswith(_GIT_ARG_PREFIXES):
            j += 1
        elif a in _GIT_ARG_FLAGS:
            j += 2
        elif a == "-c":
            if j + 1 >= len(args) or _bad_config(args[j + 1]):
                return True
            j += 2
        elif a.startswith("-"):
            return True  # a global option we cannot parse
        else:
            break
    else:
        return False  # bare `git` / only global options: no subcommand to run
    sub, rest = args[j], args[j + 1 :]
    if sub not in _GIT_ALLOWED:
        return True
    if sub == "rebase" and any(x in ("-x", "--exec") or x.startswith(("--exec=", "-x")) for x in rest):
        return True  # rebase --exec runs arbitrary commands
    if sub in _GIT_NETWORK and any(x.startswith(_GIT_EXEC_OPTS) for x in rest):
        return True  # --upload-pack / -u / -c / --config run commands or inject config
    if sub in _GIT_STRATEGY_CMDS and _bad_strategy(rest):
        return True
    if sub == "config" and not _config_is_read(rest):
        return True  # all writes are gated
    if sub == "bisect" and "run" in rest:
        return True  # bisect run executes arbitrary commands
    if sub == "grep" and any(x == "-O" or x.startswith(("-O", "--open-files-in-pager")) for x in rest):
        return True  # runs a pager command
    return False


def _bad_strategy(rest: list[str]) -> bool:
    for j, x in enumerate(rest):
        if x in ("-s", "--strategy"):
            val = rest[j + 1] if j + 1 < len(rest) else ""
        elif x.startswith("--strategy="):
            val = x.split("=", 1)[1]
        elif x.startswith("-s") and not x.startswith("--"):
            val = x[2:]
        else:
            continue
        if val not in _GIT_STRATEGIES:
            return True
    return False


def _config_is_read(rest: list[str]) -> bool:
    return any(x in _GIT_CONFIG_READ for x in rest) and not any(x in _GIT_CONFIG_WRITE for x in rest)


def _segment_gated(t: list[str], depth: int, git_mentioned: bool) -> bool:
    i = 0
    while i < len(t) and (_ENV_ASSIGN.match(t[i]) or t[i] in _RESERVED):
        i += 1
    if i >= len(t):
        return False
    cmd = t[i]
    base = os.path.basename(cmd)
    if _has_marker(cmd):
        return True  # the command itself is built at run time
    wrapper = base in _WRAPPERS
    if wrapper and any(_has_marker(x) for x in t[i + 1 :]):
        return True
    if base == "git":
        return _git_gated(t[i + 1 :])
    if base in _COPIERS and git_mentioned:
        return True
    mentions = [k for k in range(i, len(t)) if _GIT.search(t[k])]
    if mentions and base not in _READERS:
        if base not in _WRAPPERS and base not in _SHELLS:
            return True  # git inside something we do not understand (ssh, tmux, uv run, ln, alias ...)
        for k in mentions:
            if os.path.basename(t[k]) == "git":
                if _git_gated(t[k + 1 :]):
                    return True
            elif k != i and _gated(t[k], depth + 1):
                return True  # quoted payload or path that merely contains git
    # Shells: analyse the -c payload. eval: analyse the joined arguments.
    for k in range(i, len(t)):
        name = os.path.basename(t[k])
        if name in _SHELLS:
            rest = t[k + 1 :]
            for j, x in enumerate(rest):
                if x.startswith("-") and not x.startswith("--") and "c" in x[1:]:
                    if j + 1 < len(rest) and _gated(rest[j + 1], depth + 1):
                        return True
                    break
            else:
                if git_mentioned:
                    return True  # shell reading a script or stdin while git is mentioned
        elif name == "eval" and _gated(" ".join(t[k + 1 :]), depth + 1):
            return True
    return False


# Commands that take a heredoc as a program: interpreters (a body gates only if it mentions git).
_INTERPRETER_NAME = re.compile(
    r"(?:python[\d.]*|node(?:js)?|ruby|perl|php|lua|osascript|awk|gawk|deno|bun|pwsh|"
    r"powershell|tclsh|irb|jshell|swift|Rscript|julia)"
)
# Words that, anywhere in the command outside the bodies, make a `cat` body possibly executable.
_ANY_EXECUTOR = re.compile(
    r"\b(?:sh|bash|zsh|dash|ksh|ash|fish|csh|tcsh|eval|source|tee|dd|"
    r"xargs|ssh|mosh|docker|podman|kubectl|su|sudo|doas|env|nohup|nc|ncat|telnet|adb|tmux|"
    r"screen|sshpass|script|watch|parallel|find|exec|timeout|time|command|builtin|at|batch)\b"
    r"|(?:^|[\s;&|(])\.\s+\S"
)
_OUTPUT_REDIRECT = re.compile(r"^\d*>|^&>")


def _find_receiver(text: str, index: int, depth: int) -> list[str] | None:
    """The simple command (tokens) that carries heredoc `index`, also inside $( ) bodies."""
    if depth > MAX_DEPTH:
        return None
    name = heredoc.marker(index)[1:]
    try:
        segments = _split_segments(text)
    except ValueError:
        return None
    for seg in segments:
        if name in seg:
            return seg
    for body in _substitution_bodies(text):
        found = _find_receiver(body, index, depth + 1)
        if found is not None:
            return found
    return None


def _git_message_sink(args: list[str]) -> bool:
    """git commit/tag/notes reading the message from stdin (-F - / --file=- / /dev/stdin)."""
    j = 0
    while j < len(args):
        a = args[j]
        if a in ("-C", "-c"):
            j += 2
        elif a.startswith("-"):
            j += 1
        else:
            break
    if j >= len(args) or args[j] not in ("commit", "tag", "notes"):
        return False
    rest = args[j + 1 :]
    stdin = ("-", "/dev/stdin")
    for k, a in enumerate(rest):
        if a in ("-F", "--file") and k + 1 < len(rest) and rest[k + 1] in stdin:
            return True
        if a in ("-F-", "--file=-", "--file=/dev/stdin", "-F/dev/stdin"):
            return True
    return False


def _gh_body_from_stdin(args: list[str]) -> bool:
    for k, a in enumerate(args):
        if a in ("--body-file", "-F") and k + 1 < len(args) and args[k + 1] in ("-", "/dev/stdin"):
            return True
        if a in ("--body-file=-", "--body-file=/dev/stdin"):
            return True
    return False


def _receiver_kind(seg: list[str] | None, whole: str) -> str:
    """'data' (an allowlisted message sink), 'interpreter', or 'script' (anything else)."""
    if seg is None:
        return "script"
    names = [os.path.basename(t) for t in seg]
    if any(n in _SHELLS or n in ("eval", "source", ".") for n in names):
        return "script"
    if any(_INTERPRETER_NAME.fullmatch(n) for n in names):
        return "interpreter"
    i = 0
    while i < len(seg) and (_ENV_ASSIGN.match(seg[i]) or seg[i] in _RESERVED):
        i += 1
    if i >= len(seg):
        return "script"
    cmd = names[i]
    if cmd == "git":
        return "data" if _git_message_sink(seg[i + 1 :]) else "script"
    if cmd == "gh":
        return "data" if _gh_body_from_stdin(seg[i + 1 :]) else "script"
    if cmd == "cat":
        views = (whole, whole.translate(_QUOTING))
        redirected = any(_OUTPUT_REDIRECT.match(t) for t in seg)
        if redirected or "|" in whole or any(_ANY_EXECUTOR.search(v) for v in views):
            return "script"
        return "data"
    return "script"  # cat/tee with a redirect, at, batch, unknown commands, ...


_CLOSERS = re.compile(r"[ \t\n]*[)`]?\"?[ \t\n]*")


def _has_unquoted_grouping(text: str) -> bool:
    """True if ( ) { } or a backtick appears outside quotes: a group, subshell or substitution."""
    quote = None
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c in "(){}`":
            return True
        i += 1
    return False


def _lone_final_sink(scan: heredoc.Scan, h: heredoc.Heredoc) -> bool:
    """The data exemption holds only for a lone, final message sink.

    A message sink STORES its body (git keeps the message, `cat` prints it); a later
    command can read it back and run it (`git commit -F - <<EOF && cat
    .git/COMMIT_EDITMSG > p && ./p`), and a redirect or group around a plain `cat`
    can turn it into a file write. So the body is data only if the command text has
    no `>` at all (which also rules out `<>`), no unquoted group, subshell or
    backtick, and nothing at all after this heredoc except the closing quote and
    parenthesis of `"$(cat <<EOF ... EOF)"`: no later command on its line, none
    after the terminator. Anything else is analysed as a script.
    """
    text = scan.text
    if ">" in text or _has_unquoted_grouping(text):
        return False
    m = heredoc.marker(h.index)
    pos = text.rfind(m)
    return pos >= 0 and _CLOSERS.fullmatch(text[pos + len(m) :]) is not None


def _heredocs_gated(scan: heredoc.Scan, depth: int) -> bool:
    """Decide what each stripped-out heredoc body is, from the command that receives it.

    INVARIANT: a heredoc body is exempt only for a lone, final message-sink command
    (see _lone_final_sink). New sinks must be added deliberately, in _receiver_kind.

    - allowlisted message sink (git commit/tag/notes -F -, gh --body-file -, a plain
      `cat` with no redirect, pipe, tee, dd or executor in the command), and it is the
      lone, final command: data. An unquoted delimiter leaves $( ) and backticks
      live, so those are analysed.
    - interpreter (python, node, ruby, perl, osascript, ...): gated iff the body
      mentions git; the body is not treated as shell lines.
    - everything else, including cat/tee with a redirect, at, batch, a sink that is
      followed by anything or wrapped in a group, and unknown commands: the body may
      be written to a file and run, or handed to a shell, so it is analysed as a script.
    """
    for h in scan.heredocs:
        body = h.body
        seg = _find_receiver(scan.text, h.index, depth)
        kind = _receiver_kind(seg, scan.text)
        if kind == "data" and not _lone_final_sink(scan, h):
            kind = "script"
        if kind == "script":
            if _gated(body, depth + 1):
                return True
        elif kind == "interpreter":
            if _GIT.search(body) or _GIT.search(body.translate(_QUOTING)):
                return True
        elif not h.quoted:
            if any(_gated(sub, depth + 1) for sub in _substitution_bodies(body)):
                return True
    return False


def _gated(text: str, depth: int) -> bool:
    if depth > MAX_DEPTH:
        return True  # too deeply nested to analyse
    text = text.replace("\\\n", "")  # line continuations: gi\<nl>t == git
    try:
        scan = heredoc.strip_heredocs(text)
    except heredoc.HeredocError:
        return _gated_text(text, depth)  # unsure: the old, raw, over-gating checks
    if not scan.heredocs:
        return _gated_text(text, depth)
    try:
        _split_segments(scan.text)
    except ValueError:
        return _gated_text(text, depth)  # the stripped command must itself tokenise
    return _gated_text(scan.text, depth) or _heredocs_gated(scan, depth)


def _gated_text(text: str, depth: int) -> bool:
    """The checks on a command text. Heredoc bodies are already out of it, or the
    text is raw (and then they are analysed like any other lines)."""
    stripped = text.translate(_QUOTING)  # g''it, "git" "push", pu\sh
    dynamic = any(c in text for c in _DYNAMIC_CHARS)
    if _GIT.search(stripped) and (_GIT_ENV_ASSIGN.search(text) or _GIT_ENV_ASSIGN.search(stripped)):
        return True  # GIT_CONFIG_*, GIT_SSH_COMMAND, ... can change what git runs
    for view in (text, stripped):
        git, push = _GIT.search(view), _PUSH.search(view)
        if git and push:
            return True
        if dynamic and (push or _INDIRECT.search(view)):
            return True
        if git and _RUNNER.search(view):
            return True
    for body in _substitution_bodies(text):
        if _gated(body, depth + 1):
            return True
    try:
        segments = _split_segments(text)
    except ValueError:
        # shlex cannot parse (e.g. an apostrophe in a heredoc body). We cannot run
        # the command-word or git subcommand checks, so gate if git is mentioned
        # or anything could be built at run time.
        return bool(_GIT.search(stripped)) or dynamic
    git_mentioned = bool(_GIT.search(stripped))
    return any(_segment_gated(seg, depth, git_mentioned) for seg in segments)


def is_gated(command: str) -> bool:
    """True if `command` might transmit via git. Never raises on odd input."""
    return _gated(command, 0)


def default_gate(event: dict[str, Any]) -> Decision:
    """What a gated call gets until the tap flow exists: deny."""
    return deny("tapgate: this command needs a tap (approval not available yet)")


def evaluate(
    event: dict[str, Any],
    gate: Callable[[dict[str, Any]], Decision] = default_gate,
) -> Decision:
    """The hook policy. Passthrough only for commands positively judged ungated."""
    if event.get("tool_name") != "Bash":
        return passthrough("not a Bash call")
    command = event["tool_input"].get("command")
    if not isinstance(command, str):
        return deny("tapgate: Bash call without a command string")
    try:
        gated = is_gated(command)
    except (HookTimeout, HookTerminated):
        raise  # decide() reports these with their own reasons
    except Exception as exc:  # noqa: BLE001 - policy error must never pass through
        return deny(f"tapgate: policy error ({type(exc).__name__})")
    if not gated:
        return passthrough("not gated")
    try:
        result = gate(event)
    except (HookTimeout, HookTerminated):
        raise
    except Exception as exc:  # noqa: BLE001
        return deny(f"tapgate: approval error ({type(exc).__name__})")
    if not isinstance(result, Decision) or result.outcome not in ("allow", "deny"):
        return deny("tapgate: approval returned an invalid result")
    return result
