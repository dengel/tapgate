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


def _gated(text: str, depth: int) -> bool:
    if depth > MAX_DEPTH:
        return True  # too deeply nested to analyse
    text = text.replace("\\\n", "")  # line continuations: gi\<nl>t == git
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
