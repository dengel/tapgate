"""Find shell here-documents and cut their bodies out of a command.

A heredoc body is data (or, if the receiving command is a shell or interpreter,
a program). Either way it must not be analysed as if each of its lines were a
separate shell command. strip_heredocs() returns the command with every body
removed, plus the bodies, so the policy can decide per body what they are.

The scanner follows the shell's lexical rules closely enough for that job: it
tracks single quotes, double quotes, $'...' strings, ${...}, comments, backslashes,
$(...) and backticks, and only recognises `<<` in places where the shell would
treat it as a redirection. Anything it is not sure about raises HeredocError, and
the caller then falls back to analysing the raw, unstripped text. Cutting a body
out that a shell would actually execute is a bypass, so the scanner is
deliberately suspicious:

  * `<<` inside arithmetic ((( )), $[ ]), [[ ]], let/declare/typeset -> error
  * `<<` inside ${...}, or after a `#` earlier on the same line -> error
  * a `#` after `)` or `}` starts a comment (never a word that could hide a `<<`)
  * unterminated heredoc, missing delimiter, pending heredoc at a closing paren
    or at the end of input -> error
  * a body inside $( ) or backticks that contains `)` or a backtick -> error
    (bash 3.2, the /bin/bash on macOS, ends the substitution at that `)`, so the
    "body" would be executed there while zsh and newer bash treat it as data)
  * the terminator must match the delimiter line exactly (tabs stripped for <<-)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_META = set(" \t\n;&|()<>")
_BAIL = re.compile(r"\(\(|\[\[|\$\[|\b(?:let|declare|typeset)\b")
_COMMENT_AFTER = " \t\n;&|()}"


def marker(index: int) -> str:
    """What replaces heredoc number `index` in the stripped text."""
    return f"<__heredoc{index}__"


class HeredocError(Exception):
    """Cannot tell what is a heredoc here; the caller must analyse the raw text."""


@dataclass(frozen=True)
class Heredoc:
    index: int
    delimiter: str
    quoted: bool  # any quoting in the delimiter word: the body is not expanded
    strip_tabs: bool  # <<-
    body: str


@dataclass(frozen=True)
class Scan:
    text: str  # the command with each heredoc operator replaced and every body removed
    heredocs: tuple[Heredoc, ...]


@dataclass
class _Pending:
    index: int
    delimiter: str
    quoted: bool
    strip_tabs: bool
    depth: int
    in_substitution: bool


def _read_delimiter(text: str, i: int) -> tuple[str, bool, int]:
    """Parse the word after `<<`. Returns (delimiter, quoted, index after the word)."""
    n = len(text)
    while i < n and text[i] in " \t":
        i += 1
    if i >= n or text[i] in _META:
        raise HeredocError("heredoc without a delimiter")
    word: list[str] = []
    quoted = False
    while i < n and text[i] not in _META:
        c = text[i]
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                raise HeredocError("unterminated quote in delimiter")
            word.append(text[i + 1 : end])
            quoted = True
            i = end + 1
        elif c == '"':
            i += 1
            while True:
                if i >= n:
                    raise HeredocError("unterminated quote in delimiter")
                if text[i] == "\\" and i + 1 < n and text[i + 1] in '"\\$`':
                    word.append(text[i + 1])
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    word.append(text[i])
                    i += 1
            quoted = True
        elif c == "\\":
            if i + 1 >= n:
                raise HeredocError("dangling backslash in delimiter")
            word.append(text[i + 1])
            quoted = True
            i += 2
        else:
            word.append(c)
            i += 1
    return "".join(word), quoted, i


def _read_bodies(text: str, pos: int, pending: list[_Pending]) -> tuple[list[Heredoc], int]:
    """Read one body per pending heredoc, in order, starting at pos (a line start)."""
    n = len(text)
    done: list[Heredoc] = []
    for p in pending:
        lines: list[str] = []
        while True:
            if pos > n:
                raise HeredocError("unterminated heredoc")
            nl = text.find("\n", pos)
            line = text[pos : nl if nl >= 0 else n]
            nxt = nl + 1 if nl >= 0 else n + 1
            compare = line.lstrip("\t") if p.strip_tabs else line
            if compare == p.delimiter:
                pos = nxt
                break
            if nl < 0:
                raise HeredocError("unterminated heredoc")
            lines.append(line.lstrip("\t") if p.strip_tabs else line)
            pos = nxt
        body = "\n".join(lines)
        if p.in_substitution and (")" in body or "`" in body):
            raise HeredocError("heredoc body inside a substitution contains ')' or a backtick")
        done.append(Heredoc(p.index, p.delimiter, p.quoted, p.strip_tabs, body))
    return done, pos


def strip_heredocs(text: str) -> Scan:
    """Remove heredoc bodies. Raises HeredocError when unsure."""
    out: list[str] = []
    found: list[Heredoc] = []
    pending: list[_Pending] = []
    count = 0
    stack = ["cmd"]
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        ctx = stack[-1]

        if ctx == "sq":
            out.append(c)
            if c == "'":
                stack.pop()
            i += 1
            continue
        if ctx == "ansi":  # $'...' : backslash escapes the next character
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == "'":
                stack.pop()
            i += 1
            continue
        if c == "\\":  # escapes the next character in commands and in double quotes
            out.append(c)
            if i + 1 < n:
                out.append(text[i + 1])
            i += 2
            continue
        if ctx == "dq":
            if c == '"':
                stack.pop()
            elif c == "$" and text[i + 1 : i + 2] == "(":
                stack.append("sub")
                out.append("$(")
                i += 2
                continue
            elif c == "$" and text[i + 1 : i + 2] == "{":
                stack.append("param")
                out.append("${")
                i += 2
                continue
            elif c == "`":
                stack.append("bt")
            out.append(c)
            i += 1
            continue

        # command-like contexts: cmd (top level), sub ($( )), bt (backticks), param (${ })
        if c == "#" and (i == 0 or text[i - 1] in _COMMENT_AFTER):
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(text[i:end])  # a comment: the shell ignores it, including any `<<`
            i = end
            continue
        if c == "'":
            stack.append("sq")
        elif c == '"':
            stack.append("dq")
        elif c == "$" and text[i + 1 : i + 2] == "'":
            stack.append("ansi")
            out.append("$'")
            i += 2
            continue
        elif c == "$" and text[i + 1 : i + 2] == "(":
            stack.append("sub")
            out.append("$(")
            i += 2
            continue
        elif c == "$" and text[i + 1 : i + 2] == "{":
            stack.append("param")
            out.append("${")
            i += 2
            continue
        elif c == "}" and ctx == "param":
            stack.pop()
        elif c == "`":
            if ctx == "bt":
                stack.pop()
            else:
                stack.append("bt")
        elif c == ")" and ctx == "sub":
            if any(p.depth == len(stack) for p in pending):
                raise HeredocError("heredoc pending at the end of a command substitution")
            stack.pop()
        elif text.startswith("<<<", i):
            out.append("<<<")
            i += 3
            continue
        elif text.startswith("<<", i):
            if "param" in stack:
                raise HeredocError("<< inside ${...} is not a heredoc")
            if "#" in text[text.rfind("\n", 0, i) + 1 : i]:
                raise HeredocError("<< after a # on the same line")
            j = i + 2
            strip = False
            if j < n and text[j] == "-":
                strip = True
                j += 1
            delim, quoted, j = _read_delimiter(text, j)
            in_sub = "sub" in stack or "bt" in stack
            pending.append(_Pending(count, delim, quoted, strip, len(stack), in_sub))
            out.append(marker(count))
            count += 1
            i = j
            continue
        elif c == "\n" and pending:
            if any(p.depth != len(stack) for p in pending):
                raise HeredocError("heredoc operator and body are in different contexts")
            bodies, pos = _read_bodies(text, i + 1, pending)
            found.extend(bodies)
            pending.clear()
            out.append("\n")
            i = pos
            continue
        out.append(c)
        i += 1

    if pending:
        raise HeredocError("heredoc without a body")
    if len(stack) != 1:
        raise HeredocError("unbalanced quotes or substitutions")
    stripped = "".join(out)
    if found and _BAIL.search(stripped):
        raise HeredocError("heredoc operator near arithmetic or [[ ]] context")
    return Scan(stripped, tuple(found))
