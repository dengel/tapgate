"""A heredoc body is exempt only for a lone, final message-sink command (review round 3)."""

import pytest

from tapgate import heredoc, policy
from tapgate.heredoc import strip_heredocs
from tapgate.policy import is_gated


def nl(*lines):
    return "\n".join(lines)


SCRIPT = ("#!/bin/sh", "git push")

PLAIN_CAT_THAT_WRITES = [
    nl("( cat <<'EOF' ) > p", *SCRIPT, "EOF", "chmod +x p && ./p"),
    nl("{ cat <<'EOF'; } > p", *SCRIPT, "EOF", "chmod +x p && ./p"),
    nl("cat <<'EOF' 1<>p", *SCRIPT, "EOF", "chmod +x p && ./p"),
    nl("cat <<'EOF' >| p", *SCRIPT, "EOF"),
    nl("cat <<'EOF' &> p", *SCRIPT, "EOF"),
    nl("cat <<'EOF' 2> err", *SCRIPT, "EOF"),
    nl("{ cat <<'EOF'", *SCRIPT, "EOF", "} > p"),
    nl("( cat <<'EOF'", *SCRIPT, "EOF", ")"),
    nl("x=`cat <<'EOF'", *SCRIPT, "EOF", "`"),
    nl("cat <<'EOF' >(sh)", *SCRIPT, "EOF"),
]


@pytest.mark.parametrize("cmd", PLAIN_CAT_THAT_WRITES)
def test_plain_cat_with_any_redirect_or_grouping_is_analysed_as_a_script(cmd):
    assert is_gated(cmd), cmd


SINK_THEN_READ_BACK = [
    nl("git commit -F - <<'EOF' && cat .git/COMMIT_EDITMSG > p && chmod +x p && ./p", *SCRIPT, "EOF"),
    nl("git commit -F - <<'EOF'", *SCRIPT, "EOF", "git log -1 --format=%B > p && chmod +x p && ./p"),
    nl("git commit -F - <<'EOF'", *SCRIPT, "EOF", "cat .git/COMMIT_EDITMSG > p; ./p"),
    nl("git commit -F - <<'EOF'", *SCRIPT, "EOF", "sh .git/COMMIT_EDITMSG"),
    nl("git commit -F - <<'EOF'", *SCRIPT, "EOF", "bash <(git log -1 --format=%B)"),
    nl("git commit -m \"$(cat <<'EOF'", *SCRIPT, "EOF", ')" && git log -1 --format=%B > p && ./p'),
    nl("git tag -F - v1 <<'EOF'", *SCRIPT, "EOF", "git tag -l --format='%(contents)' v1 > p && sh p"),
    nl("git notes add -F - <<'EOF'", *SCRIPT, "EOF", "git notes show > p && sh p"),
    nl("gh pr create --body-file - <<'EOF'", *SCRIPT, "EOF", "gh pr view --json body > p && sh p"),
    nl("git commit -F - <<'EOF' ; git log -1 --format=%B | sh", *SCRIPT, "EOF"),
]


@pytest.mark.parametrize("cmd", SINK_THEN_READ_BACK)
def test_a_sink_followed_by_anything_is_analysed_as_a_script(cmd):
    assert is_gated(cmd), cmd


def test_anything_after_the_sink_on_its_line_or_after_the_terminator_removes_the_exemption():
    body = ("Stop the loop", "* a bullet that would gate as a script")
    lone = nl("git commit -F - <<'EOF'", *body, "EOF")
    assert not is_gated(lone)  # lone and final: data
    assert is_gated(nl("git commit -F - <<'EOF' && echo done", *body, "EOF"))  # later command on its line
    assert is_gated(nl("git commit -F - <<'EOF'", *body, "EOF", "git status"))  # command after the terminator
    assert is_gated(nl("git commit -F - <<'EOF' > log.txt", *body, "EOF"))  # redirect
    assert is_gated(nl("(git commit -F - <<'EOF'", *body, "EOF", ")"))  # group


def test_a_harmless_body_after_a_non_final_sink_still_passes_script_analysis():
    cmd = nl("git commit -F - <<'EOF'", "fix the parser", "EOF", "git log -1")
    assert not is_gated(cmd)  # analysed as a script, found nothing, and the rest is harmless


def test_lone_final_cat_and_commit_forms_remain_data_even_with_markdown_lines():
    assert not is_gated(nl("cat <<'EOF'", "* bullet", "[ ] todo", "$HOME", "EOF"))
    assert not is_gated(nl("git commit -m \"$(cat <<'EOF'", "* bullet", "[ ] todo", "$HOME", "EOF", ')"'))
    assert not is_gated(nl("git commit -F - <<'EOF'", "* bullet", "$HOME", "EOF"))
    assert not is_gated(nl("gh pr create --title t --body-file - <<'EOF'", "* bullet", "EOF"))


def test_commands_before_the_sink_do_not_remove_the_exemption():
    assert not is_gated(nl("git add -A && git commit -m \"$(cat <<'EOF'", "* bullet", "EOF", ')"'))
    assert not is_gated(nl("echo hi; cat <<'EOF'", "* bullet", "EOF"))


def test_a_sink_that_is_not_the_last_heredoc_loses_the_exemption():
    cmd = nl("cat <<'A' <<'B'", "* first", "A", "* second", "B")
    assert is_gated(cmd)  # the first is followed by another heredoc: both analysed as scripts
    cmd = nl("cat <<'A'", "* first", "A", "cat <<'B'", "plain", "B")
    assert is_gated(cmd)  # `* first` is not final, so it is analysed as a script
    cmd = nl("cat <<'A'", "plain one", "A", "cat <<'B'", "* second", "B")
    assert not is_gated(cmd)  # first is not final but its plain prose passes script analysis; second is final data
    cmd = nl("cat <<'A'", "git push", "A", "cat <<'B'", "* second", "B")
    assert is_gated(cmd)  # a non-final sink body is analysed as a script, so a push in it gates


def test_stored_body_through_a_sink_with_unquoted_substitution_is_still_analysed():
    assert is_gated(nl("git commit -F - <<EOF", "$(git push)", "EOF"))


# ---- the helper functions ----

@pytest.mark.parametrize(
    "text,expected",
    [
        ("git commit -F - <__x__", False),  # no grouping
        ("git commit -m \"$(cat <__x__\n)\"", False),  # parens inside double quotes are fine
        ("git commit -m '(' x", False),
        ("( cat", True),
        ("cat )", True),
        ("{ cat", True),
        ("echo `cat`", True),
        ("echo \\( x", False),  # escaped
    ],
)
def test_unquoted_grouping_detection(text, expected):
    assert policy._has_unquoted_grouping(text) is expected


def test_lone_final_sink_requires_only_closing_punctuation_after_the_marker():
    def scan_of(cmd):
        s = strip_heredocs(cmd)
        return s, s.heredocs[0]

    ok = [
        nl("cat <<'E'", "x", "E"),
        nl("cat <<'E'", "x", "E", ""),
        nl("git commit -m \"$(cat <<'E'", "x", "E", ')"'),
    ]
    for cmd in ok:
        s, h = scan_of(cmd)
        assert policy._lone_final_sink(s, h), cmd
    bad = [
        nl("cat <<'E' && echo", "x", "E"),
        nl("cat <<'E'", "x", "E", "echo later"),
        nl("cat <<'E' > f", "x", "E"),
        nl("cat <<'E' 1<>f", "x", "E"),
        nl("(cat <<'E'", "x", "E", ")"),
        nl("x=`cat <<'E'", "x", "E", "`"),
    ]
    for cmd in bad:
        s, h = scan_of(cmd)
        assert not policy._lone_final_sink(s, h), cmd


def test_the_invariant_is_documented_next_to_the_code():
    doc = policy._heredocs_gated.__doc__
    assert "lone, final message-sink" in doc and "added deliberately" in doc
    assert "lone, final" in policy._lone_final_sink.__doc__
    assert heredoc.marker(3) == "<__heredoc3__"
