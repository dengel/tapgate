"""M1.1: heredoc bodies are data (or a program), not a pile of shell commands."""

import pytest

from tapgate import heredoc, policy
from tapgate.heredoc import HeredocError, strip_heredocs
from tapgate.policy import is_gated

PY = "~/.local/share/tapgate/venv/bin/python"


def nl(*lines):
    return "\n".join(lines)


# ---------------------------------------------------------------- the scanner

def test_simple_body_is_cut_out():
    s = strip_heredocs(nl("cat <<EOF", "line one", "line two", "EOF"))
    assert s.heredocs[0].body == "line one\nline two"
    assert s.heredocs[0].delimiter == "EOF" and not s.heredocs[0].quoted
    assert "line one" not in s.text and heredoc.marker(0) in s.text


@pytest.mark.parametrize(
    "op,delim,quoted",
    [("<<EOF", "EOF", False), ("<<'EOF'", "EOF", True), ('<<"EOF"', "EOF", True), ("<<\\EOF", "EOF", True),
     ("<< EOF", "EOF", False), ("<<'E O F'", "E O F", True), ("<<E'O'F", "EOF", True)],
)
def test_delimiter_forms(op, delim, quoted):
    s = strip_heredocs(nl(f"cat {op}", "body", delim))
    h = s.heredocs[0]
    assert (h.delimiter, h.quoted, h.body) == (delim, quoted, "body")


def test_dash_form_strips_leading_tabs_from_terminator_and_body():
    s = strip_heredocs("cat <<-EOF\n\tindented\n\t\tmore\n\tEOF\necho after")
    assert s.heredocs[0].body == "indented\nmore"
    assert "echo after" in s.text and s.heredocs[0].strip_tabs


def test_without_dash_a_tab_indented_terminator_does_not_terminate():
    with pytest.raises(HeredocError):
        strip_heredocs("cat <<EOF\nbody\n\tEOF")


def test_terminator_must_match_exactly():
    # trailing space: not the terminator, so the real one is further down
    s = strip_heredocs(nl("cat <<EOF", "a", "EOF ", "b", "EOF"))
    assert s.heredocs[0].body == "a\nEOF \nb"
    with pytest.raises(HeredocError):
        strip_heredocs(nl("cat <<EOF", "a", "EOF "))
    with pytest.raises(HeredocError):
        strip_heredocs(nl("cat <<EOF", "a", "eof"))


def test_several_heredocs_on_one_line_read_their_bodies_in_order():
    s = strip_heredocs(nl("cat <<A <<'B'", "first", "A", "second", "B", "echo done"))
    assert [h.body for h in s.heredocs] == ["first", "second"]
    assert [h.quoted for h in s.heredocs] == [False, True]
    assert s.text.endswith("echo done")


def test_two_heredocs_in_a_row_on_separate_commands():
    s = strip_heredocs(nl("cat <<A", "one", "A", "cat <<B", "two", "B"))
    assert [h.body for h in s.heredocs] == ["one", "two"]


def test_heredoc_without_trailing_newline_after_terminator():
    assert strip_heredocs("cat <<EOF\nx\nEOF").heredocs[0].body == "x"


def test_text_after_the_operator_on_the_same_line_is_kept():
    s = strip_heredocs(nl("cat <<EOF > out.txt && echo ok", "body", "EOF"))
    assert "> out.txt && echo ok" in s.text and "body" not in s.text


def test_commit_message_form_inside_a_double_quoted_substitution():
    cmd = nl('git commit -m "$(cat <<\'EOF\'', "fix: handle push", "", "more text", "EOF", ')"')
    s = strip_heredocs(cmd)
    assert s.heredocs[0].body == "fix: handle push\n\nmore text"
    assert "push" not in s.text and s.text.startswith('git commit -m "$(cat ')


def test_heredoc_in_backticks_and_subshell():
    assert strip_heredocs(nl("echo `cat <<EOF", "x", "EOF", "`")).heredocs[0].body == "x"
    assert strip_heredocs(nl("(cat <<EOF", "x", "EOF", ")")).heredocs[0].body == "x"


def test_no_heredoc_means_no_heredocs():
    assert strip_heredocs("ls -la").heredocs == ()
    assert strip_heredocs("cat <<< 'here string'").heredocs == ()
    assert strip_heredocs("cat <<<x").heredocs == ()


@pytest.mark.parametrize(
    "text",
    [
        'echo "<<EOF"\nnot a body\nEOF',  # inside double quotes: literal text
        "echo '<<EOF'\nnot a body\nEOF",
        "echo \\<<EOF\nnot a body\nEOF",  # escaped <
        "echo a # <<EOF\nnot a body\nEOF",  # comment
        "echo $'\\'' # <<EOF",  # $'..' with an escaped quote, then a comment
    ],
)
def test_lookalikes_are_not_heredocs(text):
    assert strip_heredocs(text).heredocs == ()


@pytest.mark.parametrize(
    "text",
    [
        "cat <<EOF\nnever ends",  # unterminated
        "cat <<",  # no delimiter
        "cat <<\nbody",  # no delimiter
        "cat <<EOF",  # operator but no body at all
        "cat <<'EOF\nx\nEOF",  # unterminated quote in the delimiter
        "echo $(cat <<EOF)\nx\nEOF",  # body would start after the substitution closed
        "echo $((1 << EOF))\nx\nEOF",  # arithmetic
        "(( x = 1 << EOF ))\nx\nEOF",
        "let x=1<<EOF\nx\nEOF",
        "[[ a<<EOF ]]\nx\nEOF",
        "echo 'unbalanced\n<<EOF\nx\nEOF",
    ],
)
def test_unsure_cases_raise(text):
    with pytest.raises(HeredocError):
        strip_heredocs(text)


# ---------------------------------------------------------------- the policy

def test_the_observed_command_passes():
    cmd = nl(
        f"{PY} -I - <<'EOF'",
        "import json, hashlib",
        "line = open('/tmp/x.log').read().strip().splitlines()[-1]",
        "e = json.loads(line)",
        "h = {k: v for k, v in e.items() if k != 'x'}",
        "print([hashlib.sha256(b'a').hexdigest()][0])",
        "EOF",
    )
    assert not is_gated(cmd)


def test_cat_to_a_file_with_brackets_passes():
    # the body is written to a file, so it is analysed as a script: brackets inside lines are fine
    assert not is_gated(nl("cat <<EOF > file.txt", "x = [1, 2, {3}]", "see the docs (section [4])", "EOF"))
    assert not is_gated(nl("cat <<'EOF' > notes.md", "items = [a, b]  # {c}", "plain prose here", "EOF"))


def test_redirected_body_lines_that_could_be_shell_commands_are_gated():
    # Documented over-gating: a written file might be run, so a line that STARTS with a glob,
    # bracket or variable (a possible command word) gates, e.g. markdown bullets.
    assert is_gated(nl("cat <<EOF > notes.md", "* bullet", "EOF"))
    assert is_gated(nl("cat <<EOF > notes.md", "[todo] later", "EOF"))
    assert is_gated(nl("cat <<EOF > notes.md", "$HOME is where", "EOF"))


def test_claude_commit_form_passes_even_when_the_message_mentions_push():
    plain = nl("git commit -m \"$(cat <<'EOF'", "Fix the parser", "", "More detail [here] {x}", "EOF", ')"')
    assert not is_gated(plain)
    about_push = nl("git commit -m \"$(cat <<'EOF'", "Stop the git push hook from looping", "", "git push is mentioned as data", "EOF", ')"')
    assert not is_gated(about_push)
    with_apostrophe = nl("git commit -m \"$(cat <<'EOF'", "Don't gate this", "EOF", ')"')
    assert not is_gated(with_apostrophe)


def test_git_commit_dash_f_stdin_passes():
    assert not is_gated(nl("git commit -F - <<'EOF'", "message that says git push in prose", "EOF"))


def test_tee_and_redirect_receivers_with_plain_text_pass():
    assert not is_gated(nl("tee notes.md <<'EOF'", "todo: push the release", "EOF"))
    assert not is_gated(nl("cat > a.txt <<EOF", "just words", "EOF"))


def test_dash_form_with_tabs_passes():
    assert not is_gated("cat <<-EOF\n\t[1, 2]\n\t{x}\n\tEOF")


def test_command_after_the_heredoc_is_still_analysed():
    assert is_gated(nl("cat <<'EOF' > f", "harmless", "EOF", "git push origin main"))
    assert is_gated(nl("cat <<'EOF' > f", "harmless", "EOF", "git send-pack o h"))
    assert is_gated(nl("cat <<'EOF' > f", "harmless", "EOF", "gi{t..t} pu{s..s}h"))


def test_command_before_the_heredoc_on_the_same_line_is_still_analysed():
    assert is_gated(nl("git push && cat <<'EOF'", "x", "EOF"))
    assert is_gated(nl("cat <<'EOF' && git push", "x", "EOF"))


# ---- bodies that are programs ----

def test_shell_receiver_analyses_the_body_as_shell():
    assert is_gated(nl("bash <<EOF", "git push", "EOF"))
    assert is_gated(nl("sh <<'X'", "gi{t..t} pu{s..s}h", "X"))
    assert is_gated(nl("zsh <<'X'", "git -C x  push", "X"))
    assert is_gated(nl("bash <<'X'", "echo hi", "git send-pack o h", "X"))
    assert is_gated(nl("sudo bash <<'X'", "git push", "X"))
    assert is_gated(nl("source /dev/stdin <<'X'", "git push", "X"))
    assert is_gated(nl("eval \"$(cat <<'X'", "git push", "X", ')"'))
    assert is_gated(nl("bash -c \"$(cat <<'X'", "git push", "X", ')"'))


def test_harmless_shell_script_passes():
    assert not is_gated(nl("bash <<'X'", "echo hi", "ls -la", "git status", "X"))
    assert not is_gated(nl("sh <<EOF", "for f in *.txt; do echo $f; done", "EOF"))


def test_data_piped_to_a_shell_is_a_program():
    assert is_gated(nl("cat <<'EOF' | bash", "git push", "EOF"))
    assert is_gated(nl("cat <<'EOF' | sh -s", "gi{t..t} pu{s..s}h", "EOF"))
    assert is_gated(nl("cat <<'EOF' > run.sh; bash run.sh", "git push", "EOF"))


def test_interpreter_receiver_gates_when_the_body_mentions_git():
    assert is_gated(nl("python - <<EOF", "import subprocess", "subprocess.run(['git', 'push'])", "EOF"))
    assert is_gated(nl(f"{PY} -I - <<'EOF'", "import os; os.system('git status')", "EOF"))
    assert is_gated(nl("node <<'EOF'", "require('child_process').execSync('git status')", "EOF"))
    assert is_gated(nl("ruby <<'EOF'", "system('git', 'push')", "EOF"))
    assert is_gated(nl("perl <<'EOF'", "exec 'g'.'it', 'x'; # git", "EOF"))
    assert is_gated(nl("osascript <<'EOF'", 'do shell script "git push"', "EOF"))
    assert is_gated(nl("python3 - <<EOF", "import os", "os.system('$(echo git) push')", "EOF"))


def test_interpreter_body_without_git_passes():
    assert not is_gated(nl("python - <<'EOF'", "import os", "print(os.listdir('.')[0:2], {'a': 1})", "EOF"))
    assert not is_gated(nl("python3 <<EOF", "x = [i for i in range(3)]", "EOF"))


def test_other_executors_get_their_body_analysed_as_a_script():
    assert is_gated(nl("ssh host <<'EOF'", "cd repo", "git send-pack o h", "EOF"))
    assert is_gated(nl("docker exec -i c sh <<'EOF'", "git push", "EOF"))
    assert not is_gated(nl("ssh host <<'EOF'", "cd repo", "git status", "EOF"))
    assert not is_gated(nl("ssh host <<'EOF'", "ls -la", "EOF"))


# ---- unquoted delimiter: substitutions in a data body are live ----

def test_unquoted_data_heredoc_with_a_command_substitution_is_analysed():
    assert is_gated(nl("cat <<EOF", "$(git push)", "EOF"))
    assert is_gated(nl("cat <<EOF", "text `git push` text", "EOF"))
    assert is_gated(nl("cat <<EOF", "$(git send-pack o h)", "EOF"))
    assert is_gated(nl("cat <<EOF", "$(gi{t..t} pu{s..s}h)", "EOF"))
    assert is_gated(nl("cat <<EOF > f", "ok $(echo $(git push)) ok", "EOF"))


def test_harmless_substitutions_in_data_pass_and_quoted_ones_are_inert():
    assert not is_gated(nl("cat <<EOF", "today is $(date) and $HOME", "EOF"))
    assert not is_gated(nl("cat <<'EOF'", "$(git push) is only text here", "EOF"))
    assert not is_gated(nl('cat <<"EOF"', "$(git push) is only text here", "EOF"))
    assert not is_gated(nl("cat <<\\EOF", "$(git push) is only text here", "EOF"))


# ---- lookalikes and traps: these must NOT hide a command ----

def test_comment_trick_does_not_hide_a_command():
    # the shell treats `# <<EOF` as a comment, so the next line really runs
    assert is_gated(nl("echo a # <<EOF", "git push", "EOF"))


def test_arithmetic_trick_does_not_hide_a_command():
    assert is_gated(nl("(( x = 1 << EOF ))", "git push", "EOF"))
    assert is_gated(nl("echo $((1<<EOF))", "git push", "EOF"))
    assert is_gated(nl("let x=1<<EOF", "git push", "EOF"))


def test_quoted_operator_does_not_hide_a_command():
    assert is_gated(nl('echo "<<EOF"', "git push", "EOF"))
    assert is_gated(nl("echo '<<EOF'", "git push", "EOF"))
    assert is_gated(nl("echo \\<<EOF", "git push", "EOF"))


def test_ansi_c_quote_trick_does_not_hide_a_command():
    assert is_gated(nl("echo $'\\'' <<EOF", "git push", "EOF"))


def test_near_miss_terminator_does_not_hide_a_command():
    # "EOF " (trailing space) is not the terminator, so everything up to the real one is body;
    # and with no real terminator the heredoc is unterminated: raw checks see `git push`
    assert is_gated(nl("cat <<EOF", "EOF ", "git push"))
    assert is_gated(nl("cat <<EOF", "eof", "git push", "eof"))


def test_here_string_is_not_a_heredoc():
    assert is_gated('cat <<< "git push"')
    assert is_gated(nl("cat <<< x", "git push"))


def test_unterminated_heredoc_falls_back_to_raw_checks():
    assert is_gated(nl("cat <<EOF", "git push"))  # push visible in the raw text
    assert is_gated(nl("cat <<EOF", "[1, 2]"))  # raw: a line starting with [ is a dynamic command word (over-gating)
    assert not is_gated(nl("cat <<EOF", "plain words"))  # raw checks find nothing


def test_unsure_scan_never_passes_a_hidden_push():
    for cmd in ("cat <<'EOF\ngit push\nEOF", "cat <<\ngit push", "echo $(cat <<EOF)\ngit push\nEOF"):
        assert is_gated(cmd), cmd


def test_stripped_text_that_does_not_tokenise_falls_back_to_raw():
    cmd = nl("cat <<EOF > f", "x", "EOF", "echo 'unterminated")
    assert not is_gated(cmd)  # raw checks find no git or markers
    assert is_gated(nl("cat <<EOF > f", "x", "EOF", "git commit -m 'unterminated"))


def test_depth_limit_still_applies_to_nested_heredocs():
    inner = "git status"
    for _ in range(10):
        inner = f"bash <<'X'\n{inner}\nX"
    assert is_gated(inner)  # too deep to analyse: gated, not passed


def test_mixed_data_and_shell_heredocs():
    cmd = nl("cat <<'A' > data.txt; bash <<'B'", "[1, 2]", "A", "git push", "B")
    assert is_gated(cmd)
    # A shell anywhere in the command makes every body a script (over-gating is accepted):
    # the data body "[1, 2]" starts with a dynamic marker, so it gates...
    cmd = nl("cat <<'A' > data.txt; bash <<'B'", "[1, 2]", "A", "echo hi", "B")
    assert is_gated(cmd)
    # ...while plain-word data and a harmless script pass
    cmd = nl("cat <<'A' > data.txt; bash <<'B'", "plain words", "A", "echo hi", "B")
    assert not is_gated(cmd)


def test_evaluate_end_to_end_passthrough_for_the_observed_command():
    cmd = nl(f"{PY} -I - <<'EOF'", "e = [1, 2]", "print({'a': e})", "EOF")
    d = policy.evaluate({"tool_name": "Bash", "tool_input": {"command": cmd}})
    assert d.outcome == "passthrough"
    d = policy.evaluate({"tool_name": "Bash", "tool_input": {"command": nl("bash <<EOF", "git push", "EOF")}})
    assert d.outcome == "deny"  # default gate until the tap flow is plugged in
