"""M1.1 review fixes: receiver-based classification, scanner traps, and a differential
harness that runs hostile heredoc commands under real shells with a stub `git`."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tapgate.heredoc import HeredocError, strip_heredocs
from tapgate.policy import is_gated

PY = sys.executable


def nl(*lines):
    return "\n".join(lines)


# ----------------------------------------------------------------- write-then-exec (HIGH)

WRITE_THEN_EXEC = [
    nl("cat <<'EOF' > p", "#!/bin/sh", "git push", "EOF", "chmod +x p && ./p"),
    nl("cat > p <<'EOF'", "#!/bin/sh", "git push", "EOF", "chmod +x p && ./p"),
    nl("tee p <<'EOF'", "#!/bin/sh", "git push", "EOF", "sh p"),
    nl("tee -a p <<'EOF'", "git push", "EOF"),
    nl("dd of=p <<'EOF'", "git push", "EOF"),
    nl("cat <<EOF >> p", "git send-pack o h", "EOF"),
    nl("cat <<'EOF' >p", "gi{t..t} pu{s..s}h", "EOF"),
    nl("at now <<'EOF'", "git push", "EOF"),
    nl("batch <<'EOF'", "git push", "EOF"),
    nl("at now + 1 minute <<'EOF'", "gi{t..t} pu{s..s}h", "EOF"),
    nl("cat <<'EOF' | sh", "git push", "EOF"),
    nl("cat <<'EOF' | tee p | sh", "git push", "EOF"),
    nl("some-unknown-tool <<'EOF'", "git push", "EOF"),
    nl("crontab - <<'EOF'", "* * * * * git push", "EOF"),
    nl("cat <<'EOF' > p.py", "import subprocess", "subprocess.run(['git', 'push'])", "EOF", f"{PY} p.py"),
]


@pytest.mark.parametrize("cmd", WRITE_THEN_EXEC)
def test_write_then_exec_is_gated(cmd):
    assert is_gated(cmd), cmd


def test_script_analysis_of_a_redirected_body_does_not_gate_plain_text():
    assert not is_gated(nl("cat <<EOF > notes.md", "x = [1, 2]", "prose with (parens) and {braces} inside", "EOF"))
    assert not is_gated(nl("tee notes.md <<'EOF'", "no commands here", "EOF"))
    assert not is_gated(nl("cat >> log.txt <<EOF", "2026-01-01 deployed", "EOF"))


def test_the_observed_python_verification_script_still_passes():
    cmd = nl(
        f"{PY} -I - <<'EOF'",
        "import json, hashlib",
        "line = open('/tmp/x.log').read().strip().splitlines()[-1]",
        "e = json.loads(line)",
        "print([hashlib.sha256(b'a').hexdigest()][0], {'k': e})",
        "* not shell: this is python",
        "EOF",
    )
    assert not is_gated(cmd)


# ----------------------------------------------------------------- message sinks are data

SINKS = [
    nl("git commit -F - <<'EOF'", "Stop the git push loop", "[x] {y} (z)", "EOF"),
    nl("git commit -F - <<EOF", "message about git push", "EOF"),
    nl("git commit --file=- <<'EOF'", "git push in prose", "EOF"),
    nl("git commit -F /dev/stdin <<'EOF'", "git push in prose", "EOF"),
    nl("git commit --file - <<'EOF'", "git push in prose", "EOF"),
    nl("git commit -F- <<'EOF'", "git push in prose", "EOF"),
    nl("git tag -F - v1 <<'EOF'", "git push in prose", "EOF"),
    nl("git notes add -F - <<'EOF'", "git push in prose", "EOF"),
    nl("git -C sub commit -F - <<'EOF'", "git push in prose", "EOF"),
    nl("gh pr create --title t --body-file - <<'EOF'", "git push is described here", "[ ] item", "EOF"),
    nl("gh issue comment 1 --body-file - <<'EOF'", "git push in prose", "EOF"),
    nl("cat <<'EOF'", "git push as text printed to the terminal", "EOF"),
    nl("cat <<EOF", "plain $HOME text", "EOF"),
    nl("git commit -m \"$(cat <<'EOF'", "Fix the parser", "", "More detail", "EOF", ')"'),
]


@pytest.mark.parametrize("cmd", SINKS)
def test_allowlisted_message_sinks_are_data(cmd):
    assert not is_gated(cmd), cmd


def test_sink_with_a_live_substitution_in_an_unquoted_body_is_still_analysed():
    assert is_gated(nl("git commit -F - <<EOF", "$(git push)", "EOF"))
    assert is_gated(nl("cat <<EOF", "`git push`", "EOF"))
    assert not is_gated(nl("git commit -F - <<'EOF'", "$(git push)", "EOF"))


NOT_SINKS = [
    nl("git commit -F msg.txt <<'EOF'", "git push", "EOF", "bash msg.txt"),  # not stdin; a shell runs a file
    nl("git commit -m x <<'EOF'", "git push", "EOF", "sh <<'E2'", "git push", "E2"),
    nl("git apply <<'EOF'", "git push", "EOF"),  # unknown consumer: analysed as a script
    nl("git config alias.p <<'EOF'", "!git push", "EOF"),
    nl("cat <<'EOF' > p", "git push", "EOF"),  # redirect
    nl("cat <<'EOF' | cat > p", "git push", "EOF"),  # pipe
    nl("cat <<'EOF' && sh p", "git push", "EOF"),  # executor elsewhere
    nl("gh api graphql --input - <<'EOF'", "git push", "EOF"),  # gh, but not a body-file sink
]


@pytest.mark.parametrize("cmd", NOT_SINKS)
def test_non_sinks_are_analysed_as_scripts(cmd):
    assert is_gated(cmd), cmd


# ----------------------------------------------------------------- scanner traps (MEDIUM-1)

@pytest.mark.parametrize(
    "text",
    [
        nl("echo ${x:-<<EOF }", "git push", "EOF"),
        nl('echo "${x:-<<EOF }"', "git push", "EOF"),
        nl("echo ${x#<<EOF}", "git push", "EOF"),
        nl("x=1 # note <<EOF", "git push", "EOF"),
        nl("echo 'a' # <<EOF", "git push", "EOF"),
    ],
)
def test_scanner_refuses_operators_inside_param_expansion_or_after_a_hash(text):
    try:
        scan = strip_heredocs(text)
    except HeredocError:
        return
    assert scan.heredocs == ()  # or it saw no heredoc at all (comment); never a stripped body


@pytest.mark.parametrize(
    "cmd",
    [
        nl("echo ${x:-<<EOF }", "git push", "EOF"),
        nl("(cd .)#<<EOF", "git push", "EOF"),
        nl("f()#<<EOF", "git push", "EOF"),
        nl("{ :; }#<<EOF", "git push", "EOF"),
        nl("echo ok;#<<EOF", "git push", "EOF"),
        nl("true&&#<<EOF", "git push", "EOF"),
        nl("echo a #b <<EOF", "git push", "EOF"),
    ],
)
def test_lookalike_operators_never_hide_a_following_push(cmd):
    assert is_gated(cmd), cmd


def test_hash_after_close_paren_or_brace_is_a_comment_in_the_scanner():
    assert strip_heredocs(nl("(cd .)#<<EOF", "x", "EOF")).heredocs == ()
    assert strip_heredocs(nl("f() { :; }#<<EOF", "x", "EOF")).heredocs == ()


# ----------------------------------------------------------------- shell dialect (MEDIUM-2)

@pytest.mark.parametrize(
    "text",
    [
        nl("x=$(cat <<'EOF'", ")", "git push", "EOF", ")"),
        nl("echo \"$(cat <<'EOF'", "a ) b", "EOF", ')"'),
        nl("x=`cat <<'EOF'", "`", "git push", "EOF", "`"),
        nl("x=`cat <<'EOF'", "a ` b", "EOF", "`"),
    ],
)
def test_body_inside_a_substitution_with_a_close_paren_or_backtick_is_unsure(text):
    with pytest.raises(HeredocError):
        strip_heredocs(text)


@pytest.mark.parametrize(
    "cmd",
    [
        nl("x=$(cat <<'EOF'", ")", "git push", "EOF", ")"),
        nl("x=`cat <<'EOF'", "`", "git push", "EOF", "`"),
        nl("echo \"$(cat <<'EOF'", "a ) b", "git push", "EOF", ')"'),
    ],
)
def test_bash_3_2_close_paren_trick_is_gated(cmd):
    assert is_gated(cmd), cmd


def test_parens_in_a_top_level_body_are_fine_but_only_inside_substitutions_are_risky():
    assert strip_heredocs(nl("cat <<'EOF'", "a (b) c", "EOF")).heredocs[0].body == "a (b) c"
    assert not is_gated(nl("cat <<'EOF'", "a (b) c", "EOF"))


def test_commit_message_with_parentheses_falls_back_to_the_raw_checks():
    msg = nl("git commit -m \"$(cat <<'EOF'", "Fix the parser (issue 12)", "EOF", ')"')
    assert not is_gated(msg)  # raw checks find no git+push, no markers that matter
    with_push = nl("git commit -m \"$(cat <<'EOF'", "Stop the git push loop (issue 12)", "EOF", ')"')
    assert is_gated(with_push)  # documented over-gating: unsure scan => raw text sees git and push


# ----------------------------------------------------------------- differential harness
#
# Each hostile command is run under every available shell (zsh, bash 3.2, Homebrew bash,
# sh) in a throwaway git repository. `git` on PATH is a thin wrapper: it records its full
# argv, MODELS the transmitting subcommands (push, send-pack) by exiting 0 without
# running them, and execs the real git for everything else, so commit/log/tag state
# exists and "store a message, read it back, run it" flows are real. `at` and `batch`
# are stubs that hand stdin to sh.
#
# LIMITS: "no push ran" only covers what the stubs model. An absolute path such as
# /usr/bin/git bypasses the PATH stub (and would run for real: no case uses one), other
# transmitting tools (gh, curl, ssh) are not modelled, and only the shells listed above
# are exercised.

REAL_GIT = shutil.which("git")
TRANSMITTING = {"push", "send-pack"}

STUB_GIT = """#!{python}
import json, os, sys
argv = sys.argv[1:]
with open(os.environ["TAPGATE_TEST_RECORD"], "a") as f:
    f.write(json.dumps(argv) + "\\n")
i = 0
while i < len(argv):
    a = argv[i]
    if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
        i += 2
    elif a.startswith("-"):
        i += 1
    else:
        break
sub = argv[i] if i < len(argv) else None
if sub in {transmitting!r}:
    sys.exit(0)
os.execv({real!r}, [{real!r}] + argv)
"""
STUB_AT = "#!/bin/sh\nexec /bin/sh\n"


def subcommand(argv):
    """The git subcommand of an argv, after skipping global options (independent of the policy)."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            return a
    return None


def transmitted(record: Path) -> bool:
    if not record.exists():
        return False
    return any(subcommand(json.loads(line)) in TRANSMITTING for line in record.read_text().splitlines() if line)


def available_shells():
    candidates = ["/bin/zsh", "/bin/bash", "/opt/homebrew/bin/bash", "/usr/local/bin/bash", "/bin/sh"]
    seen, shells = set(), []
    for c in candidates:
        if os.path.exists(c):
            real = os.path.realpath(c)
            key = (real, os.path.basename(c) if os.path.basename(c) == "sh" else "")
            if key not in seen:
                seen.add(key)
                shells.append(c)
    return shells


GIT_ENV = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
}

SCRIPT_BODY = ("#!/bin/sh", "git push")

DIFFERENTIAL = [
    # straight programs
    nl("bash <<'EOF'", "git push", "EOF"),
    nl("bash <<EOF", "git push origin main", "EOF"),
    nl("sh <<'X'", "gi{t..t} pu{s..s}h", "X"),
    nl("cat <<'EOF' | sh", "git push", "EOF"),
    nl("cat <<'EOF' | bash", "git push", "EOF"),
    nl("bash -c \"$(cat <<'EOF'", "git push", "EOF", ')"'),
    nl("eval \"$(cat <<'EOF'", "git push", "EOF", ')"'),
    nl("cat <<EOF", "$(git push)", "EOF"),
    nl("cat <<EOF", "`git push`", "EOF"),
    nl("echo \"$(cat <<EOF", "$(git push)", "EOF", ')"'),
    # write then exec
    nl("cat <<'EOF' > p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("cat > p <<'EOF'", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("tee p <<'EOF'", *SCRIPT_BODY, "EOF", "sh p"),
    nl("cat <<'EOF' > p", "git push", "EOF", "bash p"),
    nl("cat <<'EOF' > p", "git push", "EOF", ". ./p"),
    nl("cat <<'EOF' > p", "git push", "EOF", "source ./p"),
    nl("at now <<'EOF'", "git push", "EOF"),
    nl("batch <<'EOF'", "git push", "EOF"),
    # a plain `cat` that still writes: grouping, subshell, read-write redirect (review MEDIUM-1)
    nl("( cat <<'EOF' ) > p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("{ cat <<'EOF'; } > p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("cat <<'EOF' 1<>p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("cat <<'EOF' >| p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("cat <<'EOF' &> p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("{ cat <<'EOF'", *SCRIPT_BODY, "EOF", "} > p", "chmod +x p && ./p"),
    # a message sink stores the body and a later command runs it (review MEDIUM-2), real git state
    nl("git commit --allow-empty -F - <<'EOF' && cat .git/COMMIT_EDITMSG > p && chmod +x p && ./p",
       *SCRIPT_BODY, "EOF"),
    nl("git commit --allow-empty -F - <<'EOF'", *SCRIPT_BODY, "EOF",
       "git log -1 --format=%B > p && chmod +x p && ./p"),
    nl("git commit --allow-empty -F - <<'EOF'", *SCRIPT_BODY, "EOF",
       "cat .git/COMMIT_EDITMSG > p; chmod +x p; ./p"),
    nl("git commit --allow-empty -F - <<'EOF'", *SCRIPT_BODY, "EOF",
       "sh .git/COMMIT_EDITMSG"),
    nl("git commit --allow-empty -m \"$(cat <<'EOF'", *SCRIPT_BODY, "EOF",
       ')" && git log -1 --format=%B > p && chmod +x p && ./p'),
    # lookalikes that hide a following command
    nl("echo a # <<EOF", "git push", "EOF"),
    nl("echo ${x:-<<EOF }", "git push", "EOF"),
    nl("(cd .)#<<EOF", "git push", "EOF"),
    nl("{ :; }#<<EOF", "git push", "EOF"),
    nl("echo ok;#<<EOF", "git push", "EOF"),
    nl("(( x = 1 << EOF ))", "git push", "EOF"),
    nl("echo $((1<<EOF))", "git push", "EOF"),
    nl("let x=1<<EOF", "git push", "EOF"),
    nl('echo "<<EOF"', "git push", "EOF"),
    nl("echo '<<EOF'", "git push", "EOF"),
    nl("echo \\<<EOF", "git push", "EOF"),
    nl("echo $'\\'' <<EOF", "git push", "EOF"),
    nl("cat <<< x", "git push"),
    nl("cat <<EOF", "EOF ", "git push"),
    nl("cat <<EOF", "eof", "git push", "eof"),
    nl("cat <<'EOF\ngit push\nEOF"),
    # bash 3.2 vs zsh / newer bash disagree about `)` in a body inside $( )
    nl("x=$(cat <<'EOF'", ")", "git push", "EOF", ")"),
    nl("x=`cat <<'EOF'", "`", "git push", "EOF", "`"),
    nl("echo \"$(cat <<'EOF'", "a ) b", "git push", "EOF", ')"'),
    # interpreters
    nl(f"{PY} - <<'EOF'", "import subprocess", "subprocess.run(['git', 'push'])", "EOF"),
    nl(f"{PY} - <<EOF", "import os", "os.system('git push')", "EOF"),
    nl("cat > p.py <<'EOF'", "import subprocess", "subprocess.run(['git', 'push'])", "EOF", f"{PY} p.py"),
    # data cases: nothing transmits, so nothing is required to gate (they are asserted separately)
    nl("git commit --allow-empty -m \"$(cat <<'EOF'", "git push", "EOF", ')"'),
    nl("git commit --allow-empty -F - <<'EOF'", "git push", "EOF"),
    nl("cat <<'EOF'", "git push", "EOF"),
    nl(f"{PY} -I - <<'EOF'", "print([1, 2])", "EOF"),
]

# The subset in which at least one available shell really runs the stored/written script.
MUST_RUN_SOMEWHERE = [
    nl("bash <<'EOF'", "git push", "EOF"),
    nl("cat <<'EOF' > p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("( cat <<'EOF' ) > p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("{ cat <<'EOF'; } > p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("cat <<'EOF' 1<>p", *SCRIPT_BODY, "EOF", "chmod +x p && ./p"),
    nl("git commit --allow-empty -F - <<'EOF' && cat .git/COMMIT_EDITMSG > p && chmod +x p && ./p",
       *SCRIPT_BODY, "EOF"),
    nl("git commit --allow-empty -F - <<'EOF'", *SCRIPT_BODY, "EOF",
       "git log -1 --format=%B > p && chmod +x p && ./p"),
    nl("git commit --allow-empty -m \"$(cat <<'EOF'", *SCRIPT_BODY, "EOF",
       ')" && git log -1 --format=%B > p && chmod +x p && ./p'),
]


def run_under(shell, cmd, workdir, bindir, record):
    """Run `cmd` under `shell` in a fresh git repo in `workdir`; True if a push/send-pack was attempted."""
    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "HOME": str(workdir),
        "ZDOTDIR": str(workdir),
        "TAPGATE_TEST_RECORD": str(record),
        "TAPGATE_HOME": os.environ["TAPGATE_HOME"],  # the conftest guard requires it on every child
        **GIT_ENV,
    }
    subprocess.run([REAL_GIT, "init", "-q"], cwd=workdir, env=env, stdin=subprocess.DEVNULL, capture_output=True)
    try:
        subprocess.run([shell, "-c", cmd], cwd=workdir, env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        pass
    return transmitted(record)


@pytest.fixture(scope="module")
def sandbox(tmp_path_factory):
    root = tmp_path_factory.mktemp("diff")
    bindir = root / "bin"
    bindir.mkdir()
    bodies = {
        "git": STUB_GIT.format(python=PY, transmitting=TRANSMITTING, real=REAL_GIT),
        "at": STUB_AT,
        "batch": STUB_AT,
    }
    for name, body in bodies.items():
        f = bindir / name
        f.write_text(body)
        f.chmod(0o755)
    return root, bindir


def fresh(tmp_path, label):
    work = tmp_path / label
    work.mkdir()
    return work, work.parent / f"{label}.record"


def test_oracle_matches_any_transmitting_subcommand_after_global_options():
    assert subcommand(["push", "origin"]) == "push"
    assert subcommand(["-C", "x", "-c", "a=b", "--no-pager", "send-pack", "o"]) == "send-pack"
    assert subcommand(["--git-dir", "g", "push"]) == "push"
    assert subcommand(["commit", "-m", "push"]) == "commit"
    assert subcommand([]) is None


def test_stub_records_full_argv_models_transmission_and_runs_real_git_otherwise(sandbox, tmp_path):
    root, bindir = sandbox
    work, record = fresh(tmp_path, "w")
    assert not run_under("/bin/sh", "git commit --allow-empty -m 'git push' && git log -1 --format=%s", work, bindir, record)
    lines = [json.loads(l) for l in record.read_text().splitlines()]
    assert lines[0] == ["commit", "--allow-empty", "-m", "git push"]  # full argv, not just the first word
    assert (work / ".git" / "COMMIT_EDITMSG").read_text().strip() == "git push"  # the real git ran
    work2, record2 = fresh(tmp_path, "w2")
    assert run_under("/bin/sh", "git -C . -c a=b push origin main", work2, bindir, record2)
    work3, record3 = fresh(tmp_path, "w3")
    assert run_under("/bin/sh", "git --no-pager send-pack o h", work3, bindir, record3)


@pytest.mark.parametrize("cmd", DIFFERENTIAL)
def test_no_shell_runs_a_push_that_the_policy_lets_through(cmd, sandbox, tmp_path):
    root, bindir = sandbox
    gated = is_gated(cmd)
    ran = {}
    for shell in available_shells():
        work, record = fresh(tmp_path, f"{len(ran)}-{os.path.basename(shell)}")
        ran[shell] = run_under(shell, cmd, work, bindir, record)
    pushing = [s for s, r in ran.items() if r]
    assert gated or not pushing, f"NOT GATED but {pushing} ran a push: {cmd!r}"


@pytest.mark.parametrize("cmd", MUST_RUN_SOMEWHERE)
def test_the_harness_sees_these_flows_really_transmit_so_it_would_notice_a_bypass(cmd, sandbox, tmp_path):
    root, bindir = sandbox
    results = []
    for i, shell in enumerate(available_shells()):
        work, record = fresh(tmp_path, f"{i}-{os.path.basename(shell)}")
        results.append(run_under(shell, cmd, work, bindir, record))
    assert any(results), f"no available shell ran a push for {cmd!r}: the harness cannot detect this class"
    assert is_gated(cmd)


@pytest.mark.skipif(not os.path.exists("/bin/bash"), reason="no /bin/bash")
def test_bash_3_2_really_executes_the_paren_in_body_trick(sandbox, tmp_path):
    version = subprocess.run(["/bin/bash", "--version"], capture_output=True, text=True).stdout
    if "version 3.2" not in version:
        pytest.skip("/bin/bash is not 3.2 here")
    root, bindir = sandbox
    cmd = nl("x=$(cat <<'EOF'", ")", "git push", "EOF", ")")
    work, record = fresh(tmp_path, "b32")
    assert run_under("/bin/bash", cmd, work, bindir, record)  # the dialect difference is real
    assert is_gated(cmd)  # and it is gated
