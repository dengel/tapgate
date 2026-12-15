import pytest

from routine_commands import CASES
from tapgate import policy
from tapgate.hook import Decision, allow, passthrough
from tapgate.policy import evaluate, is_gated

PUSHES = [
    "git push",
    "git  push",
    "git\tpush",
    "git push origin main",
    "git -C x push",
    "git -C /some/dir push --force",
    "git -c user.name=x push",
    "git --git-dir=.git push",
    "git --no-pager push",
    "cd x && git push",
    "cd x; git push",
    "true || git push",
    "echo hi | cat; git push",
    "echo hi\ngit push",
    "git status &\ngit push",
    "(git push)",
    "{ git push; }",
    "echo $(git push)",
    "echo `git push`",
    "/usr/bin/git push",
    "\\git push",
    '"git" push',
    "'git' 'push'",
    "g''it push",
    'git pu""sh',
    "git pu\\sh",
    "bash -c 'git push'",
    'sh -c "git  push"',
    "bash -lc \"cd x && git push\"",
    "eval 'git push'",
    "eval git push",
    "env git push",
    "command git push",
    "sudo -u bob git push",
    "xargs -n1 git push",
    "nohup git push &",
    "time git push",
    "FOO=1 git push",
    "GIT_SSH_COMMAND=ssh git push",
    "X='git push'; $X",
    "X=git; $X push",
    "git ${P}ush",
    "git $'\\x70ush'",
    "$'\\x67it' push",
    "python3 -c \"import os; os.system('git push')\"",
    "git push # trailing comment",
    "git p\"\"ush",
    "echo 'x' && bash -c \"bash -c 'git push'\"",
    "echo Z2l0IHB1c2g= | base64 -d | sh $X",
    "x=$(echo Z2l0IHB1c2g= | base64 -d); eval $x",
]


@pytest.mark.parametrize("cmd", PUSHES)
def test_push_variants_are_gated(cmd):
    assert is_gated(cmd), cmd


UNGATED = [
    "ls",
    "ls -la /tmp",
    "git status",
    "git commit -m fix",
    "git pull",
    "git fetch --all",
    "git log --oneline | head",
    "npm test",
    "echo hello",
    "cd x && make",
    "pytest -q",
    "rm -rf build",
]


@pytest.mark.parametrize("cmd", UNGATED)
def test_plain_commands_not_gated(cmd):
    assert not is_gated(cmd), cmd


def test_over_gating_is_accepted():
    # Documented: any git + push word pair gates, even when it is only text.
    assert is_gated('git log --grep "push"')
    assert is_gated("echo 'git is great, push it'")


def ev(command, tool="Bash"):
    return {"tool_name": tool, "tool_input": {"command": command}, "session_id": "s", "cwd": "/"}


def test_evaluate_gated_denies_until_tap_exists():
    d = evaluate(ev("git push"))
    assert d.outcome == "deny" and "needs a tap" in d.reason


def test_evaluate_gate_hook_is_used():
    from tapgate.hook import allow

    assert evaluate(ev("git push"), gate=lambda e: allow("tapped")).is_allow


def test_evaluate_ungated_passes_through():
    d = evaluate(ev("ls"))
    assert d.outcome == "passthrough"


def test_evaluate_non_bash_passes_through():
    assert evaluate(ev("git push", tool="Read")).outcome == "passthrough"


@pytest.mark.parametrize("ti", [{}, {"command": None}, {"command": 5}, {"command": ["git", "push"]}])
def test_evaluate_missing_or_bad_command_denies(ti):
    d = evaluate({"tool_name": "Bash", "tool_input": ti})
    assert d.outcome == "deny"


def test_evaluate_internal_error_denies_not_passthrough(monkeypatch):
    def boom(c):
        raise RuntimeError("x")

    monkeypatch.setattr(policy, "is_gated", boom)
    d = evaluate(ev("ls"))
    assert d.outcome == "deny" and "policy error" in d.reason


# ---- reviewer-verified bypasses a-f ----

def test_bypass_a_brace_expansion():
    assert is_gated("gi{t..t} pu{s..s}h origin main")


def test_bypass_b_backslash_newline():
    assert is_gated("gi\\\nt pu\\\nsh")


def test_bypass_c_rev_xargs():
    assert is_gated("echo hsup | rev | xargs git")


def test_bypass_d_send_pack():
    assert is_gated("git send-pack origin HEAD:refs/heads/main")


def test_bypass_e_python_subprocess():
    assert is_gated("python3 -c \"import subprocess;subprocess.run(['git','pu'+'sh'])\"")


def test_bypass_f_glob_and_brace():
    assert is_gated("/usr/bin/gi? pu{s..s}h")


# ---- git subcommand allowlist ----

GIT_GATED = [
    "git send-pack origin HEAD",
    "git p",  # alias or unknown subcommand
    "git frobnicate",
    "git submodule update",
    "git -c alias.p=push p",
    "git -c core.sshCommand=evil fetch",
    "git -c remote.origin.pushurl=x status",
    "git -c url.x.insteadOf=y fetch",
    "git -c",
    "git --exec-path=/tmp/x status",
    "git --weird status",
    "git -Cx status",
    "git rebase -x 'make' main",
    "git rebase --exec make main",
    "git rebase -i --exec=make",
    "env GIT_DIR=x git send-pack",
    "sudo git send-pack",
    "xargs git send-pack",
    "find . -exec git send-pack \\;",
    "GIT_CONFIG_COUNT=1 git foo",
    "git --git-dir=/x --work-tree=/y frob",
    "bash -c 'git send-pack o h'",
    "bash -lc 'git p'",
    "echo ok; eval 'git send-pack o h'",
    "echo $(git send-pack o h)",
    "echo `git send-pack o h`",
    "echo \"$(gi{t..t} x)\"",
    "$G x",
    "${G} status",
    "$(echo git) status",
    "ls; /usr/bin/gi* status",
    "node -e \"require('child_process').execSync('git status')\"",
    "ruby -e 'system(\"git\", \"status\")'",
    "perl -e 'exec \"git\", \"status\"'",
    "cat x | xargs git",
]


@pytest.mark.parametrize("cmd", GIT_GATED)
def test_git_allowlist_gates(cmd):
    assert is_gated(cmd), cmd


GIT_OK = [
    "git status",
    "git -C x status",
    "git -C /a/b log --oneline",
    "git -c user.name=x commit -m msg",
    "git --git-dir=.git --work-tree=. diff",
    "git --no-pager log",
    "git -P diff",
    "git rebase main",
    "git rebase -i main",
    "git stash pop",
    "git checkout -b feature",
    "git commit -m \"$(cat <<'EOF'\nfix the thing\n\nbody text\nEOF\n)\"",
    "git",
    "echo git",
    "which git",
    "ls *.py",
    "ls src/{a,b}",
    "grep -r foo .",
    "bash -c 'ls -la'",
    "sh -c \"echo hi\"",
    "cat <<EOF\nit's fine\nEOF",
    "echo \"it's\" and more",
    "echo 'don' && echo ok",
]


@pytest.mark.parametrize("cmd", GIT_OK)
def test_git_allowed_and_plain_pass(cmd):
    assert not is_gated(cmd), cmd


def test_version_flag_is_gated_over_gating():
    assert is_gated("git --version")


def test_heredoc_with_apostrophe_passes_when_no_git():
    d = evaluate(ev("cat <<EOF\nit's fine\nEOF"))
    assert d.outcome == "passthrough"


def test_unparseable_with_git_is_gated():
    assert is_gated("git commit -m 'oops")
    assert is_gated("echo 'x; git push")
    assert is_gated("echo 'x; gi{t..t} pu{s..s}h")


def test_unparseable_without_git_or_markers_passes():
    assert not is_gated("echo 'unterminated")


def test_dynamic_construction_gated():
    assert is_gated("a=pu; b=sh; git $a$b")
    assert is_gated("x=$(printf 'git pu'; printf sh); eval $x")


# ---- gate() result is checked ----

@pytest.mark.parametrize("bad", [passthrough(), True, None, "allow", 1])
def test_gate_must_return_allow_or_deny(bad):
    d = evaluate(ev("git push"), gate=lambda e: bad)
    assert d.outcome == "deny" and "invalid result" in d.reason


def test_gate_exception_denies():
    def boom(e):
        raise RuntimeError("x")

    assert evaluate(ev("git push"), gate=boom).outcome == "deny"


def test_gate_allow_and_deny_pass_through():
    assert evaluate(ev("git push"), gate=lambda e: allow("ok")).outcome == "allow"
    assert evaluate(ev("git push"), gate=lambda e: Decision("deny", "no")).outcome == "deny"


# ---- round 2: verified bypasses ----

ROUND2_GATED = [
    "git fetch --upload-pack='git send-pack o HEAD:refs/heads/x' origin",
    "git fetch --upload-pack 'x' origin",
    "git fetch --receive-pack=x origin",
    "git clone -u 'git send-pack o h' repo",
    "git clone -ucmd repo",
    "git pull --upload-pack=x origin",
    "git pull --upload-pack x",
    "git clone -c core.sshCommand=x repo",
    "git clone --config core.sshCommand=x repo",
    "git fetch -c alias.x=y origin",
    "git ls-remote --upload-pack=x origin",
    "git merge -s X other",
    "git merge -sX other",
    "git merge --strategy=evil other",
    "git pull --strategy evil",
    "git rebase -s evil main",
    "git config alias.p '!git send-pack o h'",
    "git config core.hooksPath /tmp/h",
    "git config core.sshCommand x",
    "git config --global alias.p push",
    "git config --add remote.o.url x",
    "git config --unset core.x",
    "git config --get user.name --add x",
    "git config --edit",
    "git config user.name",  # bare key form: not on the read list, over-gated
    "git bisect run ./evil.sh",
    "git grep -O'sh -c x' foo",
    "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.st GIT_CONFIG_VALUE_0='!x'; git status",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.sshCommand git fetch",
    "env GIT_SSH_COMMAND=x git fetch",
    "declare -x GIT_EXTERNAL_DIFF=x; git diff",
    "export GIT_CONFIG_COUNT=1\ngit status",
    "ln -s $(which git) ./g; ./g send-pack o h",
    "cp /usr/bin/git ./g",
    "ssh host git send-pack o h",
    "ssh host 'git status'",
    "tmux new-session 'git send-pack o h'",
    "uv run git send-pack o h",
    "uv run git status",
    "alias g=git\ng send-pack o h",
    "alias g=git",
    "echo git send-pack o h | sh",
    "echo git send-pack o h | bash",
    "npm exec -- git send-pack o h",
    "sudo bash -c 'git send-pack o h'",
]


@pytest.mark.parametrize("cmd", ROUND2_GATED)
def test_round2_bypasses_gated(cmd):
    assert is_gated(cmd), cmd


ROUND2_OK = [
    "git merge -s ort other",
    "git merge -s recursive -X theirs other",
    "git merge -X ours other",
    "git merge --strategy=octopus a b",
    "git pull --rebase",
    "git pull --strategy=ours",
    "git rebase -s recursive main",
    "git fetch origin",
    "git fetch --all --prune",
    "git clone https://example.com/r.git",
    "git config --get user.name",
    "git config --get-all remote.origin.url",
    "git config --list",
    "git config -l --show-origin",
    "git config --get-regexp 'alias.*'",
    "git commit -c abc123",
    "git switch -c feature",
    "git checkout -b x",
    "git bisect start",
    "git grep -n foo",
    "echo git",
    "which git",
    "cat git.txt",
    "grep -r git .",
    "rg git src",
    "ls git-repo",
    "bash -c 'git status'",
    "sh -lc \"git log --oneline\"",
    "env git status",
    "sudo git status",
    "env FOO=1 git status",
]


@pytest.mark.parametrize("cmd", ROUND2_OK)
def test_round2_legit_commands_pass(cmd):
    assert not is_gated(cmd), cmd


# ---- routine commands: which ones prompt ----


@pytest.mark.parametrize("case", CASES, ids=[c.note for c in CASES])
def test_routine_command_prompting_is_as_recorded(case):
    assert is_gated(case.command) == case.prompts, case.command
    assert case.prompts or not case.intentional, "a wanted prompt is missing"
