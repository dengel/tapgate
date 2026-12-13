"""scripts/install.sh with a stub interpreter: no network, no real venv, nothing outside tmp."""

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
INSTALL = REPO / "scripts" / "install.sh"

FAKE_BASE = """#!/bin/sh
# stand-in for the base interpreter: only `-m venv [--clear] DIR`
[ "$1" = "-m" ] && [ "$2" = "venv" ] || exit 9
shift 2
clear=0
if [ "$1" = "--clear" ]; then clear=1; shift; fi
d=$1
echo "venv $clear $d" >> "$FAKE_LOG"
if [ "$clear" = 1 ]; then rm -rf "$d"; fi
mkdir -p "$d/bin"
cat > "$d/bin/python" <<'PY'
#!/bin/sh
here=$(cd "$(dirname "$0")/.." && pwd -P)
case "$*" in
  "-m pip install"*)
    echo "pip $*" >> "$FAKE_LOG"
    # the stub pip asserts the flags that keep the install hash-checked
    has() { case " $* " in *" $WANT "*) return 0 ;; esac; return 1; }
    case " $* " in
      *" -r "*)
        phase=lock
        for WANT in --require-hashes --no-deps; do has "$@" || { echo "BAD FLAGS lock: missing $WANT" >> "$FAKE_LOG"; exit 7; }; done ;;
      *)
        phase=pkg
        for WANT in --no-deps --no-build-isolation; do has "$@" || { echo "BAD FLAGS pkg: missing $WANT" >> "$FAKE_LOG"; exit 7; }; done
        for WANT in -e --editable; do has "$@" && { echo "BAD FLAGS pkg: editable" >> "$FAKE_LOG"; exit 7; }; done ;;
    esac
    case "$FAKE_PIP_FAIL" in 1) exit 1 ;; "$phase") exit 1 ;; esac
    exit 0 ;;
  "-I -c"*)
    if [ -n "$FAKE_IMPORT_FROM" ]; then echo "$FAKE_IMPORT_FROM"; else echo "$here/lib/tapgate/__init__.py"; fi
    exit 0 ;;
esac
exit 9
PY
chmod 755 "$d/bin/python"
"""


@pytest.fixture
def rig(tmp_path):
    base = tmp_path / "fakebase"
    base.write_text(FAKE_BASE)
    base.chmod(0o755)
    prefix = tmp_path / "share" / "tapgate"
    log = tmp_path / "log"
    # The dev checkout is usually dirty while tests run; provenance has its own tests below.
    env = {**os.environ, "TAPGATE_PREFIX": str(prefix), "TAPGATE_INSTALL_PYTHON": str(base),
           "FAKE_LOG": str(log), "HOME": str(tmp_path / "home"), "TAPGATE_ALLOW_DIRTY": "1"}
    return prefix, log, env


def run(env, **extra):
    return subprocess.run([str(INSTALL)], capture_output=True, text=True, env={**env, **extra}, timeout=60)


def test_install_is_executable_posix_sh():
    assert INSTALL.read_text().startswith("#!/bin/sh\n")
    assert os.stat(INSTALL).st_mode & stat.S_IXUSR
    assert subprocess.run(["sh", "-n", str(INSTALL)]).returncode == 0


def test_installs_non_editable_and_copies_the_launcher(rig):
    prefix, log, env = rig
    p = run(env)
    assert p.returncode == 0, p.stderr
    lines = log.read_text().splitlines()
    assert lines[0] == f"venv 1 {prefix}/venv"  # --clear: a clean venv every time
    assert not [l for l in lines if l.startswith("BAD FLAGS")], lines
    pip = [l for l in lines if l.startswith("pip ")]
    assert len(pip) == 2  # first the hash-checked dependencies, then the package itself
    assert "--require-hashes" in pip[0] and "--no-deps" in pip[0]
    assert pip[0].endswith(f"-r {REPO}/requirements.lock")
    assert "--no-deps" in pip[1] and "--no-build-isolation" in pip[1]
    assert pip[1].endswith(str(REPO))  # installs the repo checkout, non-editable
    assert " -e" not in pip[1] and "--editable" not in pip[1]
    assert "--require-hashes" not in pip[1]  # the package has no hash; its deps were checked above
    launcher = prefix / "bin" / "tapgate-hook"
    assert launcher.read_bytes() == (REPO / "bin" / "tapgate-hook").read_bytes()
    assert stat.S_IMODE(os.stat(launcher).st_mode) == 0o755
    assert stat.S_IMODE(os.stat(prefix).st_mode) == 0o700
    assert f"{prefix}/bin/tapgate-hook" in p.stdout


def test_install_is_idempotent_and_reinstall_updates_the_launcher(rig):
    prefix, log, env = rig
    assert run(env).returncode == 0
    launcher = prefix / "bin" / "tapgate-hook"
    launcher.write_text("#!/bin/sh\necho stale\n")  # an old/tampered copy
    launcher.chmod(0o700)
    assert run(env).returncode == 0
    assert launcher.read_bytes() == (REPO / "bin" / "tapgate-hook").read_bytes()
    assert stat.S_IMODE(os.stat(launcher).st_mode) == 0o755
    assert log.read_text().count("venv 1") == 2
    assert not list((prefix / "bin").glob(".tapgate-hook.*"))  # no temp files left


def test_pip_failure_fails_the_install_and_leaves_no_new_launcher(rig):
    prefix, log, env = rig
    p = run(env, FAKE_PIP_FAIL="1")
    assert p.returncode != 0 and "locked dependencies failed" in p.stderr
    assert not (prefix / "bin" / "tapgate-hook").exists()
    p = run(env, FAKE_PIP_FAIL="pkg")  # the dependencies install, the package build fails
    assert p.returncode != 0 and "pip install failed" in p.stderr
    assert not (prefix / "bin" / "tapgate-hook").exists()


def test_failed_update_keeps_the_previous_launcher_file(rig):
    prefix, log, env = rig
    assert run(env).returncode == 0
    before = (prefix / "bin" / "tapgate-hook").read_bytes()
    assert run(env, FAKE_PIP_FAIL="1").returncode != 0
    assert (prefix / "bin" / "tapgate-hook").read_bytes() == before  # not half-written


def test_package_imported_from_outside_the_venv_is_rejected(rig):
    prefix, log, env = rig
    p = run(env, FAKE_IMPORT_FROM=str(REPO / "src" / "tapgate" / "__init__.py"))
    assert p.returncode != 0 and "not from the installed venv" in p.stderr
    assert not (prefix / "bin" / "tapgate-hook").exists()


@pytest.mark.parametrize("where", ["repo", "repo_sub"])
def test_refuses_to_install_inside_the_checkout(rig, where):
    prefix, log, env = rig
    target = REPO if where == "repo" else REPO / "build" / "x"
    p = run(env, TAPGATE_PREFIX=str(target))
    assert p.returncode != 0 and "refusing" in p.stderr
    assert not log.exists()  # nothing was run


def test_refuses_when_the_checkout_is_inside_the_prefix(rig):
    prefix, log, env = rig
    p = run(env, TAPGATE_PREFIX=str(REPO.parent))
    assert p.returncode != 0 and "inside the install location" in p.stderr


def test_relative_prefix_is_refused(rig):
    prefix, log, env = rig
    p = run(env, TAPGATE_PREFIX="relative/dir")
    assert p.returncode != 0 and "absolute" in p.stderr


def test_missing_interpreter_override_is_refused(rig, tmp_path):
    prefix, log, env = rig
    p = run(env, TAPGATE_INSTALL_PYTHON=str(tmp_path / "nope"))
    assert p.returncode != 0 and "not an executable interpreter" in p.stderr


def test_default_prefix_is_under_home_and_never_the_repo(rig, tmp_path):
    prefix, log, env = rig
    env = {k: v for k, v in env.items() if k != "TAPGATE_PREFIX"}
    p = run(env)
    assert p.returncode == 0, p.stderr
    assert (tmp_path / "home" / ".local" / "share" / "tapgate" / "bin" / "tapgate-hook").exists()


def test_default_interpreter_is_the_one_the_repo_venv_uses():
    text = INSTALL.read_text()
    assert '"$repo/.venv/bin/python"' in text and "os.path.realpath(sys.executable)" in text


def test_installed_launcher_resolves_the_installed_venv(rig):
    prefix, log, env = rig
    assert run(env).returncode == 0
    # a fake venv python placed where the installed launcher looks for it
    py = prefix / "venv" / "bin" / "python"
    py.write_text('#!/bin/sh\nprintf "ran-installed\\n"\n')
    py.chmod(0o755)
    e = {k: v for k, v in os.environ.items() if k != "TAPGATE_PYTHON"}
    p = subprocess.run([str(prefix / "bin" / "tapgate-hook")], input="{}", capture_output=True, text=True, env=e, timeout=30)
    assert p.returncode == 0 and p.stdout == "ran-installed\n"


# ---- provenance: install only a clean, known commit ----

GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True,
                          env={**os.environ, **GIT_ENV}).stdout.strip()


@pytest.fixture
def checkout(tmp_path, rig):
    """A tiny committed git checkout holding the files install.sh needs."""
    root = tmp_path / "checkout"
    (root / "scripts").mkdir(parents=True)
    (root / "bin").mkdir()
    for rel in ("pyproject.toml", "requirements.lock", "bin/tapgate-hook", "scripts/install.sh"):
        (root / rel).write_bytes((REPO / rel).read_bytes())
        (root / rel).chmod(os.stat(REPO / rel).st_mode)
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "init")
    prefix, log, env = rig
    env = {k: v for k, v in env.items() if k != "TAPGATE_ALLOW_DIRTY"}
    env.update(GIT_ENV)
    return root, prefix, log, env


def run_from(root, env, **extra):
    return subprocess.run([str(root / "scripts" / "install.sh")], capture_output=True, text=True,
                          env={**env, **extra}, timeout=60)


def test_clean_commit_installs_and_records_the_commit(checkout):
    root, prefix, log, env = checkout
    short = git(root, "rev-parse", "--short", "HEAD")
    p = run_from(root, env)
    assert p.returncode == 0, p.stderr
    assert (prefix / "INSTALLED_FROM").read_text() == short + "\n"
    assert f"Installed commit {short}" in p.stdout
    assert stat.S_IMODE(os.stat(prefix / "INSTALLED_FROM").st_mode) in (0o644, 0o600)


def test_reinstall_updates_installed_from(checkout):
    root, prefix, log, env = checkout
    assert run_from(root, env).returncode == 0
    first = (prefix / "INSTALLED_FROM").read_text()
    (root / "NOTES.txt").write_text("x")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "second")
    assert run_from(root, env).returncode == 0
    second = (prefix / "INSTALLED_FROM").read_text()
    assert second == git(root, "rev-parse", "--short", "HEAD") + "\n" and second != first


def test_modified_tracked_file_is_refused(checkout):
    root, prefix, log, env = checkout
    (root / "bin" / "tapgate-hook").write_text("#!/bin/sh\nexit 0\n")  # an agent's edit
    p = run_from(root, env)
    assert p.returncode != 0 and "uncommitted" in p.stderr and "bin/tapgate-hook" in p.stderr
    assert "clean, reviewed commit" in p.stderr
    assert not prefix.exists() and not log.exists()  # nothing was created or run


def test_untracked_file_is_refused(checkout):
    root, prefix, log, env = checkout
    (root / "evil.py").write_text("x")
    p = run_from(root, env)
    assert p.returncode != 0 and "untracked" in p.stderr and not prefix.exists()


def test_staged_but_uncommitted_change_is_refused(checkout):
    root, prefix, log, env = checkout
    (root / "pyproject.toml").write_text((root / "pyproject.toml").read_text() + "\n# edit\n")
    git(root, "add", "-A")
    assert run_from(root, env).returncode != 0 and not prefix.exists()


def test_ignored_files_do_not_count_as_dirty(checkout):
    root, prefix, log, env = checkout
    (root / ".gitignore").write_text("build/\n*.egg-info/\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "ignore")
    (root / "build").mkdir()
    (root / "build" / "junk").write_text("x")
    assert run_from(root, env).returncode == 0


def test_dirty_override_installs_and_records_dirty(checkout):
    root, prefix, log, env = checkout
    (root / "evil.py").write_text("x")
    short = git(root, "rev-parse", "--short", "HEAD")
    p = run_from(root, env, TAPGATE_ALLOW_DIRTY="1")
    assert p.returncode == 0, p.stderr
    assert "WARNING" in p.stderr and "TAPGATE_ALLOW_DIRTY=1" in p.stderr
    assert (prefix / "INSTALLED_FROM").read_text() == f"{short} (dirty)\n"


@pytest.mark.parametrize("value", ["0", "", "yes", "true", "2"])
def test_only_exactly_1_overrides(checkout, value):
    root, prefix, log, env = checkout
    (root / "evil.py").write_text("x")
    assert run_from(root, env, TAPGATE_ALLOW_DIRTY=value).returncode != 0


def test_not_a_git_checkout_is_refused_then_overridable(tmp_path, rig):
    prefix, log, env = rig
    env = {k: v for k, v in env.items() if k != "TAPGATE_ALLOW_DIRTY"}
    root = tmp_path / "plain"
    (root / "scripts").mkdir(parents=True)
    (root / "bin").mkdir()
    for rel in ("pyproject.toml", "requirements.lock", "bin/tapgate-hook", "scripts/install.sh"):
        (root / rel).write_bytes((REPO / rel).read_bytes())
        (root / rel).chmod(os.stat(REPO / rel).st_mode)
    p = run_from(root, env)
    assert p.returncode != 0 and "not a git checkout" in p.stderr and not prefix.exists()
    p = run_from(root, env, TAPGATE_ALLOW_DIRTY="1")
    assert p.returncode == 0, p.stderr
    assert (prefix / "INSTALLED_FROM").read_text() == "unknown (not verified)\n"


def test_a_subdirectory_of_some_other_repo_is_not_a_verified_checkout(checkout, tmp_path):
    # a copy placed inside an unrelated git repo must not borrow that repo's clean status
    root, prefix, log, env = checkout
    inner = root / "vendor" / "tapgate"
    (inner / "scripts").mkdir(parents=True)
    (inner / "bin").mkdir()
    for rel in ("pyproject.toml", "requirements.lock", "bin/tapgate-hook", "scripts/install.sh"):
        (inner / rel).write_bytes((REPO / rel).read_bytes())
        (inner / rel).chmod(os.stat(REPO / rel).st_mode)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "vendored")
    p = run_from(inner, env)
    assert p.returncode != 0 and "top of a git checkout" in p.stderr


def test_git_missing_is_refused_then_overridable(checkout, tmp_path):
    root, prefix, log, env = checkout
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("dirname", "mkdir", "chmod", "cp", "mv", "rm", "head", "cat", "readlink", "grep"):
        found = subprocess.run(["sh", "-c", f"command -v {name}"], capture_output=True, text=True).stdout.strip()
        if found:
            (tools / name).symlink_to(found)
    nogit = {**env, "PATH": str(tools)}
    p = run_from(root, nogit)
    assert p.returncode != 0 and "git is not available" in p.stderr and not prefix.exists()
    p = run_from(root, nogit, TAPGATE_ALLOW_DIRTY="1")
    assert p.returncode == 0, p.stderr
    assert (prefix / "INSTALLED_FROM").read_text() == "unknown (not verified)\n"


def test_git_failure_is_refused(checkout, tmp_path):
    root, prefix, log, env = checkout
    bindir = tmp_path / "failgit"
    bindir.mkdir()
    (bindir / "git").write_text("#!/bin/sh\nexit 1\n")
    (bindir / "git").chmod(0o755)
    p = run_from(root, env, PATH=f"{bindir}:{env['PATH']}")
    assert p.returncode != 0 and "not a git checkout" in p.stderr


def test_the_real_repo_installs_only_from_a_clean_tree_without_override(rig):
    prefix, log, env = rig
    env = {k: v for k, v in env.items() if k != "TAPGATE_ALLOW_DIRTY"}
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    p = run(env)
    if dirty:
        assert p.returncode != 0 and "uncommitted" in p.stderr and not prefix.exists()
    else:
        assert p.returncode == 0, p.stderr
