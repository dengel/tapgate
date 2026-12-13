"""requirements.lock: every dependency pinned to an exact version with sha256 hashes."""

import importlib.metadata as md
import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement

from test_install import FAKE_BASE  # the stub interpreter used by the install rig

REPO = Path(__file__).resolve().parent.parent
LOCK = REPO / "requirements.lock"
INSTALL = REPO / "scripts" / "install.sh"
HASH = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==([0-9][A-Za-z0-9_.!+-]*)$")


def entries():
    """[(name, version, [hashes])] parsed from the lock; fails on any line it does not understand."""
    out = []
    text = LOCK.read_text().replace("\\\n", " ")  # join continuation lines
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        head, *rest = line.split()
        m = PIN.match(head)
        assert m, f"not an exact pin: {raw!r}"
        hashes = [t for t in rest if t.startswith("--hash=")]
        extra = [t for t in rest if not t.startswith("--hash=")]
        assert not extra, f"unexpected tokens on {head}: {extra}"
        out.append((m.group(1).lower().replace("_", "-"), m.group(2), hashes))
    return out


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def test_every_entry_is_an_exact_pin_with_sha256_hashes():
    es = entries()
    assert es, "empty lock"
    for name, version, hashes in es:
        assert hashes, f"{name}=={version} has no hash"
        assert all(HASH.match(h) for h in hashes), f"{name}: malformed hash"
        assert len(set(hashes)) == len(hashes)


def test_lock_has_no_unpinned_urls_or_editables():
    for raw in LOCK.read_text().splitlines():
        line = raw.strip()
        if line.startswith("#") or not line:
            continue
        for bad in ("git+", "http://", "https://", "file:", " @ ", "-e ", "--editable", ">=", "<=", "~=", "!=", "*"):
            assert bad not in line, f"{bad!r} in {raw!r}"
        assert not line.startswith("-r") and not line.startswith("-c")  # no includes
        assert not line.startswith("--index-url") and not line.startswith("--extra-index-url")
        assert not line.startswith("--find-links") and not line.startswith("--trusted-host")


def test_lock_covers_the_declared_dependencies_and_the_build_backend():
    locked = {name for name, _, _ in entries()}
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text())
    declared = [norm(re.match(r"[A-Za-z0-9_.-]+", d).group(0)) for d in pyproject["project"]["dependencies"]]
    build = [norm(re.match(r"[A-Za-z0-9_.-]+", d).group(0)) for d in pyproject["build-system"]["requires"]]
    for name in declared + build:
        assert name in locked, f"{name} is declared but not locked"


def test_locked_versions_satisfy_the_declared_ranges():
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text())
    versions = {name: v for name, v, _ in entries()}
    fido = [d for d in pyproject["project"]["dependencies"] if d.startswith("fido2")][0]
    lo, hi = re.search(r">=([\d.]+),<([\d.]+)", fido).groups()
    major = lambda v: int(v.split(".")[0])
    assert major(lo) <= major(versions["fido2"]) < major(hi)
    setuptools = [d for d in pyproject["build-system"]["requires"] if d.startswith("setuptools")][0]
    assert major(versions["setuptools"]) >= int(re.search(r">=(\d+)", setuptools).group(1))


def test_lock_is_closed_over_the_runtime_dependency_tree():
    # every dependency of every locked distribution that is installed here is itself locked
    locked = {name for name, _, _ in entries()}
    checked = 0
    for name in locked:
        try:
            reqs = md.requires(name) or []
        except md.PackageNotFoundError:
            continue
        checked += 1
        for r in reqs:
            req = Requirement(r)
            if req.marker is not None and not req.marker.evaluate({"extra": ""}):
                continue  # does not apply on this platform / Python (extras are not installed)
            dep = norm(req.name)
            assert dep in locked, f"{name} needs {dep}, which is not in the lock"
    assert checked >= 3  # fido2, cryptography, cffi at least


def test_requirements_in_matches_pyproject():
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text())
    lines = [l.strip() for l in (REPO / "requirements.in").read_text().splitlines()]
    lines = [l for l in lines if l and not l.startswith("#")]
    for dep in pyproject["project"]["dependencies"]:
        assert dep in lines
    for dep in pyproject["build-system"]["requires"]:
        assert dep in lines


def test_lock_header_records_how_it_was_generated():
    head = "\n".join(LOCK.read_text().splitlines()[:8])
    assert "pip-compile" in head and "--generate-hashes" in head


# ---------------------------------------------------------------- the installer refuses without a lock

def stub_checkout(tmp_path, lock_text):
    root = tmp_path / "checkout"
    (root / "scripts").mkdir(parents=True)
    (root / "bin").mkdir()
    for rel in ("pyproject.toml", "bin/tapgate-hook", "scripts/install.sh"):
        (root / rel).write_bytes((REPO / rel).read_bytes())
        (root / rel).chmod(os.stat(REPO / rel).st_mode)
    if lock_text is not None:
        (root / "requirements.lock").write_text(lock_text)
    base = tmp_path / "fakebase"
    base.write_text(FAKE_BASE)
    base.chmod(0o755)
    prefix = tmp_path / "share" / "tapgate"
    log = tmp_path / "log"
    env = {**os.environ, "TAPGATE_PREFIX": str(prefix), "TAPGATE_INSTALL_PYTHON": str(base),
           "FAKE_LOG": str(log), "HOME": str(tmp_path / "home"), "TAPGATE_ALLOW_DIRTY": "1"}
    return root, prefix, log, env


def run_install(root, env):
    return subprocess.run([str(root / "scripts" / "install.sh")], capture_output=True, text=True, env=env, timeout=60)


def test_missing_lock_is_a_refusal_before_anything_is_created(tmp_path):
    root, prefix, log, env = stub_checkout(tmp_path, None)
    p = run_install(root, env)
    assert p.returncode != 0 and "requirements.lock is missing" in p.stderr
    assert "refusing to install unpinned" in p.stderr
    assert not prefix.exists() and not log.exists()  # no venv, no pip


def test_lock_without_any_hashes_is_refused(tmp_path):
    root, prefix, log, env = stub_checkout(tmp_path, "fido2==2.3.0\ncryptography==51.0.1\n")
    p = run_install(root, env)
    assert p.returncode != 0 and "no hashes" in p.stderr
    assert not prefix.exists() and not log.exists()


def test_empty_lock_is_refused(tmp_path):
    root, prefix, log, env = stub_checkout(tmp_path, "")
    assert run_install(root, env).returncode != 0 and not prefix.exists()


def test_real_lock_installs_with_the_stub_and_passes_the_hash_flags(tmp_path):
    root, prefix, log, env = stub_checkout(tmp_path, LOCK.read_text())
    p = run_install(root, env)
    assert p.returncode == 0, p.stderr
    lines = log.read_text().splitlines()
    assert not [l for l in lines if l.startswith("BAD FLAGS")]
    first = [l for l in lines if l.startswith("pip ")][0]
    assert "--require-hashes" in first and "--no-deps" in first and f"-r {root}/requirements.lock" in first


def test_install_script_never_runs_a_bare_unpinned_pip_install():
    text = INSTALL.read_text()
    # each pip invocation is a statement continued over two lines (flags, then the target)
    statements = re.findall(r'"\$dest/venv/bin/python" -m pip install[^|]*?\|\| die', text, flags=re.S)
    assert len(statements) == 2
    locked, package = statements
    assert "--require-hashes" in locked and "--no-deps" in locked and '-r "$lock"' in locked
    assert "--no-deps" in package and "--no-build-isolation" in package and '"$repo"' in package
    assert "-e" not in package.split() and "--editable" not in package


# ---------------------------------------------------------------- docs

def test_readme_explains_how_to_regenerate_the_lock():
    readme = (REPO / "README.md").read_text()
    assert "Regenerating the lock" in readme
    assert "pip-compile --generate-hashes" in readme and "requirements.in" in readme
    assert "--require-hashes" in readme and "--no-build-isolation" in readme
    assert "installed unpinned for now" not in readme  # the old caveat is gone
