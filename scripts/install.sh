#!/bin/sh
# Install tapgate for use as a Claude Code hook. RUN THIS YOURSELF; do not have an agent run it.
#
# Creates ~/.local/share/tapgate/venv, installs this repository into it NON-editably
# (`pip install .`), and copies bin/tapgate-hook to ~/.local/share/tapgate/bin/.
# The hook then runs a frozen copy of the code that an agent editing this checkout
# cannot change. Re-run it to update. It never touches Claude Code settings.
#
# It copies the WORKING TREE, so it refuses to install from a dirty tree, an
# untracked-files tree, or anything that is not a git checkout (uncommitted edits,
# for example by an agent, would otherwise be frozen into the hook). Install from a
# clean, reviewed commit. The installed commit is recorded in $prefix/INSTALLED_FROM.
#
# Environment:
#   TAPGATE_ALLOW_DIRTY=1   install anyway (records "(dirty)" or "unknown")
#   TAPGATE_PREFIX          install location (default: ~/.local/share/tapgate)
#   TAPGATE_INSTALL_PYTHON  interpreter used to create the venv (default: the one the
#                           repo's .venv uses, else python3)
#
# Dependencies come from requirements.lock only: exact versions with sha256 hashes,
# installed with --require-hashes --no-deps. The package itself is then built with
# --no-build-isolation, so its build backend (setuptools) is also the hash-checked
# one from the lock; with build isolation pip would fetch an unpinned setuptools
# outside the hash check. A missing lock is a refusal, never an unpinned install.
# Regenerate the lock as described in README.md.

set -eu

die() {
    printf 'install.sh: %s\n' "$1" >&2
    exit 1
}

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || die "cannot resolve the repository directory"
[ -f "$repo/pyproject.toml" ] && [ -f "$repo/bin/tapgate-hook" ] || die "not a tapgate checkout: $repo"

# Refuse early, before anything is created: no lock means no hash-checked install.
lock=$repo/requirements.lock
[ -f "$lock" ] || die "requirements.lock is missing; refusing to install unpinned dependencies (see README.md, \"Regenerating the lock\")"
grep -q -- '--hash=sha256:' "$lock" || die "requirements.lock contains no hashes; refusing to install"

# --- provenance: what exactly are we about to freeze? ---
allow_dirty=${TAPGATE_ALLOW_DIRTY:-0}
provenance=""
problem=""
if ! command -v git >/dev/null 2>&1; then
    problem="git is not available, so the checkout state cannot be verified"
elif ! git -C "$repo" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    problem="$repo is not a git checkout, so the checkout state cannot be verified"
elif ! top=$(git -C "$repo" rev-parse --show-toplevel 2>/dev/null) || [ "$(CDPATH= cd -- "$top" && pwd -P)" != "$repo" ]; then
    problem="$repo is not the top of a git checkout (it sits inside some other repository), so its state cannot be verified"
elif ! commit=$(git -C "$repo" rev-parse --short HEAD 2>/dev/null) || [ -z "$commit" ]; then
    problem="the checkout has no commit"
elif ! changes=$(git -C "$repo" status --porcelain 2>/dev/null); then
    problem="git status failed, so the checkout state cannot be verified"
elif [ -n "$changes" ]; then
    problem="the working tree has uncommitted or untracked changes (they would be frozen into the hook):
$(printf '%s\n' "$changes" | head -n 10)"
    provenance="$commit (dirty)"
else
    provenance=$commit
fi
if [ -n "$problem" ]; then
    if [ "$allow_dirty" != 1 ]; then
        die "refusing to install: $problem
Install from a clean, reviewed commit, or set TAPGATE_ALLOW_DIRTY=1 to override."
    fi
    printf 'WARNING: installing anyway (TAPGATE_ALLOW_DIRTY=1): %s\n' "$problem" >&2
    [ -n "$provenance" ] || provenance="unknown (not verified)"
fi

dest=${TAPGATE_PREFIX:-${HOME:?HOME is not set}/.local/share/tapgate}
case $dest in
    /*) ;;
    *) die "TAPGATE_PREFIX must be an absolute path: $dest" ;;
esac
case "$dest/" in
    "$repo"/*) die "refusing to install inside the checkout ($repo): the hook must not run code agents can edit" ;;
esac
case "$repo/" in
    "$dest"/*) die "the checkout lives inside the install location ($dest)" ;;
esac

if [ -n "${TAPGATE_INSTALL_PYTHON:-}" ]; then
    base=$TAPGATE_INSTALL_PYTHON
elif [ -x "$repo/.venv/bin/python" ]; then
    # the interpreter the repo venv was made from (symlinks resolved)
    base=$("$repo/.venv/bin/python" -c 'import os, sys; print(os.path.realpath(sys.executable))') ||
        die "cannot query the repo venv python"
else
    base=$(command -v python3) || die "python3 not found; set TAPGATE_INSTALL_PYTHON"
fi
[ -x "$base" ] || die "not an executable interpreter: $base"

mkdir -p "$dest/bin" || die "cannot create $dest"
chmod 700 "$dest"

printf 'Creating %s/venv with %s\n' "$dest" "$base"
"$base" -m venv --clear "$dest/venv" || die "venv creation failed"

printf 'Installing pinned dependencies from requirements.lock (hashes required)\n'
"$dest/venv/bin/python" -m pip install --quiet --no-cache-dir --require-hashes --no-deps \
    -r "$lock" || die "pip install of the locked dependencies failed"

printf 'Installing %s (non-editable, no dependency resolution)\n' "$repo"
"$dest/venv/bin/python" -m pip install --quiet --no-cache-dir --no-deps --no-build-isolation \
    "$repo" || die "pip install failed"

# The installed package must live in the venv, not point back at the checkout.
loc=$("$dest/venv/bin/python" -I -c 'import tapgate; print(tapgate.__file__)') || die "installed package does not import"
case $loc in
    "$dest/venv/"*) ;;
    *) die "tapgate imported from $loc, not from the installed venv" ;;
esac

tmp=$dest/bin/.tapgate-hook.$$
cp "$repo/bin/tapgate-hook" "$tmp" || die "cannot copy the launcher"
chmod 755 "$tmp"
mv -f "$tmp" "$dest/bin/tapgate-hook" || die "cannot install the launcher"

printf '%s\n' "$provenance" > "$dest/.INSTALLED_FROM.$$" || die "cannot write INSTALLED_FROM"
mv -f "$dest/.INSTALLED_FROM.$$" "$dest/INSTALLED_FROM" || die "cannot write INSTALLED_FROM"

printf '\nInstalled commit %s.\n  hook command: %s/bin/tapgate-hook\n' "$provenance" "$dest"
printf '  next: %s/venv/bin/python -I -m tapgate enroll   (your step; touches the key)\n' "$dest"
printf '        then add the hook to your Claude Code settings (see docs/settings.example.json)\n'
