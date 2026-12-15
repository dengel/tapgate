#!/bin/sh
# Disposable repositories for the manual end-to-end run (docs/e2e-checklist.md).
#
#   scripts/e2e_sandbox.sh setup        new temp dir: a bare remote and a clone of it
#   scripts/e2e_sandbox.sh refs DIR     print the refs in DIR's bare remote
#
# It never pushes, installs, enrolls or touches any Claude Code settings. The
# clone's only remote is a local path.

set -eu

die() {
    printf 'e2e_sandbox.sh: %s\n' "$1" >&2
    exit 1
}

# No global or system git config: no signing, hooks or URL rewrites from outside.
g() {
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git \
        -c user.name=tapgate-e2e -c user.email=e2e@example.invalid "$@"
}

case ${1:-} in
setup)
    dir=$(mktemp -d "${TMPDIR:-/tmp}/tapgate-e2e.XXXXXX") || die "mktemp failed"
    dir=$(CDPATH= cd -- "$dir" && pwd -P)
    g init -q -b main "$dir/seed"
    g -C "$dir/seed" commit -q --allow-empty -m initial
    g clone -q --bare "$dir/seed" "$dir/remote.git"
    g clone -q "$dir/remote.git" "$dir/work"
    # one commit the remote does not have, for the pushes to send
    g -C "$dir/work" config user.name tapgate-e2e
    g -C "$dir/work" config user.email e2e@example.invalid
    g -C "$dir/work" commit -q --allow-empty -m "to be pushed"
    printf 'sandbox:  %s\n' "$dir"
    printf 'work in:  %s/work\n' "$dir"
    printf 'new sha:  %s\n' "$(g -C "$dir/work" rev-parse HEAD)"
    printf 'remote refs:\n'
    g -C "$dir/remote.git" for-each-ref --format='  %(objectname) %(refname)'
    ;;
refs)
    [ -n "${2:-}" ] && [ -d "$2/remote.git" ] || die "usage: e2e_sandbox.sh refs SANDBOX_DIR"
    g -C "$2/remote.git" for-each-ref --format='%(objectname) %(refname)'
    ;;
*)
    die "usage: e2e_sandbox.sh setup | refs SANDBOX_DIR"
    ;;
esac
