"""Human-run subcommands: `python -m tapgate enroll [--overwrite]` and `status`.

`python -I -m tapgate hook` is the hook (see __main__ and bin/tapgate-hook). These commands
are run by the user in a terminal, never by the hook.
"""

from __future__ import annotations

import argparse
import sys
from typing import Callable, TextIO

from tapgate import fido
from tapgate.fido import FidoError, Store

USAGE_ERROR = 2


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        self.print_usage(self._stderr)
        self._stderr.write(f"tapgate: {message}\n")
        raise SystemExit(USAGE_ERROR)


def _parser(err: TextIO) -> _Parser:
    p = _Parser(prog="python -m tapgate", description="YubiKey/FIDO2 approval for Claude Code hooks")
    p._stderr = err  # type: ignore[attr-defined]
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)
    e = sub.add_parser("enroll", help="create and store the credential (asks for a touch)")
    e.add_argument("--overwrite", action="store_true", help="replace an existing credential")
    sub.add_parser("status", help="show whether a credential is enrolled (does not touch the key)")
    sub.add_parser("hook", help="run as a PreToolUse hook; started by bin/tapgate-hook, not by hand")
    for sp in sub.choices.values():
        sp._stderr = err  # type: ignore[attr-defined]
    return p


def main(
    argv: list[str],
    auth_factory: Callable[[], fido.Authenticator] | None = None,
    store: Store | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    try:
        args = _parser(err).parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else USAGE_ERROR
    if args.command == "hook":
        err.write("tapgate: the hook is started as `python -I -m tapgate hook` (see bin/tapgate-hook)\n")
        return USAGE_ERROR
    st = store or Store()
    if args.command == "status":
        return _status(st, out)
    return _enroll(st, auth_factory or fido.open_authenticator, args.overwrite, out, err)


def _status(store: Store, out: TextIO) -> int:
    out.write(f"store:      {store.root}\n")
    try:
        cred = store.load_credential()
        counter = store.load_counter()
    except FidoError as exc:
        out.write(f"enrolled:   no ({exc})\n")
        return 1
    out.write("enrolled:   yes\n")
    out.write(f"rpId:       {fido.RP_ID}\n")
    out.write(f"credential: {cred.credential_id.hex()[:8]}...\n")
    out.write(f"signCount:  {counter}\n")
    return 0


def _enroll(store: Store, auth_factory: Callable[[], fido.Authenticator], overwrite: bool,
            out: TextIO, err: TextIO) -> int:
    if not overwrite and store.credential_path.exists():
        err.write("tapgate: a credential is already enrolled; use --overwrite to replace it\n")
        return 1
    if overwrite and store.credential_path.exists():
        out.write("Replacing the existing credential (the old one stops working for tapgate).\n")
    out.write("Touch your security key to enroll...\n")
    out.flush()
    try:
        cred = fido.enroll(auth_factory(), store, overwrite=overwrite)
        counter = store.load_counter()
    except FidoError as exc:
        err.write(f"tapgate: enrollment failed: {exc}\n")
        return 1
    out.write(f"Enrolled credential {cred.credential_id.hex()[:8]}... (signCount {counter}).\n")
    out.write(f"Stored in {store.root}\n")
    return 0
