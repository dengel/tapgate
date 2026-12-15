#!/usr/bin/env python3
"""Print the false-prompt rate over the routine-command fixture.

Usage: .venv/bin/python scripts/false_prompt_rate.py

Runs the policy in this checkout. Exits 1 if it disagrees with the pinned
results in tests/routine_commands.py.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from routine_commands import CASES  # noqa: E402
from tapgate.policy import is_gated  # noqa: E402


def main() -> int:
    results = [(case, is_gated(case.command)) for case in CASES]
    unwanted = [(c, got) for c, got in results if not c.intentional]
    false = [c for c, got in unwanted if got]
    wanted = [(c, got) for c, got in results if c.intentional]
    missed = [c for c, got in wanted if not got]
    drift = [c for c, got in results if got != c.prompts]

    print(f"Over this {len(CASES)}-command fixture (hand-picked, not a real-world sample):")
    print(f"  false prompts:  {len(false)}/{len(unwanted)} commands needing no prompt "
          f"({len(false) / len(unwanted):.0%})")
    print(f"  wanted prompts: {len(wanted) - len(missed)}/{len(wanted)}")
    print("\nFalse prompts:")
    for c in false:
        print(f"  {c.command!r}  # {c.note}")
    if drift:
        print("\nDiffers from the fixture:")
        for c in drift:
            print(f"  {c.command!r}  # pinned prompts={c.prompts}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
