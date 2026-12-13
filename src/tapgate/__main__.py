import sys

args = sys.argv[1:]
if args == ["hook"]:
    from tapgate.hook import cli

    cli()
elif not args:
    # Bare `python -m tapgate` is not a hook invocation any more: be explicit.
    sys.stderr.write(
        "usage: python -m tapgate {hook,enroll,status} ...\n"
        "tapgate: the hook is started as `python -I -m tapgate hook` (see bin/tapgate-hook)\n"
    )
    sys.exit(2)
else:
    from tapgate.cli import main

    sys.exit(main(args))
