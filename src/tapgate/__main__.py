import sys

if len(sys.argv) > 1:
    from tapgate.cli import main

    sys.exit(main(sys.argv[1:]))
else:
    from tapgate.hook import cli

    cli()
