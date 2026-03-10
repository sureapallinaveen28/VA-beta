"""Package entrypoint for `python -m vuln_scanner`."""

from .cli import main


if __name__ == "__main__":
    raise SystemExit(main())
