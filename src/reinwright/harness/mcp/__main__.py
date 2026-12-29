"""Entrypoint for ``python -m reinwright.harness.mcp``."""

from reinwright.harness.mcp.server import main

if __name__ == "__main__":
    raise SystemExit(main())
