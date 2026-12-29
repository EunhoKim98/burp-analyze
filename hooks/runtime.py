"""Portable CLI/MCP launcher. Paths and JSON arguments support Unicode/spaces."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from burp_runtime.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())
