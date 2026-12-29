from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import PROXY_URL, __version__
from .engine import Engine
from .policy import PolicyError
from .protocol import serve, tools_list, validate_call
from .store import initialize


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evidence-led burp-analyze local runtime")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init")
    init.add_argument("--project", required=True)
    init.add_argument("--config", required=True, help="JSON project configuration; fixed proxy cannot be overridden")
    sub.add_parser("tools")
    for command in ["call", "mcp", "recover"]:
        p = sub.add_parser(command)
        p.add_argument("--project", required=True)
        if command == "call":
            p.add_argument("tool")
            p.add_argument("--args-file", help="JSON arguments file; use - for stdin")
    args = parser.parse_args(argv)
    engine = None
    try:
        if args.command == "tools":
            result = tools_list()
        elif args.command == "init":
            result = initialize(args.project, json.loads(Path(args.config).read_text(encoding="utf-8")))
        else:
            engine = Engine(args.project)
            if args.command == "mcp":
                serve(engine)
                return 0
            if args.command == "recover":
                result = engine.recover()
            else:
                data = json.loads(sys.stdin.read() if args.args_file == "-" else Path(args.args_file).read_text(encoding="utf-8")) if args.args_file else {}
                validate_call(args.tool, data)
                result = engine.call(args.tool, data)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc) if isinstance(exc, (PolicyError, FileExistsError)) else f"{type(exc).__name__}: operation failed", "proxy": PROXY_URL}, ensure_ascii=False))
        return 1
    finally:
        if engine:
            engine.close()


if __name__ == "__main__":
    raise SystemExit(main())
