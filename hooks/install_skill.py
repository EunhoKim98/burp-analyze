"""Install a Codex/Claude skill entry point referencing this checkout."""
from __future__ import annotations
import argparse
import os
from pathlib import Path


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target',choices=['codex','claude','both'],default='both')
    parser.add_argument('--force',action='store_true',help='Replace an existing entry point')
    args=parser.parse_args(argv)
    root=Path(__file__).resolve().parents[1]
    roots=[]
    if args.target in {'codex','both'}:roots.append(Path.home()/'.agents/skills/burp-analyze')
    if args.target in {'claude','both'}:roots.append(Path.home()/'.claude/skills/burp-analyze')
    files=[folder/'SKILL.md' for folder in roots]
    if not args.force and any(p.exists() for p in files):
        parser.error('Entry point exists; review it and use --force to replace it.')
    content='---\nname: burp-analyze\ndescription: Burp evidence, JavaScript and HTTP-history vulnerability hypothesis analysis.\n---\n\nRead and follow the source skill: '+str(root/'SKILL.md')+'\nThen read ADVISORY.md and agents/REASONING.md in that checkout.\nUse '+str(root/'hooks/runtime.py')+' for all runtime operations.\nTarget proxy remains http://127.0.0.1:8888.\n'
    for folder,path in zip(roots,files):
        folder.mkdir(parents=True,exist_ok=True)
        with path.open('w' if args.force else 'x',encoding='utf-8') as f:f.write(content)
        os.chmod(path,0o600)
        print(path)
    return 0


if __name__=='__main__':raise SystemExit(main())
