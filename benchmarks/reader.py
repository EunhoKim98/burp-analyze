"""Identical read-only evidence interface for blinded sequential model arms."""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
import hashlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from burp_runtime.evidence import parse_http, public_url, redact, SECRET_NAME, credential_ref, safe_reference

EXTRA_SECRET = re.compile(r"^(key|jwt|privatekey)$|connectionstring|subscriptionkey|signingkey|clientsecret", re.I)
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def scrub(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if (SECRET_NAME.search(k) or EXTRA_SECRET.search(k)) and not safe_reference(k,v) else scrub(v) for k,v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return JWT.sub("[REDACTED_TOKEN]", redact(value)) if isinstance(value, str) else value


def view_body(text):
    try:
        return json.dumps(scrub(json.loads(text)), ensure_ascii=False)
    except ValueError:
        return scrub(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--usage", type=Path, required=True)
    parser.add_argument("--budget", type=int, default=240000)
    parser.add_argument("command", choices=["overview", "search", "read", "sink-hints"])
    parser.add_argument("--query", default="")
    parser.add_argument("--id")
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int, default=4000)
    args = parser.parse_args()
    started = time.perf_counter()
    db = sqlite3.connect((args.project / "evidence.sqlite").resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    class ReadContext:
        config=json.loads((args.project/'project.json').read_text())
        def get(self,kind,ident):
            return json.loads(db.execute('SELECT data FROM objects WHERE kind=? AND id=?',(kind,ident)).fetchone()[0])
    context=ReadContext()
    if args.offset < 0 or args.limit < 1:
        raise SystemExit("Invalid page bounds")
    requested_limit=args.limit
    args.limit=min(args.limit,8000)
    if args.command == "overview":
        rows = db.execute("SELECT method,substr(url,1,instr(url||'?','?')-1) AS endpoint,count(*) AS observations,group_concat(DISTINCT status) AS statuses FROM traffic GROUP BY method,endpoint ORDER BY observations DESC").fetchall()
        result = {"records": db.execute("SELECT count(*) FROM traffic").fetchone()[0], "endpoints": [dict(r) for r in rows],
                  "coverage": [json.loads(r[0]) for r in db.execute("SELECT data FROM objects WHERE kind='coverage'")]}
    elif args.command == 'sink-hints':
        pattern=re.compile(r"innerHTML\s*=|\.append\s*\(|\.html\s*\(|insertAdjacentHTML\s*\(|document\.write\s*\(")
        seen=set();items=[]
        rows=db.execute("SELECT id,url,response FROM traffic WHERE lower(url) LIKE '%/js/%' AND lower(url) NOT LIKE '%/lib/%' AND lower(url) NOT LIKE '%.map%' ORDER BY CASE WHEN lower(url) LIKE '%/dist/%' THEN 1 ELSE 0 END,ordinal")
        for row in rows:
            text=parse_http(row['response'])['body'];key=(row['url'],hashlib.sha256(text.encode()).hexdigest())
            if key in seen:continue
            seen.add(key)
            matches=list(pattern.finditer(text))
            matches.sort(key=lambda m:(-int(bool(re.search(r'\[[ij]\]\.\w+|(?:Json|Data|response|result)\[',text[max(0,m.start()-200):m.end()+350]))),m.start()))
            for match in matches[:6]:
                items.append({'evidence_id':row['id'],'url':public_url(row['url']),'offset':match.start(),
                              'context':scrub(text[max(0,match.start()-160):match.end()+240])})
                if len(items)>=32:break
            if len(items)>=32:break
        result={'items':items,'note':'Lexical sink contexts only, not taint proof or vulnerability confirmation. Encoders and upstream input control require separate evidence.'}
    elif args.command == "search":
        query = args.query.lower()
        rows = db.execute("SELECT id,url,method,status,identity_ref,metadata FROM traffic WHERE instr(lower(search_text),?)>0 ORDER BY CASE WHEN instr(lower(url),?)>0 THEN 0 ELSE 1 END,ordinal LIMIT 11 OFFSET ?", (query, query, args.offset)).fetchall()
        result = {"items": [{**{k:r[k] for k in ["id", "method", "status", "identity_ref"]}, "url": public_url(r["url"]),
                             "response_bytes": json.loads(r["metadata"])["response_bytes"]} for r in rows[:10]],
                  "next_offset": args.offset + 10 if len(rows)>10 else None}
    else:
        row = db.execute("SELECT * FROM traffic WHERE id=?", (args.id,)).fetchone()
        if not row:
            raise SystemExit("Unknown evidence ID")
        req, resp = parse_http(row["request"]), parse_http(row["response"])
        request_body, response_body = view_body(req["body"]), view_body(resp["body"])
        result = {"id": row["id"], "url": public_url(row["url"]), "method": row["method"], "status": row["status"],
                  "identity_ref": row["identity_ref"], "request_headers": scrub(req["headers"]), "response_headers": scrub(resp["headers"]),
                  "credential_ref":credential_ref(context,req['headers'],row['url']),
                  "request_body": request_body[args.offset:args.offset+args.limit], "response_body": response_body[args.offset:args.offset+args.limit],
                  "next_offset": args.offset + args.limit if max(len(request_body),len(response_body))>args.offset+args.limit else None,
                  "metadata": json.loads(row["metadata"])}
        result['requested_limit']=requested_limit
        result['effective_limit']=args.limit
    db.close()
    output = json.dumps(scrub(result), ensure_ascii=False)
    args.usage.parent.mkdir(parents=True, exist_ok=True)
    log = sqlite3.connect(args.usage)
    log.execute("CREATE TABLE IF NOT EXISTS reads(at REAL, command TEXT, output_chars INTEGER, seconds REAL)")
    used = log.execute("SELECT coalesce(sum(output_chars),0) FROM reads").fetchone()[0]
    if used + len(output)>args.budget:
        raise SystemExit("Evidence-read character budget exhausted")
    log.execute("INSERT INTO reads VALUES(?,?,?,?)", (time.time(), args.command, len(output), time.perf_counter()-started))
    log.commit();log.close()
    print(output)


if __name__ == "__main__":
    main()
