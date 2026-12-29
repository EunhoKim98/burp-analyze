from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import re
import secrets
import sys
import zlib
from pathlib import Path
from http.cookies import SimpleCookie
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .policy import PolicyError, canonical_url, scope_matches
from .store import digest, dump


SECRET_NAME = re.compile(r"(?:password|passwd|secret|token|authorization|cookie|api[_-]?key|credential|csrf|^auth$)", re.I)
REDACT_TEXT = re.compile(r'''(["']?(?:password|passwd|secret|access_token|refresh_token|api_key)["']?\s*[:=]\s*)["']?[^\s,"';&<>]+''', re.I)


def credential_ref(store, headers, url):
    """Stable credential-material equality, NOT verified account/role identity."""
    cookie = SimpleCookie()
    try:
        cookie.load(headers.get("cookie", ""))
    except Exception:
        pass
    configured = store.config.get("credential_cookie_names", [])
    selected = {name: item.value for name, item in cookie.items()
                if (name in configured or re.search(r"session|auth|token|ticket|phpsessid|connect\.sid|aspnetcore\.cookies", name, re.I))
                and not re.search(r"antiforgery|csrf", name, re.I)}
    authorization = headers.get("authorization", "")
    if not authorization and not selected and not headers.get("cookie", ""):
        return "anonymous"
    from .policy import origin
    material = [origin(url), authorization, selected or headers.get("cookie", "")]
    salt = store.get("private", "identity_salt")["value"]
    return "cred-" + hmac.new(salt.encode(), dump(material).encode(), hashlib.sha256).hexdigest()[:24]


def safe_reference(key, value):
    if key=='credential_ref':return value=='anonymous' or isinstance(value,str) and bool(re.fullmatch(r'cred-[0-9a-f]{24}',value))
    if key in {'identity_ref','credential_evidence_id'}:return value=='anonymous' or isinstance(value,str) and bool(re.fullmatch(r'[0-9a-f]{24}',value))
    return key=='credential_context_count' and isinstance(value,int)


def redact(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SECRET_NAME.search(k) and not safe_reference(k,v) else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return REDACT_TEXT.sub(r"\1[REDACTED]", value)
    return value


def public_url(url):
    p = urlsplit(url)
    query = [(k, "[REDACTED]" if SECRET_NAME.search(k) else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(query), ""))


def parse_http(raw: bytes, max_body: int = 2 * 1024 * 1024):
    """Keep original bytes in SQLite; this is a bounded, lossy analysis view only."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    lines = head.decode("latin-1").splitlines()
    pairs = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            pairs.append((k.lower().strip(), v.strip()))
    headers = dict(pairs)
    truncated = len(body) > max_body
    decoded_body = body[:max_body]
    encoding = headers.get("content-encoding", "").lower()
    try:
        if encoding in {"gzip", "deflate"}:
            dec = zlib.decompressobj(31 if encoding == "gzip" else 15)
            decoded_body = dec.decompress(body, max_body + 1)
            truncated = len(decoded_body) > max_body or not dec.eof
            decoded_body = decoded_body[:max_body]
    except zlib.error:
        truncated = True
    return {"first_line": lines[0] if lines else "", "headers": headers,
            "header_pairs": pairs, "body": decoded_body.decode("utf-8", errors="replace"),
            "body_truncated": truncated, "encoded_body": body}


def legacy_module():
    name = "burp_analyze_legacy_extract"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / "hooks" / "extract.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def ingest(store, source, native_request_only=False):
    if not isinstance(native_request_only, bool):
        raise PolicyError("native_request_only must be a boolean")
    source = Path(source).resolve(strict=True)
    before = source.stat()
    sha = hashlib.sha256()
    with source.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(chunk)
    source_ref = sha.hexdigest()
    fmt = legacy_module().ParserFactory.detect_format(str(source))
    if native_request_only and fmt != "burp_binary_v2":
        raise PolicyError("native_request_only is only available for native Burp files")
    parser = legacy_module().ParserFactory.create(str(source))
    count = skipped = 0
    try:
        with store.transaction():
            previous = store.db.execute("SELECT metadata FROM traffic WHERE source=? LIMIT 1", (source_ref,)).fetchone()
            if fmt == "burp_binary_v2" and previous and json.loads(previous[0]).get("parser_revision") != getattr(parser, "revision", None):
                raise PolicyError("Native parser revision changed. Create a new comparison project; do not mix old ordinal IDs and recovered-offset IDs")
            try:
                salt = store.get("private", "identity_salt")["value"]
            except PolicyError:
                salt = secrets.token_hex(32)
                store.put("private", "identity_salt", {"value": salt})
            iterator = parser.iter_requests() if native_request_only else parser.iter_traffic()
            for ordinal, (url, request, response) in enumerate(iterator):
                native_metadata = dict(getattr(parser, "last_record_metadata", {}))
                if fmt == "burp_binary_v2" and native_metadata:
                    authority = native_metadata["captured_authority"]
                    override = store.config.get("native_origins", {}).get(authority)
                    if override:
                        parsed_url = urlsplit(url)
                        url = override.rstrip("/") + parsed_url.path + ("?" + parsed_url.query if parsed_url.query else "")
                        native_metadata.update(transport_scheme_verified=True, scheme_source="explicit_project_native_origin")
                try:
                    url = canonical_url(url)
                    if not any(scope_matches(url, r) for r in store.config["scope"]):
                        skipped += 1
                        continue
                except PolicyError:
                    skipped += 1
                    continue
                req = request if isinstance(request, bytes) else str(request or "").encode()
                resp = response if isinstance(response, bytes) else str(response or "").encode()
                rq, rs = parse_http(req), parse_http(resp)
                method = rq["first_line"].split(" ")[0].upper()
                status_parts = rs["first_line"].split()
                status = int(status_parts[1]) if len(status_parts) > 1 and status_parts[1].isdigit() else 0
                auth = rq["headers"].get("authorization", "") + "\n" + rq["headers"].get("cookie", "")
                identity = "anonymous" if not auth.strip() else hmac.new(salt.encode(), auth.encode(), hashlib.sha256).hexdigest()[:24]
                source_position = (f"request-offset:{native_metadata['request_offset']}" if native_request_only else
                                   f"offset:{native_metadata['response_offset']}:{native_metadata['request_offset']}" if native_metadata else str(ordinal))
                ident = digest(f"{source_ref}:{source_position}".encode())[:24]
                meta = {"format": fmt, "request_sha256": digest(req), "response_sha256": digest(resp),
                        "request_bytes": len(req), "response_bytes": len(resp),
                        "response_view_truncated": rs["body_truncated"],
                        **native_metadata,
                        "credential_ref": credential_ref(store, rq["headers"], url),
                        "timestamp": None, "timestamp_note": "legacy parser does not expose capture time"}
                existing = store.db.execute("SELECT url FROM traffic WHERE id=?", (ident,)).fetchone()
                if existing and existing[0] != url:
                    raise PolicyError("An existing import has a different transport origin. Reimport into a new project to preserve provenance")
                search = (url + "\n" + rq["body"] + "\n" + rs["body"])
                store.db.execute("INSERT OR IGNORE INTO traffic VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                 (ident, source_ref, ordinal, url, method, status, identity, dump(meta), req, resp, search))
                count += 1
            after = source.stat()
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise PolicyError("Input changed during import; import rolled back. Use a closed project/export copy.")
            if count==0:
                raise PolicyError('No in-scope HTTP evidence recovered. Check parser coverage, transport-origin mapping and scope; this is not a clean security assessment')
            store.audit("ingest", {"source_ref": source_ref, "records_seen_in_scope": count, "skipped": skipped})
            coverage = getattr(parser, "coverage", None)
            if coverage:
                store.put("coverage", source_ref, coverage)
    finally:
        if hasattr(parser, "close"):
            parser.close()
    return {"source_ref": source_ref, "records_seen_in_scope": count, "skipped": skipped,
            "extraction_mode": "request_only" if native_request_only else "request_response",
            "total_records": store.db.execute("SELECT count(*) FROM traffic").fetchone()[0],
            "parser_coverage": getattr(parser, "coverage", None),
            "warning": ("Independent requests only; no response or transaction association. Use captured credentials only for explicit same-origin binding to an existing verified endpoint. These records cannot authorize active plans."
                        if native_request_only else "Native recovery is partial and request/response pairing is unverified; adjacent messages can belong to different transactions. Active validation requires an authoritative Burp XML export." if fmt == "burp_binary_v2" else None)}


def search(store, query="", limit=30, offset=0):
    limit, offset = int(limit), int(offset)
    if not 1 <= limit <= 100 or offset < 0:
        raise PolicyError("limit must be 1..100; offset must be nonnegative")
    # instr treats %, _ and SQL-looking input literally.
    params = (query.lower(), limit + 1, offset)
    rows = store.db.execute("SELECT id,url,method,status,identity_ref,metadata FROM traffic WHERE instr(lower(search_text),?)>0 ORDER BY source,ordinal LIMIT ? OFFSET ?", params).fetchall()
    return {"items": [{**{k: r[k] for k in ("id", "method", "status", "identity_ref")},
                       "url": public_url(r["url"]), "metadata": {k:v for k,v in json.loads(r["metadata"]).items()
                           if k in {"format", "request_bytes", "response_bytes", "response_view_truncated", "transport_scheme_verified", "transaction_pairing_verified", "pairing_basis", "extraction_mode", "response_present"}}} for r in rows[:limit]],
            "next_offset": offset + limit if len(rows) > limit else None}


def read(store, evidence_id, offset=0, limit=4000):
    offset, limit = int(offset), int(limit)
    if offset < 0 or not 1 <= limit <= 20000:
        raise PolicyError("Invalid evidence page bounds")
    row = store.traffic(evidence_id)
    rq, rs = parse_http(row["request"]), parse_http(row["response"])
    return {"id": row["id"], "url": public_url(row["url"]), "identity_ref": row["identity_ref"],
            "request_headers": redact(rq["headers"]), "response_headers": redact(rs["headers"]),
            "request_body": redact(rq["body"][offset:offset + limit]),
            "response_body": redact(rs["body"][offset:offset + limit]),
            "next_offset": offset + limit if max(len(rq["body"]), len(rs["body"])) > offset + limit else None,
            "metadata": json.loads(row["metadata"]),
            "note": "Redaction is best effort; raw bytes remain in the local evidence database."}
