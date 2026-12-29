"""Fail-closed request policy; semantic read rules are project-owned inputs."""
from __future__ import annotations

import re
import json
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from . import PROXY_URL


class PolicyError(ValueError):
    pass


def canonical_url(value: str) -> str:
    if not isinstance(value, str) or re.search(r"[\x00-\x20\x7f\\]", value):
        raise PolicyError("URL contains whitespace, control characters or backslashes")
    try:
        p = urlsplit(value)
        if p.scheme not in {"http", "https"} or not p.hostname or p.username is not None or p.password is not None:
            raise PolicyError("Only absolute HTTP(S) URLs without credentials are allowed")
        host = p.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = p.port
    except (ValueError, UnicodeError) as exc:
        raise PolicyError("Invalid URL") from exc
    if ":" in host:
        host = f"[{host}]"
    authority = host + (f":{port}" if port and port != (443 if p.scheme == "https" else 80) else "")
    return urlunsplit((p.scheme, authority, p.path or "/", p.query, ""))


def origin(value: str) -> str:
    p = urlsplit(canonical_url(value))
    return f"{p.scheme}://{p.netloc}"


def decoded(value: str) -> str:
    for _ in range(4):
        nxt = unquote(value)
        if nxt == value:
            break
        value = nxt
    return value


def scope_matches(url: str, rule: str) -> bool:
    """Explicit origins/paths; subdomains require *. No string-prefix host matching."""
    u = urlsplit(canonical_url(url))
    if "://" not in rule:
        raise PolicyError("Scope rules must include scheme, e.g. https://example.com/api")
    wildcard = "://*." in rule
    r = urlsplit(canonical_url(rule.replace("://*.", "://", 1)))
    if u.scheme != r.scheme or u.port != r.port:
        return False
    if wildcard:
        if not u.hostname.endswith("." + r.hostname):
            return False
    elif u.hostname != r.hostname:
        return False
    # Resolve dot segments conservatively; encoded path traversal cannot widen scope.
    path, prefix = decoded(u.path), decoded(r.path).rstrip("/")
    if any(part in {".", ".."} for part in path.split("/")):
        return False
    return not prefix or path == prefix or path.startswith(prefix + "/")


FORBIDDEN = re.compile(
    r"\b(?:drop|truncate|alter|delete|insert|update|merge|grant|revoke)\b"
    r"|\b(?:sleep|benchmark|pg_sleep|waitfor|load_file|dblink|xp_cmdshell)\s*\(?"
    r"|\b(?:into\s+(?:out|dump)file|create\s+(?:table|user|function|procedure))\b"
    r"|(?:file|gopher|dict|ftp)://|/actuator/heapdump\b"
    r"|<!ENTITY\s+%|<!ENTITY[^>]+(?:SYSTEM|PUBLIC)\b|<!DOCTYPE[^>\[]+(?:SYSTEM|PUBLIC)\b"
    r"|\bXInclude\b|<\w+:include\b|\bmutation\b",
    re.I,
)
WRITE_ACTION = re.compile(r"^(?:delete|remove|drop|edit|update|save|create|insert|approve|reject|send|submit|logout|reset|upload|import|execute|exec|run|cancel|purchase|pay)$", re.I)


def validate_config(config: dict) -> dict:
    if config.get("proxy", PROXY_URL) != PROXY_URL:
        raise PolicyError(f"Proxy is fixed to {PROXY_URL}; overrides are not supported")
    if not isinstance(config.get("scope"), list) or not config["scope"]:
        raise PolicyError("An explicit nonempty scope list is required")
    for rule in config["scope"]:
        scope_matches(rule.replace("://*.", "://probe.", 1), rule)
    for authority, target_origin in config.get("native_origins", {}).items():
        src = urlsplit(canonical_url("http://" + authority))
        dst = urlsplit(canonical_url(target_origin))
        dst_port = dst.port or (443 if dst.scheme == "https" else 80)
        if src.hostname != dst.hostname or src.port is not None and src.port != dst_port:
            raise PolicyError("Native origin mapping must preserve the captured host and explicit port")
        if dst.path != "/" or dst.query or dst.fragment:
            raise PolicyError("Native origin mappings must contain an origin only")
    defaults = {"max_requests": 100, "max_per_hypothesis": 12, "max_per_endpoint": 24,
                "min_interval_seconds": 1.0, "timeout_seconds": 10,
                "max_response_bytes": 2 * 1024 * 1024, "max_request_bytes": 64 * 1024,
                "max_consecutive_errors": 3}
    cfg = dict(config, proxy=PROXY_URL, limits={**defaults, **config.get("limits", {})})
    if not isinstance(cfg.get('credential_cookie_names',[]),list):
        raise PolicyError('credential_cookie_names must be a list of exact cookie names')
    for key, value in cfg["limits"].items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value < float("inf"):
            raise PolicyError(f"Invalid limit: {key}")
    for key in defaults:
        if key != "min_interval_seconds" and not isinstance(cfg["limits"][key], int):
            raise PolicyError(f"{key} must be an integer")
    if not isinstance(cfg.get("read_rules", []), list):
        raise PolicyError("read_rules must be a list")
    for rule in cfg.get("read_rules", []):
        if rule.get("method") not in {"GET", "HEAD", "POST"}:
            raise PolicyError("Read rules may allow GET, HEAD or explicitly reviewed read-only POST")
        canonical_url(rule["url"])
        if not str(rule.get("reason", "")).strip():
            raise PolicyError("Each read rule needs a reason describing its observed read-only behavior")
    for canary in cfg.get("xxe_canaries", []):
        uri = canary.get("uri", "")
        if not uri.startswith("file:///") or any(x in uri for x in ["%", "..", "\n", "\r", '"', "'", ">", "<"]):
            raise PolicyError("XXE canaries must be explicit local file:/// URIs without encoded/traversal syntax")
        if not re.fullmatch(r"[a-f0-9]{64}", canary.get("expected_sha256", "")):
            raise PolicyError("Canary requires expected_sha256 of its known harmless content")
    return cfg


def check_request(config: dict, method: str, url: str, headers: dict, body: str) -> str:
    cfg = validate_config(config)
    url = canonical_url(url)
    if not any(scope_matches(url, rule) for rule in cfg["scope"]):
        raise PolicyError("Request is outside explicit project scope")
    if method not in {"GET", "HEAD", "POST"}:
        raise PolicyError("Only read-only GET/HEAD/POST requests can be planned")
    p = urlsplit(url)
    if p.hostname in {"127.0.0.1", "localhost", "::1", "0.0.0.0"} and p.port == 8888:
        raise PolicyError("The Burp proxy itself cannot be an assessment target")
    permitted = any(rule["method"] == method and origin(rule["url"]) == origin(url)
                    and urlsplit(canonical_url(rule["url"])).path == p.path
                    for rule in cfg.get("read_rules", []))
    if not permitted:
        raise PolicyError("Endpoint has no reviewed read-only rule in project.json")
    text = decoded(url + "\n" + body)
    # Only a pre-provisioned local canary may be used as an external entity.
    # Arbitrary paths, remote resources and parameter entities remain forbidden.
    entity_pattern = re.compile(r'''<!ENTITY\s+([A-Za-z][\w.-]*)\s+SYSTEM\s+(["'])([^"']+)\2\s*>''', re.I)
    for match in list(entity_pattern.finditer(text)):
        if any(match.group(3) == c["uri"] for c in cfg.get("xxe_canaries", [])):
            text = text.replace(match.group(0), "[approved-local-canary]")
    if len(re.findall(r"<!ENTITY\b", body, re.I)) > 1 or len(re.findall(r"&[A-Za-z][\w.-]*;", body)) > 4:
        raise PolicyError("Entity expansion or repeated entity processing is excluded")
    if FORBIDDEN.search(text):
        raise PolicyError("Request contains a prohibited operation or external-entity reference")
    for part in decoded(p.path).split("/"):
        if WRITE_ACTION.fullmatch(part):
            raise PolicyError("State-changing route is excluded")
    for key, value in parse_qsl(p.query + "&" + body, keep_blank_values=True):
        if key.lower() in {"action", "operation", "op", "method", "cmd", "command"} and WRITE_ACTION.fullmatch(value):
            raise PolicyError("State-changing operation selector is excluded")
    def check_json(value, depth=0):
        if depth > 16:
            raise PolicyError("Deeply nested request bodies are excluded")
        if isinstance(value, dict):
            for key, val in value.items():
                if key.lower() in {"action", "operation", "op", "method", "cmd", "command"} and isinstance(val, str) and WRITE_ACTION.fullmatch(val):
                    raise PolicyError("State-changing JSON operation is excluded")
                check_json(val, depth + 1)
        elif isinstance(value, list):
            if len(value) > 100:
                raise PolicyError("Bulk request bodies are excluded")
            for val in value:
                check_json(val, depth + 1)
        elif isinstance(value, str) and FORBIDDEN.search(decoded(value)):
            raise PolicyError("Decoded JSON contains a prohibited operation")
    try:
        obj = json.loads(body) if body else None
    except (ValueError, RecursionError):
        obj = None
    check_json(obj)
    if len(body.encode("utf-8")) > cfg["limits"]["max_request_bytes"]:
        raise PolicyError("Request body exceeds budget")
    for name, value in headers.items():
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or re.search(r"[\r\n\x00]", str(value)):
            raise PolicyError("Invalid HTTP header")
        if name.lower() in {"host", "content-length", "transfer-encoding", "connection", "proxy-authorization", "proxy-connection", "upgrade", "trailer", "te"}:
            raise PolicyError("Transport/proxy headers cannot be supplied")
    return url

