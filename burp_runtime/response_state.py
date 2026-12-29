"""Conservative application-level response signals; HTTP 200 is not session proof."""
from __future__ import annotations

import json
import html
import re
from urllib.parse import urlsplit


AUTH_FAILURE_STATES = {"session_expired", "authentication_required"}
INVALID_BASELINE_STATES = AUTH_FAILURE_STATES | {"proxy_error"}


def classify(status: int, body: bytes, headers=None) -> str:
    text = body[:65536].decode("utf-8", errors="replace").strip()
    decoded = html.unescape(text)
    if (re.search(r"<title>\s*Burp Suite\s*</title>", decoded, re.I)
            and re.search(r"<h[12][^>]*>\s*Error\s*</h[12]>", decoded, re.I)
            and re.search(r"unknown\s+host|connection\s+refused|failed to connect|connection timed out|unable to connect|could not resolve", decoded, re.I)):
        return "proxy_error"
    if 300 <= status < 400:
        for key, value in (headers.items() if isinstance(headers, dict) else headers or []):
            if key.lower() != "location":
                continue
            try:
                destination = urlsplit(value).path.rstrip("/").rsplit("/", 1)[-1]
            except ValueError:
                continue
            if re.sub(r"[^a-z]", "", destination.lower()) in {"sessionexpired", "sessiontimeout"}:
                return "session_expired"
    try:
        value = json.loads(text)
    except ValueError:
        value = text if len(text) <= 256 else None
    messages = []
    if isinstance(value, str):
        messages.append(value)
    elif isinstance(value, dict):
        for key, val in value.items():
            if key.lower() in {"message", "error", "statusmessage", "status_message", "detail"} and isinstance(val, str):
                messages.append(val)
    normalized = {re.sub(r"[^a-z]", "", message.lower()) for message in messages}
    if normalized & {"sessionexpired", "sessiontimeoutexpired", "sessiontimeout", "yoursessionhasexpired"}:
        return "session_expired"
    if normalized & {"unauthorized", "authenticationrequired", "loginrequired", "pleaselogin"}:
        return "authentication_required"
    if status in {401,403}:
        return "http_auth_or_authorization_error"
    if status == 429:
        return "rate_limited"
    if status >= 500:
        return "server_error"
    if 300 <= status < 400:
        return "redirect"
    if isinstance(value,dict) and any(value.get(k) is False for k in ["success","isSuccess","succeeded"]):
        return "application_error"
    return "unclassified"
