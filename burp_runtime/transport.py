"""Only outbound transport: explicit Burp connection; no environment/direct fallback."""
from __future__ import annotations

import base64
import http.client
import ssl
import time
from urllib.parse import urlsplit, urlunsplit

from . import PROXY_HOST, PROXY_PORT, PROXY_URL
from .policy import canonical_url


def request(method, url, headers, body, limits, ca_file=None):
    url = canonical_url(url)
    p = urlsplit(url)
    conn = None
    started = time.monotonic()
    try:
        if p.scheme == "https":
            context = ssl.create_default_context(cafile=ca_file)
            conn = http.client.HTTPSConnection(PROXY_HOST, PROXY_PORT, timeout=limits["timeout_seconds"], context=context)
            conn.set_tunnel(p.hostname, p.port or 443)
            target = urlunsplit(("", "", p.path, p.query, ""))
        else:
            conn = http.client.HTTPConnection(PROXY_HOST, PROXY_PORT, timeout=limits["timeout_seconds"])
            target = url
        conn.request(method, target, body=body.encode("utf-8") if body else None,
                     headers={**headers, "Accept-Encoding": "identity", "Connection": "close"})
        deadline = started + limits["timeout_seconds"]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Request deadline exceeded")
        if conn.sock:
            conn.sock.settimeout(remaining)
        response = conn.getresponse()
        chunks, total = [], 0
        while total <= limits["max_response_bytes"]:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Response deadline exceeded")
            if conn.sock:
                conn.sock.settimeout(remaining)
            chunk = response.read1(min(65536, limits["max_response_bytes"] + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        payload = b"".join(chunks)
        truncated = len(payload) > limits["max_response_bytes"]
        payload = payload[:limits["max_response_bytes"]]
        return {"status": response.status, "headers": response.getheaders(),
                "body_base64": base64.b64encode(payload).decode(), "body_bytes": len(payload),
                "truncated": truncated, "elapsed_seconds": time.monotonic() - started,
                "proxy": PROXY_URL, "redirect_followed": False}
    finally:
        if conn is not None:
            conn.close()
