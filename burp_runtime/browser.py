"""Sandboxed Obscura renderer; real requests are executed by saved-plan broker.

The browser subprocess cannot open outbound sockets. A missed CDP interception
therefore fails closed. macOS sandbox-exec is required for this initial adapter.
"""
from __future__ import annotations

import base64
import json
import os
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from pathlib import Path

from . import PROXY_URL
from . import evidence
from .policy import PolicyError, canonical_url, check_request
from .store import now, digest, dump


def binary_path():
    path = Path(__file__).resolve().parents[1] / "vendor" / "obscura" / "v0.3.0" / "obscura"
    return path if path.is_file() else None


def authorize_plan(engine, plan, cached=False):
    """Cached evidence still needs current scope, read rules and credential health."""
    cfg = engine.store.config
    engine.check_evidence_provenance(plan["evidence_id"])
    check_request(cfg, plan["method"], plan["url"], plan["headers"], plan["body"])
    if not cached and plan["policy_sha256"] != digest(dump(cfg).encode()):
        raise PolicyError("Unexecuted browser plan predates current project settings")
    try:
        health = engine.store.get("credential_health", plan.get("credential_ref", plan["identity_ref"]))
    except PolicyError:
        health = {}
    if plan["identity_ref"] != "anonymous" and health.get("state") == "session_expired":
        raise PolicyError("Captured session was explicitly rejected as expired; cached rendering cannot validate it")


def render(engine, plan_ids, settle_ms=500, time_budget_seconds=None):
    if (not isinstance(plan_ids, list) or not 1 <= len(plan_ids) <= 100
            or any(not isinstance(p, str) for p in plan_ids) or len(set(plan_ids)) != len(plan_ids)):
        raise PolicyError("Provide 1..100 unique saved plan IDs, entry document first")
    if isinstance(settle_ms, bool) or not isinstance(settle_ms, int) or not 0 <= settle_ms <= 2000:
        raise PolicyError("settle_ms must be an integer in 0..2000")
    plans = [engine.store.get("plan", p) for p in plan_ids]
    if len({p["identity_ref"] for p in plans}) != 1:
        raise PolicyError("Browser collection plans must use one captured identity")
    cache = {r["plan_id"]: r for r in sorted(engine.store.all("run"), key=lambda r: r["created"])
             if "response" in r and not r["response"]["truncated"] and r["plan_id"] in plan_ids}
    for plan in plans:
        authorize_plan(engine, plan, cached=plan["id"] in cache)
    if sys.platform != "darwin" or not shutil.which("sandbox-exec"):
        raise PolicyError("Browser rendering requires the tested macOS outbound-network sandbox; HTTP runtime remains available")
    if not binary_path() or not shutil.which("node"):
        raise PolicyError("Run the documented local dependency setup first")
    root = Path(__file__).resolve().parents[1]
    if not (root / "browser" / "node_modules" / "playwright-core").is_dir():
        raise PolicyError("Install the pinned browser/package-lock.json dependencies first")
    env = {k: os.environ[k] for k in ["PATH", "HOME", "TMPDIR", "LANG"] if k in os.environ}
    env["OBSCURA_PROXY"] = PROXY_URL
    child = node = None
    used, reused, fresh, blocked = [], [], [], []
    cached_at_start = set(cache)
    deadline = time.monotonic() + min(120, engine.store.config["limits"]["timeout_seconds"] * len(plans) + 15)
    if time_budget_seconds is not None:
        deadline = min(deadline, time.monotonic() + max(.1, float(time_budget_seconds)))
    with tempfile.TemporaryDirectory(prefix="burp-obscura-") as temp:
        ready = Path(temp) / "ready.json"
        child = subprocess.Popen(["sandbox-exec", "-p", "(version 1)(allow default)(deny network-outbound)",
                                  str(binary_path()), "serve", "--host", "127.0.0.1", "--port", "0",
                                  "--proxy", PROXY_URL, "--allow-private-network", "--ready-file", str(ready)],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        try:
            while not ready.exists():
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise PolicyError("Sandboxed Obscura failed to start; no unsandboxed fallback")
                time.sleep(.05)
            info = json.loads(ready.read_text())
            if info.get("host") != "127.0.0.1":
                raise PolicyError("Unexpected browser listener")
            node = subprocess.Popen([shutil.which("node"), str(root / "browser" / "collect.mjs")],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    text=True, encoding="utf-8", bufsize=1, env=env)
            node.stdin.write(json.dumps({"type": "init", "endpoint": f"http://127.0.0.1:{info['port']}",
                                         "url": plans[0]["url"], "timeout_ms": max(15000, int((deadline-time.monotonic()) * 1000)),
                                         "settle_ms": settle_ms}) + "\n")
            node.stdin.flush()
            selector = selectors.DefaultSelector()
            selector.register(node.stdout, selectors.EVENT_READ)
            pending, buffer = [], b""
            try:
                while time.monotonic() < deadline:
                    if not pending:
                        if not selector.select(timeout=min(1, max(.01, deadline-time.monotonic()))):
                            if node.poll() is not None:
                                break
                            continue
                        chunk = os.read(node.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        buffer += chunk
                        while b"\n" in buffer:
                            line, buffer = buffer.split(b"\n", 1)
                            pending.append(line)
                    if len(buffer) > 2 * 1024 * 1024:
                        raise PolicyError("Browser message limit exceeded")
                    if not pending:
                        continue
                    message = json.loads(pending.pop(0).decode("utf-8"))
                    if message["type"] == "error":
                        raise PolicyError("Browser failed: " + evidence.redact(message["error"]))
                    if message["type"] == "result":
                        obj = {"id": "b-" + uuid.uuid4().hex[:12], "created": now(), "result": message["result"],
                               "run_ids": used, "reused_run_ids": reused, "new_run_ids": fresh,
                               "blocked_requests": blocked, "sandbox": "macOS deny network-outbound",
                               "proxy": PROXY_URL, "engine": "Obscura v0.3.0"}
                        engine.store.put("browser", obj["id"], obj)
                        engine.store.audit("browser_collected", {"id": obj["id"], "run_ids": used})
                        return evidence.redact(obj)
                    if message["type"] != "request":
                        continue
                    answer = {"id": message["id"], "allowed": False}
                    match = next((p for p in plans if p["url"] == canonical_url(message["url"]) and p["method"] == message["method"] and p["body"] == message.get("body", "")), None)
                    if match:
                        authorize_plan(engine, match, cached=match["id"] in cache)
                        if match["id"] not in cache:
                            last = engine.store.db.execute("SELECT started FROM attempts ORDER BY id DESC LIMIT 1").fetchone()
                            pause = max(0, engine.store.config["limits"]["min_interval_seconds"] - (time.time() - last[0])) if last else 0
                            if pause > min(5, deadline-time.monotonic()):
                                raise PolicyError("Browser request interval would exceed session budget")
                            if pause:
                                time.sleep(pause)
                            result = engine.execute(match["id"])
                            if "response" in result:
                                run = engine.store.get("run", result["id"])
                                cache[match["id"]] = run
                        run = cache.get(match["id"])
                        if run and not run["response"]["truncated"]:
                            if run["id"] not in used:
                                used.append(run["id"])
                                (reused if match["id"] in cached_at_start else fresh).append(run["id"])
                            response = dict(run["response"])
                            payload = base64.b64decode(response["body_base64"])
                            encoding = dict((k.lower(), v) for k,v in response["headers"]).get("content-encoding", "identity").lower()
                            if encoding in {"gzip", "deflate"}:
                                dec = zlib.decompressobj(31 if encoding == "gzip" else 15)
                                payload = dec.decompress(payload, engine.store.config["limits"]["max_response_bytes"] + 1)
                                if not dec.eof or len(payload) > engine.store.config["limits"]["max_response_bytes"]:
                                    raise PolicyError("Decoded browser response exceeds budget")
                            elif encoding not in {"", "identity"}:
                                raise PolicyError("Unsupported browser response encoding")
                            response["body_base64"] = base64.b64encode(payload).decode()
                            response["headers"] = [(k,v) for k,v in response["headers"] if k.lower() != "content-encoding"]
                            answer.update(allowed=True, run_id=run["id"], response=response)
                    if not answer["allowed"]:
                        blocked.append({"url": evidence.public_url(message["url"]), "method": message["method"],
                                        "reason": "No exact saved plan/result; no network request sent"})
                    node.stdin.write(json.dumps(answer) + "\n"); node.stdin.flush()
            finally:
                selector.close()
            raise PolicyError("Browser session did not finish within its budget")
        finally:
            for process in [node, child]:
                if process and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.wait(timeout=3)
            if node:
                node.stdin.close(); node.stdout.close()
