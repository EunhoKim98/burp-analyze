"""Opt-in real Obscura/transport checks against an owned loopback-only fixture.

BURP_RUNTIME_LOOPBACK_TEST=1 python3 -m unittest discover -s tests -p test_loopback_integration.py -v
Port 8888 must be free. No existing proxy is stopped or reconfigured. The fixture
proxy forwards only to the exact test server; all other destinations are denied.
These scripted cases test tool orchestration, not an AI model's research quality.
"""
from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from burp_runtime import PROXY_URL
from burp_runtime.browser import binary_path
from burp_runtime.engine import Engine
from burp_runtime.policy import PolicyError
from burp_runtime.store import initialize
from test_runtime import xml_file


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_bytes(self, status, body, content_type="text/html"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@unittest.skipUnless(os.environ.get("BURP_RUNTIME_LOOPBACK_TEST") == "1"
                     and sys.platform == "darwin" and binary_path(),
                     "Opt-in loopback proxy and installed macOS Obscura required")
class LoopbackIntegrationCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.origin_trace, self.proxy_trace = [], []
        fixture = self

        class Origin(QuietHandler):
            def do_GET(self):
                fixture.origin_trace.append(self.path)
                status, body, content_type = fixture.page(self.path)
                self.send_bytes(status, body, content_type)

        self.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        self.addCleanup(self.origin.server_close)
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        self.addCleanup(self.origin.shutdown)
        self.base = f"http://127.0.0.1:{self.origin.server_port}"

        class Proxy(QuietHandler):
            def do_GET(self):
                parsed = urlsplit(self.path)
                if parsed.scheme != "http" or parsed.netloc != urlsplit(fixture.base).netloc:
                    fixture.proxy_trace.append({"url": self.path, "denied": True})
                    self.send_bytes(403, b"fixture proxy denies every other destination", "text/plain")
                    return
                path = parsed.path + ("?" + parsed.query if parsed.query else "")
                row = {"method": "GET", "path": path, "cookie_present": bool(self.headers.get("Cookie"))}
                fixture.proxy_trace.append(row)
                connection = http.client.HTTPConnection("127.0.0.1", fixture.origin.server_port, timeout=2)
                try:
                    connection.request("GET", path, headers={"Cookie": self.headers.get("Cookie", "")})
                    result = connection.getresponse()
                    row["status"] = result.status
                    self.send_bytes(result.status, result.read(), result.getheader("Content-Type"))
                finally:
                    connection.close()

            def do_CONNECT(self):
                self.send_bytes(403, b"fixture proxy does not allow CONNECT", "text/plain")

        # Fail explicitly if occupied; never replace the user's actual proxy.
        try:
            self.proxy = ThreadingHTTPServer(("127.0.0.1", 8888), Proxy)
        except OSError as exc:
            self.fail(f"Loopback test requires unused 127.0.0.1:8888; existing listener left untouched: {exc}")
        self.addCleanup(self.proxy.server_close)
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.addCleanup(self.proxy.shutdown)
        self.paths = ["/home", "/assets/app.js", "/four", "/api/catalog?projection=summary",
                      "/api/item?id=LAB-OWNED&view=detail", "/expired", "/api/stable"]
        config = {"proxy": PROXY_URL, "scope": [self.base], "read_rules": [
            {"method": "GET", "url": self.base + path.split("?")[0], "reason": "Owned fixture read-only route"}
            for path in self.paths], "limits": {"min_interval_seconds": .000001, "max_per_hypothesis": 20}}
        initialize(self.root / "project", config)
        self.engine = Engine(self.root / "project")
        self.addCleanup(self.engine.close)
        rows = []
        for path in self.paths:
            status, body, content_type = self.page(path)
            request = f"GET {path} HTTP/1.1\r\nHost: {urlsplit(self.base).netloc}\r\nCookie: session=owned-lab-A\r\n\r\n".encode()
            response = f"HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\n\r\n".encode() + body
            rows.append((self.base + path, request, response))
        source = self.root / "capture.xml"
        xml_file(source, rows)
        self.engine.call("evidence_ingest", {"source": str(source)})
        self.ids = {row["url"].removeprefix(self.base): row["id"]
                    for row in self.engine.store.db.execute("SELECT id,url FROM traffic")}
        self.notes = {}
        self.addCleanup(self.save_trace)

    def page(self, path):
        parsed = urlsplit(path)
        query = parse_qs(parsed.query)
        if parsed.path == "/assets/app.js":
            return 200, b'''document.getElementById("dynamic").innerHTML='<a href="/one">dynamic next</a>';
                fetch("/not-planned").catch(()=>{});fetch("https://outside.invalid/read").catch(()=>{});
                function alternate(id){return fetch('/api/item?id='+id+'&view=legacy');}''', "text/javascript"
        if parsed.path == "/api/catalog":
            body = b'{"object":"LAB-OBJECT-BETA"}' if query.get("projection") == ["details"] else b'{"owned":"LAB-OWNED"}'
            return 200, body, "application/json"
        if parsed.path == "/api/item":
            if query.get("id") == ["LAB-OWNED"]:
                return 200, b'{"owner":"A","document":"OWNED-DOCUMENT"}', "application/json"
            if query.get("id") == ["LAB-OBJECT-BETA"] and query.get("view") == ["legacy"]:
                return 200, b'{"owner":"B","document":"SYNTHETIC-PROTECTED-B"}', "application/json"
            return 403, b'{"message":"Forbidden"}', "application/json"
        if parsed.path == "/expired":
            return 200, b'"SessionExpired"', "application/json"
        if parsed.path == "/api/stable":
            return 200, b'{"stable":true}', "application/json"
        pages = {
            "/home": '<html><head><title>Owned fixture</title><script defer src="/assets/app.js"></script></head><body><div id="dynamic"></div><a href="https://outside.invalid/read">external</a><a href="/logout">logout</a><form><input name="q"></form><form action="/submit" method="post"></form></body></html>',
            "/one": '<html><body><a href="/two">next</a><a href="/home#loop">back</a></body></html>',
            "/two": '<html><body><a href="/three">next</a></body></html>',
            "/three": '<html><body><a href="/four">beyond depth</a></body></html>',
            "/four": '<html><body>must not be visited</body></html>'}
        return (200, pages[parsed.path].encode(), "text/html") if parsed.path in pages else (404, b"unplanned", "text/plain")

    def hypothesis(self, path, family="auth"):
        return self.engine.call("hypothesis_create", {"hypothesis": {
            "family": family, "title": "Owned synthetic fixture", "evidence_ids": [self.ids[path]],
            "prerequisites": ["Owned fixture and captured lab account"], "expected_observation": "Controlled response",
            "counterexample": "Normal access denial or stable response", "stop_conditions": ["Proxy/session failure"]}})

    def plan(self, path, hypothesis, role="baseline", changes=None, discovery=None):
        data = {"hypothesis_id": hypothesis["id"], "evidence_id": self.ids[path], "effect": "read_only",
                "role": role, "purpose": "Owned fixture read", "expected_observation": "Controlled marker",
                "stop_condition": "Proxy/session failure"}
        if changes:
            data["changes"] = changes
        if discovery:
            data["discovery_id"] = discovery
        return self.engine.call("plan_create", {"plan": data})

    def execute(self, plan):
        return self.engine.call("plan_execute", {"plan_id": plan["id"]})

    def save_trace(self):
        directory = os.environ.get("BURP_RUNTIME_AUDIT_DIR")
        if directory:
            target = Path(directory)
            target.mkdir(parents=True, exist_ok=True)
            result = {"test": self._testMethodName, "proxy": PROXY_URL, "origin": self.base,
                      "proxy_requests": self.proxy_trace, "origin_requests": self.origin_trace, **self.notes}
            (target / (self._testMethodName + ".json")).write_text(json.dumps(result, indent=2) + "\n")

    def test_dynamic_crawl_review_resume_depth_and_no_extra_network(self):
        home = self.hypothesis("/home")
        plans = [self.plan("/home", home), self.plan("/assets/app.js", self.hypothesis("/assets/app.js"))]
        rounds = []
        for expected_depth in range(1, 4):
            result = self.engine.call("browser_crawl", {"plan_ids": [p["id"] for p in plans], "settle_ms": 50})
            rounds.append({"validated": result["pages_validated"], "pending": result["pending_discoveries"]})
            self.assertEqual(result["pending_discoveries"], 1, result)
            discovery = result["discoveries"][0]
            self.assertEqual(discovery["depth"], expected_depth)
            changes = {"url": discovery["url"]}
            with self.assertRaisesRegex(PolicyError, "read-only rule"):
                self.plan("/home", home, changes=changes, discovery=discovery["id"])
            config_path = self.root / "project/project.json"
            cfg = json.loads(config_path.read_text())
            cfg["read_rules"].append({"method": "GET", "url": discovery["url"], "reason": "Owned fixture navigation reviewed"})
            config_path.write_text(json.dumps(cfg))
            # Use the same long-lived Engine via its public tool boundary.
            plans.append(self.plan("/home", home, changes=changes, discovery=discovery["id"]))
        plans.append(self.plan("/four", self.hypothesis("/four")))
        final = self.engine.call("browser_crawl", {"plan_ids": [p["id"] for p in plans], "settle_ms": 50})
        self.assertEqual([p["depth"] for p in final["pages"]], [0, 1, 2, 3])
        self.assertEqual(final["pages_validated"], 4)
        self.assertEqual(final["pending_discoveries"], 0)
        self.assertEqual({f["method"] for f in final["forms"]}, {"GET", "POST"})
        self.assertTrue(all(f["status"] == "discovered_not_submitted" for f in final["forms"]))
        self.assertEqual(self.origin_trace, ["/home", "/assets/app.js", "/one", "/two", "/three"])
        self.assertEqual(len(self.proxy_trace), len(self.origin_trace))
        self.assertTrue(all(r["cookie_present"] for r in self.proxy_trace))
        self.assertTrue(any("outside.invalid" in b["url"] for b in final["blocked"]))
        self.assertTrue(any("logout" in b["url"] for b in final["blocked"]))
        before = len(self.origin_trace)
        cached = self.engine.call("browser_render", {"plan_ids": [plans[0]["id"], plans[1]["id"]], "settle_ms": 50})
        self.assertEqual(len(self.origin_trace), before)
        self.assertEqual(len(cached["reused_run_ids"]), 2)
        self.assertEqual(cached["new_run_ids"], [])
        self.notes = {"crawl_rounds": rounds, "depths": [p["depth"] for p in final["pages"]],
                      "forms": final["forms"], "blocked": final["blocked"], "cached_new_requests": 0}

    def test_history_js_controls_chain_and_refutation(self):
        analysis = self.engine.call("bundle_analyze", {})
        endpoints = self.engine.call("bundle_search", {"analysis_id": analysis["id"], "kind": "endpoint"})
        self.assertTrue(any("/api/item" in (x.get("value") or x.get("expression") or "") for x in endpoints["items"]))
        catalog_path = "/api/catalog?projection=summary"
        source = self.hypothesis(catalog_path, "secret")
        source_runs = [self.execute(self.plan(catalog_path, source, role, changes)) for role, changes in [
            ("baseline", None), ("control", {"url": self.base + "/api/catalog?projection=minimal"}),
            ("probe", {"url": self.base + "/api/catalog?projection=details"})]]

        def review(h, runs, marker, **extra):
            return self.engine.call("hypothesis_review", {"review": {
                "hypothesis_id": h["id"], "status": "supported", "finding": "Owned synthetic observation",
                "evidence_run_ids": [r["id"] for r in runs], "alternative_explanations": ["Intentional fixture behavior"],
                "limitations": ["Scripted fixture; no inference-quality measurement"], "proof_checks": [
                    {"run_id": runs[1]["id"], "kind": "body_not_contains", "value": marker},
                    {"run_id": runs[2]["id"], "kind": "body_contains", "value": marker}], **extra}})

        observed = review(source, source_runs, "LAB-OBJECT-BETA")
        self.assertFalse(observed["reviews"][-1]["reportable_vulnerability"])
        item_path = "/api/item?id=LAB-OWNED&view=detail"
        access = self.hypothesis(item_path, "idor")
        access_runs = [self.execute(self.plan(item_path, access, role, changes)) for role, changes in [
            ("baseline", None), ("control", {"url": self.base + "/api/item?id=LAB-OBJECT-BETA&view=detail"}),
            ("probe", {"url": self.base + "/api/item?id=LAB-OBJECT-BETA&view=legacy"})]]
        supported = review(access, access_runs, "SYNTHETIC-PROTECTED-B",
            negative_control_basis="Same account and object denied by detail view; alternate view returns owner B canary",
            security_property="Object owner isolation", security_impact="Synthetic cross-owner document access",
            impact_evidence_run_ids=[access_runs[2]["id"]], proof_checks=[
                {"run_id": access_runs[1]["id"], "kind": "status_equals", "value": 403},
                {"run_id": access_runs[2]["id"], "kind": "body_contains", "value": "SYNTHETIC-PROTECTED-B"}])
        self.assertTrue(supported["reviews"][-1]["reportable_vulnerability"])
        chain = self.engine.call("chain_create", {"chain": {"title": "Synthetic catalog-to-alternate-view flow",
            "hypothesis_ids": [source["id"], access["id"]], "links": [{"from_run": source_runs[2]["id"],
            "to_run": access_runs[2]["id"], "value": "LAB-OBJECT-BETA", "condition": "Observed catalog selector reused"}],
            "limitations": ["Observed tool flow; scripted synthetic fixture only"]}})
        self.assertEqual(chain["status"], "supported_components_with_observed_flow")
        stable = self.hypothesis("/api/stable", "sqli")
        stable_runs = [self.execute(self.plan("/api/stable", stable, role, changes)) for role, changes in [
            ("baseline", None), ("control", {"url": self.base + "/api/stable?q=control"}),
            ("probe", {"url": self.base + "/api/stable?q=alternate"})]]
        with self.assertRaisesRegex(PolicyError, "does not match"):
            review(stable, stable_runs, "NONEXISTENT-MARKER")
        self.engine.call("hypothesis_review", {"review": {"hypothesis_id": stable["id"], "status": "refuted",
            "finding": "Stable fixture behavior refutes the proposed difference", "evidence_run_ids": [r["id"] for r in stable_runs],
            "alternative_explanations": ["No interpretation change"], "limitations": ["One synthetic case"]}})
        report = self.engine.call("report_generate", {})
        self.assertEqual(report["reportable_vulnerabilities"], 1)
        self.assertEqual(len(self.proxy_trace), 9)
        self.assertEqual(len(self.origin_trace), 9)
        self.notes = {"js_endpoint_candidates": endpoints["total_matches"], "supported_observations": 1,
                      "synthetic_reportable_assessments": 1, "refuted_cases": 1, "chain_status": chain["status"]}

    def test_expired_session_stops_followup_without_request(self):
        h = self.hypothesis("/expired")
        self.execute(self.plan("/expired", h))
        probe = self.plan("/expired", h, "probe", {"url": self.base + "/expired?next=1"})
        with self.assertRaisesRegex(PolicyError, "expired"):
            self.execute(probe)
        self.assertEqual(self.origin_trace, ["/expired"])
        self.notes = {"expired_followup_requests": 0}

    def test_unavailable_proxy_never_falls_back_to_direct_origin(self):
        plan = self.plan("/api/stable", self.hypothesis("/api/stable"))
        self.proxy.shutdown()
        self.proxy.server_close()
        # Any accidental direct fallback would reach the still-running origin.
        result = self.execute(plan)
        self.assertEqual(result["observation"], "transport_failed_no_direct_fallback")
        self.assertEqual(self.origin_trace, [])
        self.assertEqual(self.proxy_trace, [])
        self.notes = {"direct_fallback_requests": 0, "transport_error": result["transport_error"]}
