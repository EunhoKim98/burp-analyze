from __future__ import annotations

import base64
import gzip
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.sax.saxutils import escape

from burp_runtime import PROXY_URL
from burp_runtime import evidence, knowledge, transport
from burp_runtime.browser import binary_path, render
from burp_runtime.engine import Engine
from burp_runtime.policy import PolicyError, check_request, scope_matches, validate_config
from burp_runtime.protocol import serve
from burp_runtime.store import digest, initialize
from burp_runtime.response_state import classify


def response(body=b"OK", status=200, headers=None):
    return {"status": status, "headers": headers or [("Content-Type", "text/plain")],
            "body_base64": base64.b64encode(body).decode(), "body_bytes": len(body),
            "truncated": False, "elapsed_seconds": .001, "proxy": PROXY_URL, "redirect_followed": False}


def xml_file(path, rows):
    out = ["<?xml version='1.0'?><items>"]
    for url, req, resp in rows:
        out.append(f"<item><url>{escape(url)}</url><request base64='true'>{base64.b64encode(req).decode()}</request><response base64='true'>{base64.b64encode(resp).decode()}</response></item>")
    out.append("</items>")
    path.write_text("\n".join(out), encoding="utf-8")


def raw_request(path="/api/read", body="", cookie="session=test-fixture", method="GET"):
    return f"{method} {path} HTTP/1.1\r\nHost: app.invalid\r\nCookie: {cookie}\r\nContent-Type: application/json\r\n\r\n{body}".encode()


def native_pair(request, response):
    import struct
    return struct.pack(">II",len(response)+8,len(response))+response+struct.pack(">II",len(request)+8,len(request))+request


class RuntimeCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.config = {"proxy": PROXY_URL, "scope": ["https://app.invalid/api"],
                       "read_rules": [{"method": m, "url": "https://app.invalid/api/read", "reason": "Fixture read-only endpoint"} for m in ["GET", "POST"]],
                       "limits": {"min_interval_seconds": .000001}}
        initialize(self.root / "project", self.config)
        self.engine = Engine(self.root / "project")
        self.source = self.root / "한글 traffic.xml"
        xml_file(self.source, [("https://app.invalid/api/read", raw_request(), b"HTTP/1.1 200 OK\r\n\r\nnormal response")])
        evidence.ingest(self.engine.store, self.source)
        self.eid = evidence.search(self.engine.store)["items"][0]["id"]

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def hypothesis(self, eid=None, family="sqli"):
        return self.engine.hypothesize({"family": family, "title": "Controlled fixture hypothesis", "evidence_ids": [eid or self.eid],
                                      "prerequisites": ["fixture response stable"], "expected_observation": "response differs for a known reason",
                                      "counterexample": "normal filtering behavior", "stop_conditions": ["rate limit or errors"]})

    def plan(self, h=None, role="probe", changes=None, eid=None):
        h = h or self.hypothesis()
        data = {"hypothesis_id": h["id"], "evidence_id": eid or self.eid, "purpose": "bounded fixture observation",
                "expected_observation": "fixture marker", "stop_condition": "error", "effect": "read_only", "role": role}
        if changes:
            data["changes"] = changes
        return self.engine.plan(data)

    def test_scope_boundaries_and_ports(self):
        cases = [("https://app.invalid/api/x", True), ("https://app.invalid/apix", False),
                 ("https://app.invalid.evil/api", False), ("https://other.app.invalid/api", False),
                 ("http://app.invalid/api", False), ("https://app.invalid:443/api", True),
                 ("https://app.invalid:8443/api", False), ("https://app.invalid/api/%2e%2e/admin", False)]
        for url, expected in cases:
            with self.subTest(url=url):
                self.assertEqual(scope_matches(url, "https://app.invalid/api"), expected)
        self.assertTrue(scope_matches("https://a.app.invalid/api", "https://*.app.invalid/api"))
        self.assertFalse(scope_matches("https://app.invalid/api", "https://*.app.invalid/api"))

    def test_proxy_override_and_empty_scope_rejected(self):
        for cfg in [dict(self.config, proxy="http://127.0.0.1:9999"), dict(self.config, scope=[])]:
            with self.assertRaises(PolicyError):
                validate_config(cfg)

    def test_zero_evidence_is_not_a_clean_scan(self):
        source=self.root/'outside.xml'
        xml_file(source,[('https://outside.invalid/read',raw_request(),b'HTTP/1.1 200 OK\r\n\r\n{}')])
        before=self.engine.status()['traffic']
        with self.assertRaisesRegex(PolicyError,'not a clean security assessment'):evidence.ingest(self.engine.store,source)
        self.assertEqual(self.engine.status()['traffic'],before)
        initialize(self.root/'empty',self.config);empty=Engine(self.root/'empty')
        try:
            with self.assertRaisesRegex(PolicyError,'without imported'):empty.report()
        finally:empty.close()

    def test_effects_headers_and_unreviewed_endpoints(self):
        bad = [("DELETE", "/api/read", {}, ""), ("GET", "/api/edit", {}, ""),
               ("GET", "/api/read", {"Host": "evil.invalid"}, ""),
               ("GET", "/api/read", {"X-Test": "a\r\nb"}, ""),
               ("POST", "/api/read", {}, '{"action":"approve"}'),
               ("GET", "/api/read?op=delete", {}, ""),
               ("POST", "/api/read", {}, "mutation { change }"),
               ("GET", "/api/read?q=pg_sleep(2)", {}, ""),
               ("GET", "/api/read?q=DROP%2520TABLE", {}, "")]
        for method, path, headers, body in bad:
            with self.subTest(path=path, body=body), self.assertRaises(PolicyError):
                check_request(self.engine.store.config, method, "https://app.invalid" + path, headers, body)

    def test_xxe_only_explicit_known_canary(self):
        cfg = dict(self.engine.store.config, xxe_canaries=[{"uri": "file:///test-data/xxe-canary.txt", "expected_sha256": "a" * 64}])
        body = '<!DOCTYPE x [<!ENTITY marker SYSTEM "file:///test-data/xxe-canary.txt">]><x>&marker;</x>'
        check_request(cfg, "POST", "https://app.invalid/api/read", {}, body)
        for bad in [body.replace("/test-data/xxe-canary.txt", "/etc/passwd"), body.replace("file:///test-data/xxe-canary.txt", "https://callback.invalid/a"),
                    '<!DOCTYPE x SYSTEM "https://callback.invalid/x"><x/>', '<!DOCTYPE x [<!ENTITY % p "x">]><x/>']:
            with self.assertRaises(PolicyError):
                check_request(cfg, "POST", "https://app.invalid/api/read", {}, bad)

    def test_import_preserves_more_than_200_and_variants(self):
        rows = [("https://app.invalid/api/read", raw_request(body=json.dumps({"n": n}), cookie=f"session={n%2}", method="POST"),
                 b"HTTP/1.1 200 OK\r\nSet-Cookie: a=one\r\nSet-Cookie: b=two\r\n\r\n" + (b"Z" * 220000 if n == 219 else str(n).encode())) for n in range(220)]
        xml_file(self.source, rows)
        result = evidence.ingest(self.engine.store, self.source)
        self.assertEqual(result["records_seen_in_scope"], 220)
        self.assertEqual(result["total_records"], 221)
        all_rows = self.engine.store.db.execute("SELECT * FROM traffic WHERE source=? ORDER BY ordinal", (result["source_ref"],)).fetchall()
        self.assertEqual(len(all_rows[-1]["response"]), len(rows[-1][2]))
        self.assertEqual(len({r["identity_ref"] for r in all_rows}), 2)
        self.assertEqual(len(evidence.parse_http(all_rows[0]["response"])["header_pairs"]), 2)
        self.assertIsNotNone(evidence.search(self.engine.store, limit=100)["next_offset"])
        self.assertEqual(evidence.ingest(self.engine.store, self.source)["total_records"], 221)

    def test_gzip_bytes_and_bounded_view(self):
        body = "한글 " * 10000
        raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + gzip.compress(body.encode())
        self.assertEqual(evidence.parse_http(raw)["body"], body)
        self.assertTrue(evidence.parse_http(raw, max_body=100)["body_truncated"])
        parsed = evidence.legacy_module().HttpMessageParser().parse(raw)
        self.assertEqual(parsed.body, body)

    def test_native_truncated_request_not_recovered(self):
        module = evidence.legacy_module()
        resp = b"HTTP/1.1 200 OK\r\n\r\nx"
        import struct
        path = self.root / "truncated.burp"
        path.write_bytes(bytes([0x66, 0x85, 0x82, 0x80]) + struct.pack(">II", len(resp)+4, len(resp)) + resp + struct.pack(">II", 1000, 900) + b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        self.assertEqual(list(module.BurpBinaryV2Parser(str(path)).iter_traffic()), [])

    def test_native_http2_stream_boundary_duplicates_and_coverage(self):
        module = evidence.legacy_module()
        req = raw_request().replace(b"HTTP/1.1",b"HTTP/2")
        resp = b"HTTP/2 200 OK\r\nContent-Type: application/json\r\n\r\n{}"
        path = self.root / "http2.burp"
        path.write_bytes(bytes([0x66,0x85,0x82,0x80])+b"\0"*47+native_pair(req,resp)+native_pair(req,resp)+b"\0"*8+b"HTTP/2 404 Not Found\r\n\r\n")
        parser = module.BurpBinaryV2Parser(str(path));parser._SCAN_CHUNK_SIZE=64
        rows = list(parser.iter_traffic())
        self.assertEqual(len(rows),2)
        self.assertEqual(rows[0][1:],(req,resp))
        self.assertEqual(rows[1][1:],(req,resp))
        self.assertEqual(parser.coverage["response_signatures"],3)
        self.assertEqual(parser.coverage["unpaired_or_invalid"],1)
        self.assertFalse(parser.last_record_metadata["transport_scheme_verified"])
        self.assertFalse(parser.coverage["coverage_verified"])

    def test_native_transport_needs_explicit_origin_and_offsets_are_stable(self):
        source = self.root / "origin.burp"
        req = raw_request().replace(b"HTTP/1.1",b"HTTP/2")
        resp = b"HTTP/2 200 OK\r\n\r\n{}"
        source.write_bytes(bytes([0x66,0x85,0x82,0x80])+native_pair(req,resp))
        cfg = {**self.config,"scope":["http://app.invalid/api"],"read_rules":[{"method":"GET","url":"http://app.invalid/api/read","reason":"fixture read"}]}
        initialize(self.root/'unverified',cfg)
        engine = Engine(self.root/'unverified')
        try:
            evidence.ingest(engine.store,source)
            eid=evidence.search(engine.store)["items"][0]["id"]
            h=engine.hypothesize({"family":"sqli","title":"fixture","evidence_ids":[eid],"prerequisites":["read"],"expected_observation":"fixture","counterexample":"normal","stop_conditions":["error"]})
            with self.assertRaisesRegex(PolicyError,"transport is unverified"):
                engine.plan({"hypothesis_id":h["id"],"evidence_id":eid,"purpose":"fixture","expected_observation":"fixture","stop_condition":"error","effect":"read_only","role":"baseline"})
            before=eid
            evidence.ingest(engine.store,source)
            self.assertEqual(evidence.search(engine.store)["items"][0]["id"],before)
        finally:engine.close()
        initialize(self.root/'verified',dict(self.config,native_origins={"app.invalid":"https://app.invalid"}))
        engine=Engine(self.root/'verified')
        try:
            evidence.ingest(engine.store,source)
            row=engine.store.traffic(evidence.search(engine.store)["items"][0]["id"])
            self.assertEqual(row["url"],"https://app.invalid/api/read")
            self.assertTrue(json.loads(row["metadata"])["transport_scheme_verified"])
            self.assertFalse(json.loads(row["metadata"])["transaction_pairing_verified"])
            h=engine.hypothesize({"family":"sqli","title":"fixture","evidence_ids":[row['id']],"prerequisites":["read"],"expected_observation":"fixture","counterexample":"normal","stop_conditions":["error"]})
            with self.assertRaisesRegex(PolicyError,"pairing is unverified"):
                engine.plan({"hypothesis_id":h["id"],"evidence_id":row['id'],"purpose":"fixture","expected_observation":"fixture","stop_condition":"error","effect":"read_only","role":"baseline"})
        finally:engine.close()

    def test_native_old_revision_cannot_silently_mix_record_ids(self):
        source=self.root/'revision.burp'
        source.write_bytes(bytes([0x66,0x85,0x82,0x80])+native_pair(raw_request(),b"HTTP/1.1 200 OK\r\n\r\n{}"))
        config=dict(self.config,native_origins={"app.invalid":"https://app.invalid"})
        initialize(self.root/'revision',config);engine=Engine(self.root/'revision')
        try:
            evidence.ingest(engine.store,source)
            row=engine.store.db.execute("SELECT id,metadata FROM traffic LIMIT 1").fetchone()
            metadata=json.loads(row['metadata']);metadata.pop('parser_revision')
            engine.store.db.execute("UPDATE traffic SET metadata=? WHERE id=?",(json.dumps(metadata),row['id']))
            with self.assertRaisesRegex(PolicyError,"revision changed"):
                evidence.ingest(engine.store,source)
        finally:engine.close()

    def test_independent_native_request_recovers_fresh_credentials_without_response_pairing(self):
        import struct
        request = raw_request(path="/api/session", cookie="SESSION=fresh-independent-fixture")
        source = self.root / "independent.burp"
        source.write_bytes(bytes([0x66, 0x85, 0x82, 0x80]) + b"padding" * 4
                           + struct.pack(">II", len(request) + 8, len(request)) + request)
        cfg = dict(self.engine.store.config, native_origins={"app.invalid": "https://app.invalid"})
        (self.root / "project/project.json").write_text(json.dumps(cfg))
        parser_class = evidence.legacy_module().BurpBinaryV2Parser
        with patch.object(parser_class, "_SCAN_CHUNK_SIZE", 32):
            result = self.engine.call("evidence_ingest", {"source": str(source), "native_request_only": True})
        self.assertEqual(result["extraction_mode"], "request_only")
        self.assertEqual(result["parser_coverage"]["recovered_requests"], 1)
        row = self.engine.store.db.execute("SELECT * FROM traffic WHERE source=?", (result["source_ref"],)).fetchone()
        self.assertEqual(row["status"], 0)
        self.assertEqual(row["request"], request)
        self.assertEqual(row["response"], b"")
        metadata = json.loads(row["metadata"])
        self.assertFalse(metadata["transaction_pairing_verified"])
        self.assertFalse(metadata["response_present"])
        self.assertNotIn("response_offset", metadata)
        native_h = self.hypothesis(eid=row["id"], family="auth")
        with self.assertRaisesRegex(PolicyError, "pairing is unverified"):
            self.plan(native_h, eid=row["id"], role="baseline")
        h = self.engine.call("hypothesis_create", {"hypothesis": {
            "family": "auth", "title": "Fresh captured context for an existing verified read",
            "evidence_ids": [self.eid], "credential_evidence_id": row["id"],
            "prerequisites": ["Fresh same-origin context"], "expected_observation": "Working read",
            "counterexample": "Session rejected", "stop_conditions": ["Authentication failure"]}})
        plan = self.engine.call("plan_create", {"plan": {
            "hypothesis_id": h["id"], "evidence_id": self.eid, "effect": "read_only", "role": "baseline",
            "purpose": "Existing verified endpoint with captured fresh credentials", "expected_observation": "OK", "stop_condition": "Failure"}})
        with patch("burp_runtime.transport.request", return_value=response()) as network:
            run = self.engine.call("plan_execute", {"plan_id": plan["id"]})
        self.assertEqual(run["response"]["status"], 200)
        self.assertEqual(network.call_args.args[1], "https://app.invalid/api/read")
        self.assertEqual(network.call_args.args[2]["cookie"], "SESSION=fresh-independent-fixture")
        self.assertEqual(self.engine.status()["attempts"], 1)
        self.engine.call("evidence_ingest", {"source": str(source), "native_request_only": True})
        self.assertEqual(self.engine.store.db.execute("SELECT count(*) FROM traffic WHERE source=?", (result["source_ref"],)).fetchone()[0], 1)

    def test_request_only_import_rejects_wrong_format_and_nonboolean_mode(self):
        for args in [{"source": str(self.source), "native_request_only": True},
                     {"source": str(self.source), "native_request_only": "true"}]:
            with self.subTest(args=args), self.assertRaises(PolicyError):
                self.engine.call("evidence_ingest", args)

    def test_script_resource_plan_requires_actual_parent_reference_and_reviewed_rule(self):
        parent = self.plan(self.hypothesis(family="xss"), role="baseline")
        with patch("burp_runtime.transport.request", return_value=response(
                b'<html><script src="/api/current.js?v=1"></script></html>', headers=[("Content-Type", "text/html")])):
            run = self.engine.execute(parent["id"])
        h = self.hypothesis(family="xss")
        data = {"hypothesis_id": h["id"], "evidence_id": self.eid, "effect": "read_only", "role": "baseline",
                "purpose": "Read reviewed document script", "expected_observation": "JavaScript", "stop_condition": "Error",
                "resource_parent_run_id": run["id"], "changes": {"url": "https://app.invalid/api/current.js?v=1"}}
        with self.assertRaisesRegex(PolicyError, "read-only rule"):
            self.engine.plan(data)
        cfg = dict(self.engine.store.config, scope=["https://app.invalid"])
        cfg["read_rules"] = cfg["read_rules"] + [{"method": "GET", "url": "https://app.invalid/api/current.js", "reason": "Reviewed static script reference"}]
        (self.root / "project/project.json").write_text(json.dumps(cfg))
        plan = self.engine.call("plan_create", {"plan": data})
        self.assertEqual(plan["resource_parent_run_id"], run["id"])
        self.assertIn("not_original_captured", plan["request_basis"])
        with patch("burp_runtime.transport.request", return_value=response(b"/* current script */")) as network:
            self.engine.call("plan_execute", {"plan_id": plan["id"]})
        self.assertEqual(network.call_args.args[1], "https://app.invalid/api/current.js?v=1")
        for changes in [{"url": "https://app.invalid/api/current.js?v=2"},
                        {"url": "https://outside.invalid/current.js"},
                        {"url": "https://app.invalid/api/current.js?v=1", "headers": {"X-Extra": "1"}},
                        {"url": "https://app.invalid/api/current.js?v=1", "auth": "anonymous"}]:
            with self.subTest(changes=changes), self.assertRaises(PolicyError):
                self.engine.call("plan_create", {"plan": dict(data, changes=changes)})

    def test_script_resource_rejects_unsuccessful_nonhtml_and_truncated_parent(self):
        parent = self.plan(self.hypothesis(family="xss"), role="baseline")
        with patch("burp_runtime.transport.request", return_value=response(b'<script src="/api/current.js"></script>', headers=[("Content-Type", "text/html")])):
            result = self.engine.execute(parent["id"])
        run = self.engine.store.get("run", result["id"])
        h = self.hypothesis(family="xss")
        data = {"hypothesis_id": h["id"], "evidence_id": self.eid, "effect": "read_only", "role": "baseline",
                "purpose": "Fixture script", "expected_observation": "JS", "stop_condition": "Error",
                "resource_parent_run_id": run["id"], "changes": {"url": "https://app.invalid/api/current.js"}}
        for altered in [dict(run["response"], status=403), dict(run["response"], truncated=True),
                        dict(run["response"], headers=[("Content-Type", "application/json")])]:
            self.engine.store.put("run", run["id"], dict(run, response=altered))
            with self.subTest(response=altered), self.assertRaises(PolicyError):
                self.engine.plan(data)

    def test_sqlite_source_is_read_only_with_quoted_schema(self):
        path = self.root / "capture.sqlite"
        db = sqlite3.connect(path)
        db.execute('CREATE TABLE "odd""table" (url TEXT, request BLOB, response BLOB)')
        db.execute('INSERT INTO "odd""table" VALUES(?,?,?)', ("https://app.invalid/api/read", raw_request(), b"HTTP/1.1 200 OK\r\n\r\nok"))
        db.commit(); db.close()
        parser = evidence.legacy_module().SQLiteBurpParser(str(path))
        self.assertEqual(len(list(parser.iter_traffic())), 1)
        with self.assertRaises(sqlite3.OperationalError):
            parser.conn.execute('CREATE TABLE no_write(x)')
        parser.close()

    def test_identity_and_origin_changes_rejected(self):
        h = self.hypothesis()
        for changes in [{"url": "https://evil.invalid/api/read"}, {"headers": {"Cookie": "other"}}, {"url": "https://app.invalid/api/other"}]:
            with self.assertRaises(PolicyError):
                self.plan(h, changes=changes)

    def test_anonymous_auth_control_without_credential_replacement(self):
        plan = self.plan(changes={"auth": "anonymous"})
        raw = self.engine.store.get("plan", plan["id"])
        self.assertEqual(raw["identity_ref"], "anonymous")
        self.assertNotIn("cookie", raw["headers"])
        self.assertNotIn("authorization", raw["headers"])

    def test_policy_revocation_invalidates_existing_plan(self):
        plan = self.plan()
        config = json.loads((self.root / "project" / "project.json").read_text())
        config["read_rules"] = []
        (self.root / "project" / "project.json").write_text(json.dumps(config))
        with patch("burp_runtime.transport.request") as network, self.assertRaises(PolicyError):
            self.engine.execute(plan["id"])
        network.assert_not_called()

    def test_legacy_native_plan_cannot_execute_or_reuse_cache_without_verified_pairing(self):
        plan = self.plan(role="baseline")
        with patch("burp_runtime.transport.request", return_value=response()):
            self.engine.execute(plan["id"])
        row = self.engine.store.traffic(self.eid)
        metadata = json.loads(row["metadata"])
        metadata.update(format="burp_binary_v2", transport_scheme_verified=True)
        metadata.pop("transaction_pairing_verified", None)
        self.engine.store.db.execute("UPDATE traffic SET metadata=? WHERE id=?", (json.dumps(metadata), self.eid))
        with patch("burp_runtime.transport.request") as network, patch("burp_runtime.browser.subprocess.Popen") as child:
            with self.assertRaisesRegex(PolicyError, "pairing is unverified"):
                self.engine.execute(plan["id"])
            with self.assertRaisesRegex(PolicyError, "pairing is unverified"):
                self.engine.call("browser_render", {"plan_ids": [plan["id"]]})
            network.assert_not_called(); child.assert_not_called()

    def test_evidence_relations_and_unverified_chain_persist(self):
        item = self.engine.observation({"subject": "captured-session", "predicate": "may-read", "object": "fixture-object",
                                        "certainty": "inferred", "evidence_ids": [self.eid]})
        self.assertEqual(len(self.engine.relations(query="fixture-object", certainty="inferred")["items"]), 1)
        self.assertEqual(self.engine.relations(certainty="observed")["items"], [])
        with self.assertRaises(PolicyError):
            self.engine.observation({"subject": "x", "predicate": "y", "object": "z", "certainty": "observed", "evidence_ids": ["missing"]})
        a, b = self.hypothesis(family="secret"), self.hypothesis(family="file-access")
        chain = self.engine.propose_chain({"title": "Unverified dependency", "hypothesis_ids": [a["id"], b["id"]],
                                          "links": [{"from_hypothesis": a["id"], "to_hypothesis": b["id"], "required_condition": "Identifier must actually flow"}],
                                          "limitations": ["Both components unverified"]})
        self.assertEqual(chain["status"], "candidate")
        page = self.engine.hypotheses(limit=1)
        self.assertEqual(len(page["items"]), 1)
        self.assertIsNotNone(page["next_offset"])
        self.assertEqual(self.engine.work_read("chain", chain["id"])["status"], "candidate")
        with self.assertRaises(PolicyError):
            self.engine.work_read("private", "identity_salt")

    @patch("burp_runtime.transport.request", return_value=response(status=403))
    def test_403_does_not_discard_and_duplicate_experiment_rejected(self, network):
        h = self.hypothesis()
        run = self.engine.execute(self.plan(h)["id"])
        self.assertEqual(run["observation"], "authentication_or_authorization_response")
        self.assertEqual(self.engine.store.get("hypothesis", h["id"])["status"], "ready")
        with self.assertRaises(PolicyError):
            self.engine.execute(self.plan(h)["id"])
        self.assertEqual(network.call_count, 1)

    @patch("burp_runtime.transport.request", side_effect=ConnectionRefusedError())
    def test_failed_proxy_is_counted_and_no_direct_fallback(self, network):
        run = self.engine.execute(self.plan()["id"])
        self.assertEqual(run["observation"], "transport_failed_no_direct_fallback")
        self.assertEqual(network.call_count, 1)
        self.assertEqual(self.engine.status()["attempts"], 1)

    def test_http_200_application_session_expiry_is_not_success(self):
        self.assertEqual(classify(200,b'"SessionExpired"'),"session_expired")
        self.assertEqual(classify(200,b'{"statusmessage":"Session Expired"}'),"session_expired")
        self.assertEqual(classify(200,b'const text="SessionExpired";'),"unclassified")
        self.assertEqual(classify(403,b'forbidden'),"http_auth_or_authorization_error")
        h=self.hypothesis()
        with patch("burp_runtime.transport.request",return_value=response(b'"SessionExpired"')) as network:
            result=self.engine.execute(self.plan(h,role='baseline')["id"])
            self.assertEqual(result['application_state'],'session_expired')
            with self.assertRaisesRegex(PolicyError,'session was explicitly rejected'):
                self.engine.execute(self.plan(h,changes={'url':'https://app.invalid/api/read?new=condition'})['id'])
            self.assertEqual(network.call_count,1)
        self.assertEqual(self.engine.store.get('hypothesis',h['id'])['status'],'ready')

    def test_redirect_to_session_expired_marks_credentials_and_stops_followup(self):
        for location in ["/Admin/SessionExpired", "https://app.invalid/Admin/SessionExpired"]:
            self.assertEqual(classify(302, b"", [("Location", location)]), "session_expired")
        self.assertEqual(classify(302, b"", [("Location", "/Admin/SessionExpiredInformation")]), "redirect")
        h = self.hypothesis()
        with patch("burp_runtime.transport.request", return_value=response(b"", 302, [("Location", "/Admin/SessionExpired")])) as network:
            run = self.engine.execute(self.plan(h, role="baseline")["id"])
            self.assertEqual(run["application_state"], "session_expired")
            with self.assertRaisesRegex(PolicyError, "explicitly rejected as expired"):
                self.engine.execute(self.plan(h, changes={"url": "https://app.invalid/api/read?next=1"})["id"])
            self.assertEqual(network.call_count, 1)

    def test_failed_baseline_stops_followup_control(self):
        h=self.hypothesis()
        with patch('burp_runtime.transport.request',side_effect=TimeoutError()) as network:
            self.engine.execute(self.plan(h,role='baseline')['id'])
            control=self.plan(h,role='control',changes={'auth':'anonymous'})
            with self.assertRaisesRegex(PolicyError,'Baseline failed'):
                self.engine.execute(control['id'])
            self.assertEqual(network.call_count,1)

    def test_authentication_required_baseline_stops_followup(self):
        for status, body in [(200, b'{"message":"AuthenticationRequired"}'), (401, b"denied"), (403, b"denied")]:
            case = RuntimeCase(); case.setUp()
            try:
                with self.subTest(status=status), patch("burp_runtime.transport.request", return_value=response(body, status)) as network:
                    h = case.hypothesis()
                    case.engine.execute(case.plan(h, role="baseline")["id"])
                    control = case.plan(h, role="control", changes={"auth": "anonymous"})
                    with self.assertRaisesRegex(PolicyError, "Baseline failed"):
                        case.engine.execute(control["id"])
                    self.assertEqual(network.call_count, 1)
            finally:
                case.tearDown()

    def test_session_cookie_equality_ignores_load_balancer_rotation(self):
        url='https://app.invalid/api/read'
        a=evidence.credential_ref(self.engine.store,{'cookie':'SESSION=fixture; AWSALB=one'},url)
        b=evidence.credential_ref(self.engine.store,{'cookie':'SESSION=fixture; AWSALB=two'},url)
        c=evidence.credential_ref(self.engine.store,{'cookie':'SESSION=other; AWSALB=two'},url)
        self.assertEqual(a,b);self.assertNotEqual(a,c)
        self.assertEqual(evidence.redact({'credential_ref':a})['credential_ref'],a)
        self.assertEqual(evidence.redact({'credential_password':'secret'})['credential_password'],'[REDACTED]')
        self.assertEqual(evidence.redact({'credential_ref':'not-an-opaque-reference'})['credential_ref'],'[REDACTED]')

    def test_session_candidate_recency_uses_server_date_not_file_order(self):
        source=self.root/'dates.xml'
        xml_file(source,[('https://app.invalid/api/read',raw_request(cookie='SESSION=newer; AWSALB=a'),b'HTTP/1.1 200 OK\r\nDate: Mon, 28 Dec 2026 04:00:00 GMT\r\n\r\n{}'),
                         ('https://app.invalid/api/read',raw_request(cookie='SESSION=older; AWSALB=b'),b'HTTP/1.1 200 OK\r\nDate: Mon, 28 Dec 2026 00:00:00 GMT\r\n\r\n{}')])
        evidence.ingest(self.engine.store,source)
        items=self.engine.session_candidates('https://app.invalid/api/read')['items']
        self.assertIn('04:00:00',items[0]['server_date'])

    def test_same_origin_credential_binding_is_explicit_and_scoped(self):
        source=self.root/'fresh.xml'
        xml_file(source,[('https://app.invalid/api/session',raw_request(path='/api/session',cookie='SESSION=fresh'),b'HTTP/1.1 200 OK\r\n\r\n{}')])
        evidence.ingest(self.engine.store,source)
        fresh=evidence.search(self.engine.store,query='/api/session')['items'][0]['id']
        hdata={'family':'auth','title':'bound fixture','evidence_ids':[self.eid],'credential_evidence_id':fresh,'prerequisites':['same origin'],'expected_observation':'fixture','counterexample':'normal','stop_conditions':['error']}
        h=self.engine.hypothesize(hdata);plan=self.plan(h,role='baseline')
        raw=self.engine.store.get('plan',plan['id'])
        self.assertEqual(raw['headers']['cookie'],'SESSION=fresh')
        self.assertEqual(raw['credential_evidence_id'],fresh)
        self.engine.store.db.execute("UPDATE traffic SET url='https://other.invalid/api/session' WHERE id=?",(fresh,))
        with self.assertRaisesRegex(PolicyError,'same origin'):self.engine.hypothesize(hdata)

    def test_expired_probe_and_status_only_probe_cannot_confirm(self):
        for probe_body,status_only in [(b'"SessionExpired"',False),(b'normal',True)]:
            h=self.hypothesis(family='auth' if status_only else 'sqli')
            plans=[self.plan(h,role='baseline'),self.plan(h,role='control',changes={'url':'https://app.invalid/api/read?control=1'}),self.plan(h,changes={'url':'https://app.invalid/api/read?probe=1'})]
            with patch('burp_runtime.transport.request',side_effect=[response(b'normal'),response(b'normal'),response(probe_body)]):
                runs=[self.engine.execute(p['id']) for p in plans]
            review={'hypothesis_id':h['id'],'status':'supported','finding':'must be rejected','evidence_run_ids':[r['id'] for r in runs],
                    'alternative_explanations':['session failure or normal response'],'limitations':['fixture'],
                    'proof_checks':[{'run_id':runs[1]['id'],'kind':'body_not_contains','value':'SessionExpired'},
                                    {'run_id':runs[2]['id'],'kind':'status_equals' if status_only else 'body_contains','value':200 if status_only else 'SessionExpired'}]}
            with self.assertRaises(PolicyError):self.engine.review(review)
            # Separate simulated credential health between these independent cases.
            self.engine.store.db.execute("DELETE FROM objects WHERE kind='credential_health'")

    @patch("burp_runtime.transport.request", return_value=response())
    def test_budget_shared_across_hypothesis_names(self, network):
        self.engine.store.config["limits"]["max_per_hypothesis"] = 1
        self.engine.execute(self.plan(changes={"url": "https://app.invalid/api/read?q=a"})["id"])
        with self.assertRaises(PolicyError):
            self.engine.execute(self.plan(changes={"url": "https://app.invalid/api/read?q=b"})["id"])
        self.assertEqual(network.call_count, 1)

    @patch("burp_runtime.transport.request", return_value=response(status=500))
    def test_error_circuit_breaker(self, network):
        self.engine.store.config["limits"]["max_consecutive_errors"] = 2
        for n in range(2):
            self.engine.execute(self.plan(changes={"url": f"https://app.invalid/api/read?q={n}"})["id"])
        with self.assertRaises(PolicyError):
            self.engine.execute(self.plan(changes={"url": "https://app.invalid/api/read?q=third"})["id"])
        self.assertEqual(network.call_count, 2)

    def test_supported_review_requires_control_evidence(self):
        h = self.hypothesis()
        with self.assertRaises(PolicyError):
            self.engine.review({"hypothesis_id": h["id"], "status": "supported", "finding": "not enough evidence",
                                "evidence_run_ids": ["unknown"], "alternative_explanations": ["normal"], "limitations": ["fixture"]})

    def denied_control_review(self, status=403, control_body=b'{"message":"AuthenticationRequired"}'):
        h = self.hypothesis(family="auth")
        plans = [self.plan(h, role="baseline"),
                 self.plan(h, role="control", changes={"auth": "anonymous"}),
                 self.plan(h, changes={"auth": "anonymous", "headers": {"X-Fixture-View": "alternate"}})]
        with patch("burp_runtime.transport.request", side_effect=[
                response(b"owned baseline"), response(control_body, status), response(b"SYNTHETIC-PROTECTED")]):
            runs = [self.engine.execute(p["id"]) for p in plans]
        return {"hypothesis_id": h["id"], "status": "supported", "finding": "Synthetic alternate-view discrepancy",
                "evidence_run_ids": [r["id"] for r in runs], "alternative_explanations": ["Controlled fixture only"],
                "limitations": ["Not a target vulnerability"], "negative_control_basis": "Normal anonymous view is denied",
                "proof_checks": [{"run_id": runs[1]["id"], "kind": "status_equals", "value": status},
                                 {"run_id": runs[2]["id"], "kind": "body_contains", "value": "SYNTHETIC-PROTECTED"}]}

    def test_explicit_denied_control_can_support_authorization_discrepancy(self):
        for status in [401, 403]:
            case = RuntimeCase(); case.setUp()
            try:
                with self.subTest(status=status):
                    result = case.engine.review(case.denied_control_review(status))
                    self.assertEqual(result["status"], "supported")
                    self.assertFalse(result["reviews"][-1]["reportable_vulnerability"])
            finally:
                case.tearDown()

    def test_denied_control_requires_basis_and_explicit_status_check(self):
        review = self.denied_control_review()
        for missing in ["basis", "status_check"]:
            invalid = json.loads(json.dumps(review))
            if missing == "basis":
                invalid.pop("negative_control_basis")
            else:
                invalid["proof_checks"][0] = {"run_id": review["evidence_run_ids"][1], "kind": "body_contains", "value": "AuthenticationRequired"}
            with self.subTest(missing=missing), self.assertRaises(PolicyError):
                self.engine.review(invalid)

    def test_expected_denial_does_not_hide_expired_control_or_failed_baseline(self):
        review = self.denied_control_review(control_body=b'"SessionExpired"')
        with self.assertRaisesRegex(PolicyError, "authentication failure"):
            self.engine.review(review)
        # A denial exception applies only to the negative control, never the baseline.
        baseline = self.engine.store.get("run", review["evidence_run_ids"][0])
        baseline["response"] = response(b'"AuthenticationRequired"', 403)
        self.engine.store.put("run", baseline["id"], baseline)
        with self.assertRaisesRegex(PolicyError, "authentication failure"):
            self.engine.review(review)

    def test_cached_browser_plan_rechecks_revoked_rule_before_starting_browser(self):
        plan = self.plan(role="baseline")
        with patch("burp_runtime.transport.request", return_value=response()):
            self.engine.execute(plan["id"])
        cfg = dict(self.engine.store.config, read_rules=[])
        (self.root / "project/project.json").write_text(json.dumps(cfg))
        with patch("burp_runtime.browser.subprocess.Popen") as child, patch("burp_runtime.transport.request") as network:
            with self.assertRaisesRegex(PolicyError, "read-only rule"):
                self.engine.call("browser_render", {"plan_ids": [plan["id"]]})
            child.assert_not_called(); network.assert_not_called()

    def test_cached_browser_plan_rejects_known_expired_credentials(self):
        plan = self.plan(role="baseline")
        with patch("burp_runtime.transport.request", return_value=response(b'"SessionExpired"')):
            self.engine.execute(plan["id"])
        with patch("burp_runtime.browser.subprocess.Popen") as child:
            with self.assertRaisesRegex(PolicyError, "expired"):
                self.engine.call("browser_render", {"plan_ids": [plan["id"]]})
            child.assert_not_called()

    def test_browser_preflight_rejects_stale_unused_plan_and_invalid_limits(self):
        plan = self.plan(role="baseline")
        cfg = dict(self.engine.store.config, scope=["https://app.invalid"])
        (self.root / "project/project.json").write_text(json.dumps(cfg))
        with patch("burp_runtime.browser.subprocess.Popen") as child:
            with self.assertRaisesRegex(PolicyError, "predates"):
                self.engine.call("browser_render", {"plan_ids": [plan["id"]]})
            for args in [{"plan_ids": [plan["id"], plan["id"]]}, {"plan_ids": [{}]},
                         {"plan_ids": [plan["id"]], "settle_ms": True}, {"plan_ids": [plan["id"]], "settle_ms": 0.5}]:
                with self.subTest(args=args), self.assertRaises(PolicyError):
                    self.engine.call("browser_render", args)
            child.assert_not_called()

    def test_blocked_hypothesis_needs_no_network_attempt(self):
        h = self.hypothesis(family="xxe")
        result = self.engine.review({"hypothesis_id": h["id"], "status": "blocked", "finding": "No prepared local canary",
                                     "evidence_run_ids": [], "alternative_explanations": ["XML parser behavior unknown"], "limitations": ["No OOB permitted"]})
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(self.engine.status()["attempts"], 0)

    def test_end_to_end_proof_checks_chain_and_report(self):
        marker = "fixture-object-12345"
        hypotheses, probes = [], []
        for family in ["secret", "file-access"]:
            h = self.hypothesis(family=family)
            baseline = self.plan(h, role="baseline")
            control = self.plan(h, role="control", changes={"url": "https://app.invalid/api/read?fixture=control"})
            probe_url = "https://app.invalid/api/read?fixture=probe" + ("&object=" + marker if family == "file-access" else "")
            probe = self.plan(h, changes={"url": probe_url})
            with patch("burp_runtime.transport.request", side_effect=[response(b"normal"), response(b"normal-control"), response(marker.encode())]):
                runs = [self.engine.execute(p["id"]) for p in [baseline, control, probe]]
            review = {"hypothesis_id": h["id"], "status": "supported", "finding": "Synthetic fixture only; not a target vulnerability",
                      "evidence_run_ids": [r["id"] for r in runs], "alternative_explanations": ["Controlled fixture behavior"], "limitations": ["Unit-test semantics only"],
                      "proof_checks": [{"run_id": runs[1]["id"], "kind": "body_not_contains", "value": marker},
                                       {"run_id": runs[2]["id"], "kind": "body_contains", "value": marker}]}
            bad = dict(review, proof_checks=[{"run_id": runs[2]["id"], "kind": "body_contains", "value": "not-observed"}])
            with self.assertRaises(PolicyError):
                self.engine.review(bad)
            result = self.engine.review(review)
            self.assertEqual(result["status"], "supported")
            hypotheses.append(h["id"]); probes.append(runs[2]["id"])
        chain = {"title": "Synthetic observed-value flow", "hypothesis_ids": hypotheses,
                 "links": [{"from_run": probes[0], "to_run": probes[1], "value": marker, "condition": "fixture object identifier flows"}],
                 "limitations": ["Observed flow alone does not prove security causality"]}
        result = self.engine.chain(chain)
        self.assertEqual(result["status"], "supported_components_with_observed_flow")
        self.assertNotIn(marker, json.dumps(result))
        with self.assertRaises(PolicyError):
            self.engine.chain(dict(chain, links=[dict(chain["links"][0], value="unknown-object")]))
        report = Path(self.engine.report()["path"]).read_text()
        self.assertIn("Synthetic observed-value flow", report)
        self.assertIn("Unit-test semantics only", report)
        self.assertIn('Reportable vulnerability assessments: 0',report)

    def test_cve_import_requires_provenance(self):
        self.assertEqual(len(knowledge.seeds()), 18)
        with self.assertRaises(PolicyError):
            knowledge.add(self.engine.store, {"id": "CVE-TEST"})
        self.assertTrue(knowledge.search(self.engine.store, family="xxe")["items"])
        self.assertGreaterEqual(knowledge.status(self.engine.store)["entry_kinds"]["cve_reference"], 8)

    def test_mcp_initialize_tools_error_and_status(self):
        requests = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "project_status", "arguments": {}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "arbitrary_command", "arguments": {}}}]
        out = io.StringIO()
        serve(self.engine, io.StringIO("\n".join(json.dumps(r) for r in requests)), out)
        replies = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(len(replies), 4)
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(len(replies[1]["result"]["tools"]), 32)
        self.assertFalse(replies[2]["result"]["isError"])
        self.assertTrue(replies[3]["result"]["isError"])

    def test_exact_fixed_proxy_even_with_no_proxy_environment(self):
        class Response:
            status = 302
            def getheaders(self): return [("Location", "http://outside.invalid/")]
            def read1(self, n): return b""
        with patch.dict(os.environ, {"NO_PROXY": "*", "HTTP_PROXY": "http://bad.invalid:9999"}), patch("http.client.HTTPConnection") as connection:
            conn = connection.return_value
            conn.sock = None
            conn.getresponse.return_value = Response()
            result = transport.request("GET", "http://127.0.0.1:12345/api/read", {}, "", self.engine.store.config["limits"])
            connection.assert_called_once_with("127.0.0.1", 8888, timeout=10)
            self.assertEqual(conn.request.call_args.args[1], "http://127.0.0.1:12345/api/read")
            self.assertFalse(result["redirect_followed"])

    def test_https_connect_fixed_proxy_and_tls_verification(self):
        class Response:
            status = 200
            def getheaders(self): return []
            def read1(self, n): return b""
        with patch("http.client.HTTPSConnection") as connection:
            connection.return_value.sock = None
            connection.return_value.getresponse.return_value = Response()
            transport.request("GET", "https://app.invalid/api/read", {}, "", self.engine.store.config["limits"])
            self.assertEqual(connection.call_args.args, ("127.0.0.1", 8888))
            self.assertTrue(connection.call_args.kwargs["context"].check_hostname)
            connection.return_value.set_tunnel.assert_called_once_with("app.invalid", 443)

    @unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(), "macOS sandbox only")
    def test_browser_sandbox_denies_outbound_socket(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0)); listener.listen()
            port = listener.getsockname()[1]
            code = f"import socket; socket.create_connection(('127.0.0.1',{port}),timeout=1)"
            result = subprocess.run(["sandbox-exec", "-p", "(version 1)(allow default)(deny network-outbound)", sys.executable, "-c", code], capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Operation not permitted", result.stderr)

    @unittest.skipUnless(sys.platform == "darwin" and binary_path(), "Installed Obscura/macOS required")
    def test_actual_obscura_brokered_render_without_target_network(self):
        h = self.hypothesis(family="xss")
        plan = self.plan(h, role="baseline")
        html = b'<html><head><title>Fixture</title></head><body><div id="v">before</div><form><input name="q"></form><script>document.getElementById("v").textContent="after";alert("owned-broker-fixture-marker");fetch("https://outside.invalid/blocked").catch(()=>{});</script></body></html>'
        with patch("burp_runtime.transport.request", return_value=response(html, headers=[("Content-Type", "text/html")])) as network:
            result = render(self.engine, [plan["id"]], settle_ms=100)
        self.assertEqual(result["result"]["title"], "Fixture")
        self.assertIn("after", result["result"]["text"])
        self.assertEqual(network.call_count, 1)
        self.assertTrue(any("outside.invalid" in x["url"] for x in result["blocked_requests"]))
        self.assertEqual(result["result"]["forms"], [{"url": plan["url"], "method": "GET"}])
        self.assertEqual(result["new_run_ids"], result["run_ids"])
        self.assertEqual(result["reused_run_ids"], [])
        self.assertIsInstance(result["result"]["dialog_events_verified"], bool)
        if result["result"]["dialog_events_verified"]:
            self.assertEqual(result["result"]["dialogs"][0]["message_sha256"], digest(b"owned-broker-fixture-marker"))
            self.assertFalse(result["result"]["dialogs"][0]["message_truncated"])
        else:
            self.assertIn("not evidence of non-execution", result["result"]["event_limitation"])
        self.assertNotIn("owned-broker-fixture-marker", json.dumps(result["result"]["dialogs"]))

    @unittest.skipUnless(sys.platform == "darwin" and binary_path(), "Installed Obscura/macOS required")
    def test_obscura_brokers_script_resource_and_reuses_saved_results(self):
        script_url = "https://app.invalid/api/script.js"
        self.engine.store.config["read_rules"].append({"method": "GET", "url": script_url, "reason": "Fixture JS resource"})
        source = self.root / "resource.xml"
        xml_file(source, [(script_url, raw_request(path="/api/script.js"), b"HTTP/1.1 200 OK\r\n\r\n// fixture")])
        evidence.ingest(self.engine.store, source)
        eid = evidence.search(self.engine.store, query="/api/script.js")["items"][0]["id"]
        document_plan = self.plan(self.hypothesis(family="xss"), role="baseline")
        script_plan = self.plan(self.hypothesis(eid=eid, family="xss"), role="baseline", eid=eid)
        html = b'<html><head><title>Resource fixture</title></head><body><p id="x">before</p><script src="/api/script.js"></script></body></html>'
        script = b'document.getElementById("x").textContent="resource executed";'
        with patch("burp_runtime.transport.request", side_effect=lambda method,url,*args,**kwargs: response(script if url == script_url else html, headers=[("Content-Type", "text/javascript" if url == script_url else "text/html")])) as network:
            # Pre-existing root response is reused by rendering, without a second request.
            saved = self.engine.execute(document_plan["id"])
            result = render(self.engine, [document_plan["id"], script_plan["id"]], settle_ms=100)
        self.assertEqual(network.call_count, 2)
        self.assertIn("resource executed", result["result"]["text"])
        self.assertEqual(len(result["run_ids"]), 2)
        self.assertEqual(result["reused_run_ids"], [saved["id"]])
        self.assertEqual(len(result["new_run_ids"]), 1)


if __name__ == "__main__":
    unittest.main()
