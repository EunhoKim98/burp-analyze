from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import time
import uuid
import email.utils
from pathlib import Path
from urllib.parse import urlsplit

from . import PROXY_URL, evidence, knowledge, transport, bundles, knowledge_content
from .policy import PolicyError, canonical_url, check_request, origin
from .store import Store, digest, dump, now
from .response_state import classify, AUTH_FAILURE_STATES, INVALID_BASELINE_STATES


FAMILIES = {s[0] for s in knowledge.SEEDS}
STATUSES = {"candidate", "ready", "supported", "refuted", "inconclusive", "blocked"}


def required(data, keys):
    for key in keys:
        if key not in data or not data[key]:
            raise PolicyError(f"Missing required field: {key}")


class Engine:
    def __init__(self, project):
        self.store = Store(project)
        self._config_file = (self.store.root / "project.json").read_bytes()

    def close(self):
        self.store.close()

    def status(self):
        from .browser import binary_path
        hypotheses = self.store.all("hypothesis")
        return {"project": str(self.store.root), "proxy": PROXY_URL,
                "knowledge": knowledge.status(self.store),
                "traffic": self.store.db.execute("SELECT count(*) FROM traffic").fetchone()[0],
                "attempts": self.store.db.execute("SELECT count(*) FROM attempts").fetchone()[0],
                "hypothesis_count": len(hypotheses),
                "hypotheses": [{k: h[k] for k in ["id", "title", "family", "status"]} for h in hypotheses[:30]],
                "hypothesis_next_offset": 30 if len(hypotheses) > 30 else None,
                "chains": [{k: c[k] for k in ["id", "title", "status"]} for c in self.store.all("chain")[:30]],
                "source_coverage": self.store.all("coverage"),
                "crawls": [{k:c[k] for k in ["id","status","pages_visited","pending_discoveries","stop_reason"]} for c in sorted(self.store.all("crawl"),key=lambda x:x["created"],reverse=True)[:3]],
                "bundle_analyses": sorted(self.store.all("bundle_analysis"), key=lambda x:x["created"], reverse=True)[:3],
                "credential_health": self.store.all("credential_health"),
                "obscura_installed": bool(binary_path()),
                "limits": self.store.config["limits"], "read_rules": len(self.store.config.get("read_rules", []))}

    def hypotheses(self, status=None, limit=30, offset=0):
        limit, offset = int(limit), int(offset)
        if not 1 <= limit <= 100 or offset < 0 or status not in STATUSES | {None}:
            raise PolicyError("Invalid hypothesis list parameters")
        rows = [h for h in self.store.all("hypothesis") if status is None or h["status"] == status]
        return {"items": [{k:h[k] for k in ["id", "title", "family", "status", "evidence_ids"]} for h in rows[offset:offset+limit]],
                "next_offset": offset+limit if len(rows)>offset+limit else None}

    def session_candidates(self, url):
        url=canonical_url(url)
        groups={}
        for row in self.store.db.execute("SELECT * FROM traffic WHERE url=? ORDER BY ordinal",(url,)):
            req,resp=evidence.parse_http(row['request']),evidence.parse_http(row['response'])
            ref=evidence.credential_ref(self.store,req['headers'],row['url'])
            if ref=='anonymous':continue
            date=resp['headers'].get('date')
            try:epoch=email.utils.parsedate_to_datetime(date).timestamp()
            except (ValueError,TypeError,AttributeError,OverflowError):epoch=0
            candidate={'credential_ref':ref,'evidence_id':row['id'],'server_date':date,'server_epoch_hint':epoch,'credential_context_count':1}
            if ref in groups:
                candidate['credential_context_count']=groups[ref]['credential_context_count']+1
                if epoch<groups[ref]['server_epoch_hint']:
                    groups[ref]['credential_context_count']=candidate['credential_context_count'];continue
            groups[ref]=candidate
        items=sorted(groups.values(),key=lambda x:x['server_epoch_hint'],reverse=True)
        for item in items:
            try:item['health']=self.store.get('credential_health',item['credential_ref']).get('state','unknown')
            except PolicyError:item['health']='unknown'
        return {'items':items,'note':'Server Date is a recency hint, not capture time. Credential equality is not verified account/role identity. Do not cycle rejected credentials.'}

    def work_read(self, kind, object_id):
        if kind not in {"hypothesis", "plan", "chain", "observation", "browser", "bundle_analysis", "crawl", "discovery"}:
            raise PolicyError("Use evidence_read/run_read for evidence, or select hypothesis/plan/chain/observation/browser/bundle_analysis/crawl/discovery")
        obj = self.store.get(kind, object_id)
        if kind == "discovery": obj = {**obj, "url": evidence.public_url(obj["url"])}
        return self.public_plan(obj) if kind == "plan" else evidence.redact(obj)

    def candidates(self, limit=30, offset=0):
        page = evidence.search(self.store, limit=limit, offset=offset)
        items = []
        patterns = knowledge.seeds()
        for row in page["items"]:
            raw = self.store.traffic(row["id"])
            req, resp = evidence.parse_http(raw["request"]), evidence.parse_http(raw["response"])
            text = (raw["url"] + " " + str(req["headers"]) + " " + req["body"] + " " + str(resp["headers"]) + " " + resp["body"]).lower()
            matches = []
            for pattern in patterns:
                signals = [s for s in pattern.get("signals", []) if s.lower() in text]
                if signals:
                    matches.append({"knowledge_id": pattern["id"], "family": pattern["family"], "signals": signals})
            references=knowledge_content.for_traffic(self.store,row['id'])
            if matches or references['items']:
                items.append({"evidence": row, "matches": matches, "knowledge": references, "status": "candidate",
                              "note": "Keyword triage only; no vulnerability is confirmed."})
        return {"items": items, "next_offset": page["next_offset"]}

    def evidence_search(self, **args):
        result=evidence.search(self.store,**args)
        for item in result['items']:item['knowledge']=knowledge_content.for_traffic(self.store,item['id'])
        return result

    def evidence_read(self, **args):
        result=evidence.read(self.store,**args)
        result['knowledge']=knowledge_content.for_traffic(self.store,args['evidence_id'])
        return result

    def hypothesize(self, data):
        required(data, ["family", "title", "evidence_ids", "prerequisites", "expected_observation", "counterexample", "stop_conditions"])
        if data["family"] not in FAMILIES:
            raise PolicyError("Unknown vulnerability family")
        rows = [self.store.traffic(i) for i in data["evidence_ids"]]
        bound=self.store.traffic(data['credential_evidence_id']) if data.get('credential_evidence_id') else None
        if bound and any(origin(bound['url'])!=origin(r['url']) for r in rows):
            raise PolicyError('Credential evidence must be captured at exactly the same origin as the tested endpoint')
        def credential(row):
            selected=bound or row
            return evidence.credential_ref(self.store,evidence.parse_http(selected["request"])["headers"],selected["url"])
        # Stable group stops request-budget resets by renaming a hypothesis.
        groups = sorted({f"{data['family']}:{r['method']}:{origin(r['url'])}{urlsplit(r['url']).path}:{credential(r)}" for r in rows})
        if len(groups) != 1:
            raise PolicyError("One hypothesis must refer to one family/endpoint/captured identity; connect hypotheses using chains")
        ident = "h-" + uuid.uuid4().hex[:12]
        obj = {k: data[k] for k in ["family", "title", "evidence_ids", "prerequisites", "expected_observation", "counterexample", "stop_conditions"]}
        obj.update(id=ident, status="candidate", budget_key=digest(groups[0].encode()),
                   identity_ref=rows[0]["identity_ref"], credential_ref=credential(rows[0]), created=now(), reviews=[])
        if bound:obj['credential_evidence_id']=bound['id']
        self.store.put("hypothesis", ident, obj)
        self.store.audit("hypothesis_created", {"id": ident})
        return obj

    def observation(self, data):
        required(data, ["subject", "predicate", "object", "certainty", "evidence_ids"])
        if data["certainty"] not in {"observed", "inferred"}:
            raise PolicyError("Observation certainty must be observed or inferred")
        for ident in data["evidence_ids"]:
            if ident.startswith("r-"):
                self.store.get("run", ident)
            else:
                self.store.traffic(ident)
        obj = {k: data[k] for k in ["subject", "predicate", "object", "certainty", "evidence_ids"]}
        obj.update(id="o-" + uuid.uuid4().hex[:12], created=now(), assessed_by="calling_agent")
        self.store.put("observation", obj["id"], obj)
        return obj

    def relations(self, query="", certainty=None, limit=30, offset=0):
        if certainty not in {None, "observed", "inferred"} or not 1 <= int(limit) <= 100 or int(offset) < 0:
            raise PolicyError("Invalid relation search parameters")
        items = [x for x in self.store.all("observation") if (certainty is None or x["certainty"] == certainty) and query.lower() in dump(x).lower()]
        limit, offset = int(limit), int(offset)
        return {"items": evidence.redact(items[offset:offset+limit]), "next_offset": offset+limit if len(items)>offset+limit else None}

    def propose_chain(self, data):
        required(data, ["title", "hypothesis_ids", "links", "limitations"])
        identifiers = data["hypothesis_ids"]
        if len(set(identifiers)) < 2:
            raise PolicyError("A candidate chain needs at least two distinct hypotheses")
        for ident in identifiers:
            self.store.get("hypothesis", ident)
        for link in data["links"]:
            required(link, ["from_hypothesis", "to_hypothesis", "required_condition"])
            if link["from_hypothesis"] not in identifiers or link["to_hypothesis"] not in identifiers or link["from_hypothesis"] == link["to_hypothesis"]:
                raise PolicyError("Invalid candidate chain edge")
        obj = {k: data[k] for k in ["title", "hypothesis_ids", "links", "limitations"]}
        obj.update(id="c-" + uuid.uuid4().hex[:12], status="candidate", created=now(),
                   note="Proposed dependency only. Components and causal links are not confirmed.")
        self.store.put("chain", obj["id"], obj)
        return obj

    def plan(self, data):
        required(data, ["hypothesis_id", "evidence_id", "purpose", "expected_observation", "stop_condition"])
        if data.get("effect") != "read_only" or data.get("role") not in {"baseline", "control", "probe"}:
            raise PolicyError("A plan needs effect=read_only and role=baseline/control/probe")
        h = self.store.get("hypothesis", data["hypothesis_id"])
        if data["evidence_id"] not in h["evidence_ids"]:
            raise PolicyError("Plan evidence is not attached to hypothesis")
        row = self.store.traffic(data["evidence_id"])
        self.check_evidence_provenance(data["evidence_id"])
        parsed = evidence.parse_http(row["request"])
        try:
            body = parsed["encoded_body"].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PolicyError("Active replay of binary bodies is unsupported") from exc
        if parsed["headers"].get("content-encoding") or parsed["headers"].get("transfer-encoding"):
            raise PolicyError("Replay of encoded/chunked request bodies is unsupported")
        changes = data.get("changes", {})
        if not isinstance(changes, dict) or set(changes) - {"url", "body", "headers", "auth"}:
            raise PolicyError("Supported changes: url, body, headers, auth=captured/anonymous")
        if changes.get("auth", "captured") not in {"captured", "anonymous"}:
            raise PolicyError("Authentication mode must be captured or anonymous")
        url = canonical_url(changes.get("url", row["url"]))
        if origin(url) != origin(row["url"]):
            raise PolicyError("Credentials and captured requests cannot move to another origin")
        discovery = None
        resource_parent = None
        if data.get("resource_parent_run_id"):
            if data.get("discovery_id"):
                raise PolicyError("Use either a navigation discovery or a script-resource parent")
            if row["method"] != "GET" or body or set(changes) - {"url"}:
                raise PolicyError("Derived script resources permit only an empty-body GET URL change")
            if not re.search(r"\.(?:m?js|cjs)$", urlsplit(url).path, re.I):
                raise PolicyError("Derived script resources require a JavaScript file path")
            resource_parent = self.store.get("run", data["resource_parent_run_id"])
            parent_plan = self.store.get("plan", resource_parent["plan_id"])
            response = resource_parent.get("response", {})
            if (parent_plan["evidence_id"] != row["id"]
                    or resource_parent.get("credential_ref", resource_parent["identity_ref"]) != h.get("credential_ref", h["identity_ref"])):
                raise PolicyError("Script resource must retain its document evidence and captured credential context")
            if (not response or response.get("truncated") or not 200 <= response["status"] < 300
                    or classify(response["status"], base64.b64decode(response["body_base64"]), response["headers"]) in INVALID_BASELINE_STATES):
                raise PolicyError("Script resource parent must be a successful, complete document response")
            raw = ("HTTP/1.1 200 Stored\r\n" + "".join(k + ": " + v + "\r\n" for k, v in response["headers"]) + "\r\n").encode("latin-1") + base64.b64decode(response["body_base64"])
            document = evidence.parse_http(raw, max_body=self.store.config["limits"]["max_response_bytes"])
            if (document["body_truncated"] or document["headers"].get("content-type", "").split(";", 1)[0].strip().lower()
                    not in {"text/html", "application/xhtml+xml"}):
                raise PolicyError("Script resource parent must contain bounded HTML")
            scripts = bundles.Scripts(); scripts.feed(document["body"])
            base = bundles._url(scripts.base_href, parent_plan["url"]) if scripts.base_href else parent_plan["url"]
            references = {bundles._url(ref["value"], base) for ref in scripts.refs} if base else set()
            if url not in references:
                raise PolicyError("Script resource URL must exactly match a script_src reference in the stored document")
        if data.get("discovery_id"):
            discovery = self.store.get("discovery", data["discovery_id"])
            url = canonical_url(changes.get("url", discovery["url"]))
            if discovery["parent_evidence_id"] != row["id"] or discovery["url"] != url:
                raise PolicyError("Discovery does not match the parent evidence and exact destination URL")
            if discovery.get("source") != "rendered_anchor" or not 1 <= discovery.get("depth", 0) <= 3:
                raise PolicyError("Only depth 1..3 rendered anchors can derive navigation plans")
            if row["method"] != "GET" or body or set(changes) - {"url"}:
                raise PolicyError("Derived navigation permits only a GET URL change from an empty-body parent; no header/body/auth changes")
            from .crawl import navigation_allowed
            navigation_allowed(self.store.config, url, row["url"])
        if urlsplit(url).path != urlsplit(row["url"]).path and not discovery and not resource_parent:
            raise PolicyError("Use evidence captured at the destination endpoint or a rendered-anchor discovery for navigation")
        excluded = {"host", "content-length", "transfer-encoding", "connection", "accept-encoding", "proxy-connection", "upgrade", "trailer", "te"}
        headers = {k: v for k, v in parsed["headers"].items() if k not in excluded}
        bound=self.store.traffic(h['credential_evidence_id']) if h.get('credential_evidence_id') else None
        if bound:
            if origin(bound['url'])!=origin(url):raise PolicyError('Credential origin mismatch')
            selected_headers=evidence.parse_http(bound['request'])['headers']
            headers={k:v for k,v in headers.items() if k not in {'cookie','authorization'}}
            headers.update({k:v for k,v in selected_headers.items() if k in {'cookie','authorization'}})
        overrides = changes.get("headers", {})
        if not isinstance(overrides, dict):
            raise PolicyError("Header changes must be an object")
        if any(k.lower() in {"cookie", "authorization", "proxy-authorization"} for k in overrides):
            raise PolicyError("Captured identity cannot be replaced; use another captured evidence record")
        headers.update({k.lower(): v for k, v in overrides.items()})
        if changes.get("auth") == "anonymous":
            headers = {k: v for k, v in headers.items() if k.lower() not in {"cookie", "authorization"}}
        body = changes.get("body", body)
        if not isinstance(body, str):
            raise PolicyError("Body must be UTF-8 text")
        check_request(self.store.config, row["method"], url, headers, body)
        if data["role"] == "baseline" and changes and not discovery and not resource_parent:
            raise PolicyError("Baseline must reproduce captured application request without mutations")
        obj = {k: data[k] for k in ["hypothesis_id", "evidence_id", "purpose", "expected_observation", "stop_condition", "effect", "role"]}
        obj.update(id="p-" + uuid.uuid4().hex[:12], method=row["method"], url=url, headers=headers, body=body,
                   identity_ref="anonymous" if changes.get("auth") == "anonymous" else (bound or row)["identity_ref"], policy_sha256=digest(dump(self.store.config).encode()),
                   credential_ref="anonymous" if changes.get("auth") == "anonymous" else evidence.credential_ref(self.store,headers,url),
                   credential_evidence_id=h.get('credential_evidence_id'),
                   request_key=digest(dump([h["budget_key"], row["method"], url, headers, body]).encode()), created=now())
        if discovery:
            obj.update(discovery_id=discovery["id"], parent_browser_id=discovery["parent_browser_id"],
                       request_basis="derived_GET_navigation_not_original_captured_request")
        if resource_parent:
            obj.update(resource_parent_run_id=resource_parent["id"],
                       resource_parent_body_sha256=digest(base64.b64decode(resource_parent["response"]["body_base64"])),
                       request_basis="derived_GET_script_resource_not_original_captured_request")
        self.store.put("plan", obj["id"], obj)
        h["status"] = "ready"
        self.store.put("hypothesis", h["id"], h)
        return self.public_plan(obj)

    @staticmethod
    def public_plan(plan):
        return {**{k: v for k, v in plan.items() if k not in {"headers", "body", "url"}},
                "url": evidence.public_url(plan["url"]), "headers": evidence.redact(plan["headers"]),
                "body_preview": evidence.redact(plan["body"][:1000])}

    def check_evidence_provenance(self, evidence_id):
        metadata = json.loads(self.store.traffic(evidence_id)["metadata"])
        if metadata.get("format") == "burp_binary_v2":
            if not metadata.get("transport_scheme_verified"):
                raise PolicyError("Native request transport is unverified. Use XML export or reimport into a project with an explicit native_origins mapping")
            if metadata.get("transaction_pairing_verified") is not True:
                raise PolicyError("Native request/response pairing is unverified; physical adjacency can connect different transactions. Import an authoritative Burp XML export before active validation")

    def execute(self, plan_id):
        current_file = (self.store.root / "project.json").read_bytes()
        if current_file != self._config_file:
            from .policy import validate_config
            self.store.config = validate_config(json.loads(current_file))
            self._config_file = current_file
        plan = self.store.get("plan", plan_id)
        self.check_evidence_provenance(plan["evidence_id"])
        h = self.store.get("hypothesis", plan["hypothesis_id"])
        if digest(dump(self.store.config).encode()) != plan["policy_sha256"]:
            raise PolicyError("Project settings changed; create a new plan")
        check_request(self.store.config, plan["method"], plan["url"], plan["headers"], plan["body"])
        try:
            health = self.store.get("credential_health", plan.get("credential_ref",plan["identity_ref"]))
        except PolicyError:
            health = {}
        if plan["identity_ref"] != "anonymous" and health.get("state") == "session_expired":
            raise PolicyError("Captured session was explicitly rejected as expired. Obtain fresh captured credentials; do not keep testing this session")
        if plan['role']!='baseline':
            baseline_runs=[r for r in self.store.all('run') if r['hypothesis_id']==h['id'] and self.store.get('plan',r['plan_id'])['role']=='baseline']
            if baseline_runs:
                last=max(baseline_runs,key=lambda r:r['created'])
                if (last.get('application_state') in INVALID_BASELINE_STATES or 'transport_error' in last
                        or last.get('response',{}).get('status',0)>=500
                        or last.get('response',{}).get('status') in {401,403,429}
                        or last.get('response',{}).get('truncated')):
                    raise PolicyError('Baseline failed, requires authentication or was truncated; do not continue probes/controls for this hypothesis')
        cfg = self.store.config["limits"]
        endpoint = f"{plan['method']}:{origin(plan['url'])}{urlsplit(plan['url']).path}"
        with self.store.transaction():
            attempts = self.store.db.execute("SELECT * FROM attempts ORDER BY id").fetchall()
            if any(not r["completed"] for r in attempts):
                raise PolicyError("An active/interrupted request exists. Inspect status and recover before continuing.")
            if len(attempts) >= cfg["max_requests"]:
                raise PolicyError("Project request budget exhausted")
            if sum(r["hypothesis"] == h["budget_key"] for r in attempts) >= cfg["max_per_hypothesis"]:
                raise PolicyError("Hypothesis group budget exhausted")
            if sum(r["endpoint"] == endpoint for r in attempts) >= cfg["max_per_endpoint"]:
                raise PolicyError("Endpoint budget exhausted")
            if len(attempts) >= cfg["max_consecutive_errors"] and all(r["bad"] for r in attempts[-cfg["max_consecutive_errors"]:]):
                raise PolicyError("Circuit breaker open after consecutive transport/server errors")
            if attempts and time.time() - attempts[-1]["started"] < cfg["min_interval_seconds"]:
                raise PolicyError("Request interval not reached; wait before executing")
            if self.store.all("run") and any(r.get("request_key") == plan["request_key"] for r in self.store.all("run")):
                raise PolicyError("This experiment already has a result; reuse it or record a materially changed plan")
            if self.store.db.execute("SELECT 1 FROM attempts WHERE plan_id=?", (plan_id,)).fetchone():
                raise PolicyError("Plan already attempted")
            self.store.db.execute("INSERT INTO attempts(hypothesis,endpoint,plan_id,started) VALUES(?,?,?,?)",
                                  (h["budget_key"], endpoint, plan_id, time.time()))
            self.store.audit("request_reserved", {"plan_id": plan_id, "proxy": PROXY_URL})
        run = {"id": "r-" + uuid.uuid4().hex[:12], "plan_id": plan_id, "hypothesis_id": h["id"],
               "request_key": plan["request_key"], "identity_ref": plan["identity_ref"], "credential_ref":plan.get("credential_ref",plan["identity_ref"]), "created": now()}
        bad = True
        try:
            result = transport.request(plan["method"], plan["url"], plan["headers"], plan["body"], cfg,
                                       ca_file=self.store.config.get("ca_file"))
            run["response"] = result
            run["application_state"] = classify(result["status"], base64.b64decode(result["body_base64"]), result["headers"])
            bad = run["application_state"] == "proxy_error" or result["status"] >= 500 or result["status"] == 429 or result["truncated"]
            run["observation"] = ("proxy_failed_no_direct_fallback" if run["application_state"] == "proxy_error"
                                  else "authentication_or_authorization_response" if result["status"] in {401, 403}
                                  else "redirect_not_followed" if 300 <= result["status"] < 400
                                  else "response_collected")
        except Exception as exc:
            # No credentials/URL/exception details are copied into model-visible errors.
            run["transport_error"] = type(exc).__name__
            run["observation"] = "transport_failed_no_direct_fallback"
        with self.store.transaction():
            self.store.put("run", run["id"], run)
            if run.get("application_state") == "session_expired" and plan["identity_ref"] != "anonymous":
                self.store.put("credential_health", plan.get("credential_ref",plan["identity_ref"]), {"identity_ref":plan["identity_ref"],"credential_ref":plan.get("credential_ref",plan["identity_ref"]),"state":"session_expired","evidence_run_id":run["id"],"at":now()})
            self.store.db.execute("UPDATE attempts SET completed=1,bad=? WHERE plan_id=?", (int(bad), plan_id))
            self.store.audit("request_completed", {"run_id": run["id"], "bad": bad})
        return self.read_run(run["id"])

    def read_run(self, run_id, offset=0, limit=4000):
        offset, limit = int(offset), int(limit)
        if offset < 0 or not 1 <= limit <= 20000:
            raise PolicyError("Invalid response page bounds")
        run = self.store.get("run", run_id)
        if "response" not in run:
            return run
        response = dict(run["response"])
        body = base64.b64decode(response.pop("body_base64")).decode("utf-8", errors="replace")
        response["body_preview"] = evidence.redact(body[offset:offset + limit])
        response["headers"] = [(k, "[REDACTED]" if evidence.SECRET_NAME.search(k) else evidence.redact(v)) for k, v in response["headers"]]
        response["next_offset"] = offset + limit if len(body) > offset + limit else None
        return {**run, "response": response}

    def review(self, data):
        required(data, ["hypothesis_id", "status", "finding", "alternative_explanations", "limitations"])
        if not isinstance(data.get("evidence_run_ids"), list):
            raise PolicyError("evidence_run_ids must be a list, possibly empty for blocked/inconclusive results")
        if data["status"] not in STATUSES - {"candidate", "ready"}:
            raise PolicyError("Review status must be supported/refuted/inconclusive/blocked")
        h = self.store.get("hypothesis", data["hypothesis_id"])
        runs = [self.store.get("run", i) for i in data["evidence_run_ids"]]
        if any(r["hypothesis_id"] != h["id"] for r in runs):
            raise PolicyError("Review references another hypothesis")
        if data["status"] == "supported":
            roles = {self.store.get("plan", r["plan_id"])["role"] for r in runs}
            if not {"baseline", "control", "probe"} <= roles:
                raise PolicyError("Supported finding requires baseline, control and probe evidence")
            if any("response" not in r or r["response"]["truncated"] for r in runs):
                raise PolicyError("Failed/truncated runs cannot support a finding")
            if not data.get("proof_checks"):
                raise PolicyError("Supported finding requires explicit proof checks tied to runs")
            for run in runs:
                role = self.store.get("plan", run["plan_id"])["role"]
                status = run["response"]["status"]
                state = classify(status, base64.b64decode(run["response"]["body_base64"]), run["response"]["headers"])
                basis = data.get("negative_control_basis")
                expected_denial = (role == "control" and status in {401, 403}
                                   and isinstance(basis, str) and bool(basis.strip())
                                   and any(c.get("run_id") == run["id"] and c.get("kind") == "status_equals"
                                           and c.get("value") == status for c in data["proof_checks"]))
                if state in INVALID_BASELINE_STATES and not (expected_denial and state == "authentication_required"):
                    raise PolicyError("Application-level authentication failure, even with HTTP 200, cannot support this finding")
                if role in {"baseline", "control"} and not 200 <= status < 400 and not expected_denial:
                    raise PolicyError("Baseline and control must demonstrate a working application session, or an explicitly checked 401/403 negative control")
            content_check = False
            probe_content_check = False
            checked_roles = set()
            for check in data["proof_checks"]:
                if check.get("run_id") not in data["evidence_run_ids"]:
                    raise PolicyError("Proof check references an unrelated run")
                run = next(r for r in runs if r["id"] == check["run_id"])
                body = base64.b64decode(run["response"]["body_base64"])
                value, kind = check.get("value"), check.get("kind")
                if kind in {"body_contains", "body_not_contains"} and isinstance(value, str) and value:
                    found = value.encode("utf-8") in body
                    passed = found if kind == "body_contains" else not found
                    content_check = True
                elif kind == "status_equals" and isinstance(value, int):
                    passed = run["response"]["status"] == value
                elif kind == "body_sha256" and isinstance(value, str):
                    passed = digest(body) == value
                    content_check = True
                else:
                    raise PolicyError("Proof check needs kind=body_contains/body_not_contains/status_equals/body_sha256 and value")
                if not passed:
                    raise PolicyError("Declared proof check does not match stored response")
                role=self.store.get("plan", run["plan_id"])["role"]
                checked_roles.add(role)
                if role == "probe" and kind in {"body_contains","body_sha256"}:
                    probe_content_check=True
            if not content_check or not probe_content_check or not {"probe", "control"} <= checked_roles:
                raise PolicyError("Proof needs content evidence and explicit probe/control checks; HTTP status alone is insufficient")
            if h["family"] == "xxe":
                hashes = {c["expected_sha256"] for c in self.store.config.get("xxe_canaries", [])}
                canary_observed = any(
                    self.store.get("plan", self.store.get("run", c["run_id"])["plan_id"])["role"] == "probe"
                    and ((c["kind"] == "body_contains" and digest(c["value"].encode()) in hashes)
                         or (c["kind"] == "body_sha256" and c["value"] in hashes))
                    for c in data["proof_checks"])
                if not canary_observed:
                    raise PolicyError("XXE support needs a probe proving the configured harmless canary content")
        review = {k: data[k] for k in ["status", "finding", "evidence_run_ids", "alternative_explanations", "limitations"]}
        safe_checks = [{k:v for k,v in c.items() if k != "value"} | {"value_sha256": digest(dump(c.get("value")).encode())} for c in data.get("proof_checks", [])]
        review.update(proof_checks=safe_checks, at=now(), assessed_by="calling_agent")
        impact_refs=data.get('impact_evidence_run_ids',[])
        reportable=bool(data['status']=='supported' and data.get('security_property') and data.get('security_impact')
                        and data.get('negative_control_basis') and impact_refs
                        and set(impact_refs)<=set(data['evidence_run_ids']))
        review.update(reportable_vulnerability=reportable,security_property=data.get('security_property'),
                      security_impact=data.get('security_impact'),negative_control_basis=data.get('negative_control_basis'),
                      impact_evidence_run_ids=impact_refs,
                      claim_level='vulnerability_assessed_by_caller' if reportable else 'observation_or_unverified_hypothesis')
        h["reviews"].append(review)
        h["status"] = data["status"]
        self.store.put("hypothesis", h["id"], h)
        self.store.audit("hypothesis_reviewed", {"id": h["id"], "status": h["status"]})
        return h

    def chain(self, data):
        required(data, ["title", "hypothesis_ids", "links", "limitations"])
        hs = [self.store.get("hypothesis", i) for i in data["hypothesis_ids"]]
        if len(hs) < 2 or any(h["status"] != "supported" for h in hs):
            raise PolicyError("Chain requires at least two supported hypotheses")
        if len({h.get("credential_ref",h["identity_ref"]) for h in hs}) != 1:
            raise PolicyError("Cross-identity chains need separate validation; unsupported in v2")
        links = []
        for link in data["links"]:
            required(link, ["from_run", "to_run", "value", "condition"])
            before, after = self.store.get("run", link["from_run"]), self.store.get("run", link["to_run"])
            if before["hypothesis_id"] not in data["hypothesis_ids"] or after["hypothesis_id"] not in data["hypothesis_ids"] or before["hypothesis_id"] == after["hypothesis_id"]:
                raise PolicyError("Chain links must connect the listed distinct hypotheses")
            if before["created"] >= after["created"]:
                raise PolicyError("Chain source must have been observed before the destination run")
            if before.get("credential_ref",before["identity_ref"]) != after.get("credential_ref",after["identity_ref"]):
                raise PolicyError("Cross-authentication-state chain transitions require additional validation; unsupported in v2")
            for run in [before, after]:
                hypothesis = self.store.get("hypothesis", run["hypothesis_id"])
                if run["id"] not in hypothesis["reviews"][-1]["evidence_run_ids"]:
                    raise PolicyError("Chain run is not in the current supported assessment")
            value = link["value"]
            if not isinstance(value, str) or len(value) < 8:
                raise PolicyError("Use a distinctive observed value of at least 8 characters")
            response = base64.b64decode(before.get("response", {}).get("body_base64", "")).decode("utf-8", errors="replace")
            target = self.store.get("plan", after["plan_id"])
            if value not in response or value not in (target["url"] + "\n" + target["body"]):
                raise PolicyError("Value does not flow from source response to destination request")
            links.append({k: link[k] for k in ["from_run", "to_run", "condition"]} | {"value_sha256": digest(value.encode())})
        if {self.store.get("run", x["from_run"])["hypothesis_id"] for x in links} | {self.store.get("run", x["to_run"])["hypothesis_id"] for x in links} != set(data["hypothesis_ids"]):
            raise PolicyError("Every hypothesis must participate in the observed flow")
        reachable = {data["hypothesis_ids"][0]}
        edges = [(self.store.get("run", x["from_run"])["hypothesis_id"], self.store.get("run", x["to_run"])["hypothesis_id"]) for x in links]
        for _ in hs:
            reachable |= {b for a,b in edges if a in reachable}
        if reachable != set(data["hypothesis_ids"]):
            raise PolicyError("Chain must be connected from its first hypothesis")
        obj = {"id": "c-" + uuid.uuid4().hex[:12], "title": data["title"], "hypothesis_ids": data["hypothesis_ids"],
               "links": links, "limitations": data["limitations"], "status": "supported_components_with_observed_flow",
               "note": "Observed value flow is checked; business/security causality is assessed by the calling agent."}
        self.store.put("chain", obj["id"], obj)
        return obj

    def recover(self):
        with self.store.transaction():
            count = self.store.db.execute("UPDATE attempts SET completed=1,bad=1 WHERE completed=0").rowcount
            self.store.audit("interrupted_attempts_marked_failed", {"count": count})
        return {"recovered": count, "note": "Budget was retained. Do not recover while another process is executing."}

    def report(self):
        status = self.status()
        if status['traffic']==0:
            raise PolicyError('Cannot generate an assessment report without imported in-scope evidence')
        hypotheses, chains = self.store.all("hypothesis"), self.store.all("chain")
        eligible=[h for h in hypotheses if h['status']=='supported' and h['reviews'] and h['reviews'][-1].get('reportable_vulnerability')]
        lines = ["# Burp analysis report", "", f"Generated: {now()}", f"Proxy: {PROXY_URL}", "",
                 "Findings below are assessed by the calling agent; runtime checks evidence links and execution policy.",
                 "No callback-based blind verification. Coverage is limited by input, credentials, read rules and budgets.", "",
                 f"Reportable vulnerability assessments: {len(eligible)}. Supported observations without impact evidence are not counted as confirmed vulnerabilities.",""]
        for state in ["supported", "candidate", "ready", "refuted", "inconclusive", "blocked"]:
            lines += [f"## {state}", ""]
            for h in hypotheses:
                if h["status"] != state:
                    continue
                lines += [f"### {h['id']} · {h['title']} ({h['family']})", "", f"Evidence: {', '.join(h['evidence_ids'])}", ""]
                if h["reviews"]:
                    last = h["reviews"][-1]
                    lines += ['Claim level: '+last.get('claim_level','legacy assessment; impact eligibility not established'),'']
                    lines += [str(last["finding"]), "", "Limitations: " + str(last["limitations"]),
                              "Runs: " + ", ".join(last["evidence_run_ids"]), ""]
        lines += ["## Chains", "", json.dumps(chains, ensure_ascii=False, indent=2), "",
                  "## Coverage", "", f"Indexed records: {status['traffic']}; attempts: {status['attempts']}; read rules: {status['read_rules']}", "",
                  "Review untested families and inconclusive hypotheses before treating this report as complete.", ""]
        lines += ["## Reference knowledge", "", json.dumps(status['knowledge'], ensure_ascii=False, indent=2), "",
                  "Catalog counts are reference coverage, not reviewed target coverage or confirmed vulnerabilities. Public PoC candidates remain unverified unless separately reviewed; no PoC code is executed.", ""]
        latest = sorted(self.store.all("bundle_analysis"), key=lambda x:x["created"], reverse=True)
        lines += ["## JavaScript bundle analysis", ""]
        if latest:
            bundle=latest[0]
            lines += [json.dumps(bundle, ensure_ascii=False, indent=2), "",
                      "Bundle index is static evidence, not taint or vulnerability proof. Use bundle_search/read to review modules, source maps and API/sink contexts.", ""]
            if bundle['input_traffic_records'] != status['traffic'] or bundle.get('scope_sha256') != digest(dump(self.store.config['scope']).encode()):
                lines += ["WARNING: evidence changed after bundle analysis or scope changed. Re-run bundle_analyze before claiming current bundle coverage.", ""]
        else:
            lines += ["Not performed. Run bundle_analyze and review paged results; absence of an index is not a clean bundle assessment.", ""]
        crawls = sorted(self.store.all("crawl"), key=lambda x:x["created"], reverse=True)
        lines += ["## Rendered crawl discovery", ""]
        if crawls:
            c=crawls[0]
            lines += [json.dumps({k:c.get(k) for k in ["id","max_depth","pages_visited","pages_validated","pending_discoveries","status","stop_reason","limitations"]},ensure_ascii=False,indent=2), "",
                      "Depth 0 is the seed. Discovered endpoints are candidates, not vulnerability findings or permission to execute them.", ""]
        else:
            lines += ["Not performed. Static bundle analysis does not establish rendered crawl coverage.", ""]
        path = self.store.root / "report.md"
        path.write_text(evidence.redact("\n".join(lines)), encoding="utf-8")
        path.chmod(0o600)
        return {"path": str(path), "hypotheses": len(hypotheses), "chains": len(chains),'reportable_vulnerabilities':len(eligible)}

    def call(self, tool, args):
        from .browser import render
        from .crawl import crawl
        from .policy import validate_config
        self.store.config = validate_config(json.loads((self.store.root / "project.json").read_text(encoding="utf-8")))
        dispatch = {
            "project_status": lambda: self.status(),
            "hypothesis_list": lambda: self.hypotheses(**args),
            "session_candidates": lambda: self.session_candidates(**args),
            "work_read": lambda: self.work_read(**args),
            "evidence_ingest": lambda: evidence.ingest(self.store, **args),
            "evidence_search": lambda: self.evidence_search(**args),
            "evidence_read": lambda: self.evidence_read(**args),
            "candidate_list": lambda: self.candidates(**args),
            "bundle_analyze": lambda: bundles.analyze(self.store, **args),
            "bundle_search": lambda: bundles.search(self.store, **args),
            "bundle_read": lambda: bundles.read(self.store, **args),
            "observation_record": lambda: self.observation(args["observation"]),
            "relation_search": lambda: self.relations(**args),
            "knowledge_search": lambda: knowledge.search(self.store, **args),
            "knowledge_import": lambda: knowledge.add(self.store, args["entry"]),
            "knowledge_status": lambda: knowledge.status(self.store),
            "knowledge_source_fetch": lambda: knowledge_content.source_fetch(self.store, **args),
            "knowledge_source_read": lambda: knowledge_content.source_read(self.store, **args),
            "knowledge_analysis_record": lambda: knowledge_content.analysis_record(self.store, args["analysis"]),
            "knowledge_read": lambda: knowledge.read(self.store, **args),
            "knowledge_sync": lambda: knowledge.sync(self.store, **args),
            "knowledge_reference_review": lambda: knowledge.review_reference(self.store, **args),
            "hypothesis_create": lambda: self.hypothesize(args["hypothesis"]),
            "plan_create": lambda: self.plan(args["plan"]),
            "plan_execute": lambda: self.execute(args["plan_id"]),
            "run_read": lambda: self.read_run(**args),
            "hypothesis_review": lambda: self.review(args["review"]),
            "chain_create": lambda: self.chain(args["chain"]),
            "chain_propose": lambda: self.propose_chain(args["chain"]),
            "report_generate": lambda: self.report(),
            "browser_render": lambda: render(self, **args),
            "browser_crawl": lambda: crawl(self, **args),
        }
        if tool not in dispatch:
            raise PolicyError("Unknown tool")
        return dispatch[tool]()
