"""CLI smoke demo with synthetic XML only. Never sends a target request."""
from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, help="New demo directory; it must not already contain a project")
    args = parser.parse_args()
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parents[1]
    launcher = root / "hooks" / "runtime.py"
    project = output / "project"
    config = output / "config.json"
    config.write_text(json.dumps({"proxy": "http://127.0.0.1:8888", "scope": ["https://example.invalid/api"], "read_rules": []}))
    req = b"GET /api/read HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"object\":\"demo-fixture-object\"}"
    source = output / "synthetic.xml"
    source.write_text("<?xml version='1.0'?><items><item><url>https://example.invalid/api/read</url>"
                      f"<request base64='true'>{base64.b64encode(req).decode()}</request>"
                      f"<response base64='true'>{base64.b64encode(resp).decode()}</response></item></items>")
    def run(command):
        return json.loads(subprocess.run([sys.executable, str(launcher), *command], capture_output=True, text=True, check=True).stdout)
    def call(tool, data):
        file = output / (tool + ".json")
        file.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return run(["call", "--project", str(project), tool, "--args-file", str(file)])
    run(["init", "--project", str(project), "--config", str(config)])
    imported = call("evidence_ingest", {"source": str(source)})
    eid = call("evidence_search", {})["items"][0]["id"]
    hypothesis = call("hypothesis_create", {"hypothesis": {
        "family": "xxe", "title": "DEMO ONLY — no XML endpoint or canary supplied", "evidence_ids": [eid],
        "prerequisites": ["XML processing path and prepared canary must exist"],
        "expected_observation": "Known harmless canary would be returned", "counterexample": "No XML parser involved",
        "stop_conditions": ["Required evidence is absent"]}})
    call("hypothesis_review", {"review": {"hypothesis_id": hypothesis["id"], "status": "blocked",
         "finding": "Synthetic example demonstrates missing-prerequisite handling, not a vulnerability",
         "evidence_run_ids": [], "alternative_explanations": ["Fixture is JSON, not an XML processing path"],
         "limitations": ["No target requests; no exploit success claimed"]}})
    report = call("report_generate", {})
    summary = {"synthetic_only": True, "imported_records": imported["total_records"],
               "network_attempts": call("project_status", {})["attempts"],
               "knowledge_results": len(call("knowledge_search", {"family": "xxe"})), "report": report["path"]}
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
