"""Offline, isolated-process A/B measurement on one immutable Burp copy.

This measures parsing/evidence retention, not model reasoning or vulnerability
precision. Those require separate independent runs and adjudicated labels.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import resource
import shutil
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def no_network(*args, **kwargs):
    raise RuntimeError("Offline benchmark: target network access is disabled")


def disable_network():
    socket.create_connection = no_network
    socket.socket.connect = no_network
    socket.socket.connect_ex = no_network


def load_extractor(path):
    name = "benchmark_extract_" + hashlib.sha256(str(path).encode()).hexdigest()[:12]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def peak_rss_mib():
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value / (1048576 if sys.platform == "darwin" else 1024)


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    path.chmod(0o600)


def inventory(source, extractor):
    from burp_runtime.policy import canonical_url, origin
    module = load_extractor(extractor)
    parser = module.ParserFactory.create(str(source))
    count = invalid = total_request_bytes = total_response_bytes = 0
    origins, methods, statuses = {}, {}, {}
    started = time.perf_counter()
    try:
        for url, request, response in parser.iter_traffic():
            try:
                url = canonical_url(url)
            except ValueError:
                invalid += 1
                continue
            request = request if isinstance(request, bytes) else str(request or "").encode()
            response = response if isinstance(response, bytes) else str(response or "").encode()
            first = request.split(b"\n", 1)[0].decode("latin-1").split()
            status = response.split(b"\n", 1)[0].decode("latin-1").split()
            count += 1
            origins[origin(url)] = origins.get(origin(url), 0) + 1
            method = first[0] if first else "unknown"
            methods[method] = methods.get(method, 0) + 1
            code = status[1] if len(status) > 1 else "unknown"
            statuses[code] = statuses.get(code, 0) + 1
            total_request_bytes += len(request)
            total_response_bytes += len(response)
    finally:
        if hasattr(parser, "close"):
            parser.close()
    if not count:
        raise ValueError("No HTTP records recovered: cannot treat this as a clean scan. Use a Burp XML export.")
    return {"parsed_records": count, "invalid_urls": invalid, "origins": origins, "methods": methods,
            "statuses": statuses, "raw_request_bytes": total_request_bytes, "raw_response_bytes": total_response_bytes,
            "seconds": time.perf_counter() - started, "peak_rss_mib": peak_rss_mib(),
            "parser_coverage": getattr(parser, "coverage", None),
            "coverage_note": "Recovered records are not independently verified total Burp records."}


def worker(mode, source, output, baseline, inventory_path, host=None):
    disable_network()
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if mode == "inventory":
        result = inventory(source, ROOT / "hooks" / "extract.py")
    elif mode == "baseline":
        module = load_extractor(baseline / "hooks" / "extract.py")
        started = time.perf_counter()
        parser = module.ParserFactory.create(str(source))
        try:
            processor = module.TrafficProcessor(module.HttpMessageParser(), module.ParamClassifier(), module.DangerSignalDetector(), module.TrafficFilter())
            data = module.BurpExtractor(parser, processor, module.ScopeFilter([host] if host else [])).run()
            manifest = module.ResultSaver().save(data, output / "extraction")
        finally:
            if hasattr(parser, "close"):
                parser.close()
        elapsed = time.perf_counter() - started
        result = {"seconds": elapsed, "peak_rss_mib": peak_rss_mib(), "preserved_records": len(data.interesting_traffic),
                  "endpoints": len(data.endpoints), "js_files": len(data.js_files), "cookies_summary": len(data.cookies),
                  "representation": "filtered/deduplicated normalized text; not raw bytes", "manifest": manifest,
                  "usable_for_analysis": bool(data.endpoints or data.js_files)}
    else:
        from burp_runtime.store import Store, initialize
        from burp_runtime.evidence import ingest
        origins = sorted(o for o in json.loads(inventory_path.read_text())["origins"] if not host or urlsplit(o).hostname == host)
        if not origins:
            raise ValueError("No origins matching the selected offline host")
        started = time.perf_counter()
        initialize(output / "project", {"proxy": "http://127.0.0.1:8888", "scope": origins, "read_rules": []})
        store = Store(output / "project")
        try:
            imported = ingest(store, source)
            elapsed = time.perf_counter() - started
            stats = store.db.execute("SELECT count(*),sum(length(request)),sum(length(response)),count(DISTINCT identity_ref) FROM traffic").fetchone()
            result = {"seconds": elapsed, "peak_rss_mib": peak_rss_mib(), "preserved_records": stats[0],
                      "raw_request_bytes": stats[1], "raw_response_bytes": stats[2], "credential_snapshots": stats[3],
                      "representation": "original request/response BLOBs plus bounded analysis text", "import": imported}
        finally:
            store.close()
    result.update(mode=mode, network_attempts=0)
    write_json(output / "metrics.json", result)
    print(json.dumps({k:v for k,v in result.items() if k not in {"manifest", "origins"}}, ensure_ascii=False))


def snapshot(source, target):
    before = source.stat()
    sha = hashlib.sha256()
    with source.open("rb") as inp, target.open("xb") as out:
        while chunk := inp.read(1024 * 1024):
            sha.update(chunk)
            out.write(chunk)
    target.chmod(0o600)
    after = source.stat()
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        target.unlink()
        raise ValueError("Source changed during snapshot. Close/export the Burp project and retry.")
    return {"sha256": sha.hexdigest(), "bytes": before.st_size, "source_mtime_ns": before.st_mtime_ns,
            "stability": "size/mtime unchanged during copy; not an application-consistent export guarantee"}


def compare(args):
    output = args.work.resolve()
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if (output / "dataset.json").exists():
        raise ValueError("Use a new work directory to preserve earlier comparison results")
    source = output / "input.burp"
    meta = snapshot(args.source.resolve(strict=True), source)
    meta["source_name"] = args.source.name
    write_json(output / "dataset.json", meta)
    def run(mode, folder):
        command = [sys.executable, str(Path(__file__).resolve()), "worker", "--mode", "v2" if mode == "v2-before" else mode,
                   "--source", str(source), "--output", str(folder), "--baseline", str(args.baseline.resolve()),
                   "--inventory", str(output / "inventory" / "metrics.json")]
        if args.host:
            command += ["--host", args.host]
        if mode == "v2-before":
            command += ["--runtime-root", str(args.before.resolve())]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode:
            write_json(folder / "failure.json", {"returncode": result.returncode, "error": result.stderr[-1500:]})
            raise RuntimeError(f"{mode} failed. See private worker failure.json")
        metrics = json.loads((folder / "metrics.json").read_text())
        metrics["mode"] = mode
        return metrics
    inv = run("inventory", output / "inventory")
    records = []
    modes = ["baseline", "v2-before", "v2"] if args.before else ["baseline", "v2"]
    for round_index in range(args.rounds):
        order = modes[round_index % len(modes):] + modes[:round_index % len(modes)]
        for mode in order:
            metrics = run(mode, output / f"round-{round_index + 1}" / mode)
            records.append(metrics)
            print(json.dumps({"round": round_index+1, "mode": mode, "seconds": metrics["seconds"], "records": metrics["preserved_records"]}), flush=True)
    summary = {"dataset": meta, "parsed_records": inv["parsed_records"], "rounds": args.rounds, "network_attempts": 0,
               "scope": args.host or "all recovered origins, offline only", "model_reasoning_measured": False,
               "cache_note": "Alternating order; OS cache is not forcibly cleared", "results": {}}
    for mode in modes:
        rows = [r for r in records if r["mode"] == mode]
        times = [r["seconds"] for r in rows]
        summary["results"][mode] = {"median_seconds": statistics.median(times), "min_seconds": min(times), "max_seconds": max(times),
                                    "peak_rss_mib": max(r["peak_rss_mib"] for r in rows), "preserved_records": rows[0]["preserved_records"]}
    write_json(output / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False))


def main():
    global ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--source", type=Path, required=True)
    run.add_argument("--baseline", type=Path, required=True)
    run.add_argument("--work", type=Path, required=True)
    run.add_argument("--rounds", type=int, default=3, choices=range(1, 6))
    run.add_argument("--host", help="Same application-host filter for every offline arm")
    run.add_argument("--before", type=Path, help="Frozen v2 package before benchmark-driven fixes")
    w = sub.add_parser("worker")
    w.add_argument("--mode", choices=["inventory", "baseline", "v2"], required=True)
    w.add_argument("--host")
    w.add_argument("--runtime-root", type=Path)
    for field in ["source", "output", "baseline", "inventory"]:
        w.add_argument("--"+field, type=Path, required=True)
    args = parser.parse_args()
    if args.command == "worker":
        if args.runtime_root:
            ROOT = args.runtime_root.resolve()
            sys.path.insert(0, str(ROOT))
        worker(args.mode, args.source, args.output, args.baseline, args.inventory, args.host)
    else:
        compare(args)


if __name__ == "__main__":
    main()
