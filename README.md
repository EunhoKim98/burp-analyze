# burp-analyze

**Turn Burp traffic into vulnerability hypotheses, then use JavaScript and HTTP history to investigate them.**

A local skill and execution runtime for **Codex and Claude Code**. The agent reasons over captured evidence, follows related APIs and code paths, looks for counterexamples, and plans bounded validation. No separate model API key is required.

**Version 2.4** · Python 3.12+ · Node.js/npm · Fixed target proxy: **`127.0.0.1:8888`**

## How it works

```mermaid
flowchart LR
    A["Burp requests<br/>and responses"] --> B["Initial vulnerability<br/>hypotheses"]
    B --> C["JavaScript, bundles<br/>and source maps"]
    B --> D["HTTP history:<br/>variants and relationships"]
    C --> E["Strengthen, refute<br/>or discover hypotheses"]
    D --> E
    E --> F["Bounded validation<br/>when prerequisites hold"]
    F --> G["Evidence, assessment<br/>and remaining questions"]
    G --> B
```

The objective is **finding and investigating vulnerability candidates**. The database and code index support that investigation. Each candidate should connect its initial evidence, additional JS/history evidence, counterexamples, assessment, and next validation condition.

| Starting point | Follow-up investigation | Evidence to look for |
| --- | --- | --- |
| An object ID in a response | Find other requests and JS consumers using that object | Ownership rules, account context, request/response differences |
| A suspicious parameter or error | Trace its parser, transformations, and alternate API representations | A working baseline and a discriminating control |
| An API field rendered by the UI | Follow the field through formatting, encoding, and its output context | Actual field values, sanitization, reachability, and affected users |
| A possible multi-step flow | Connect values and prerequisites across requests | Observed value flow plus matching identity, permissions, and state |

## Architecture

```mermaid
flowchart TB
    subgraph Agent["Reasoning and orchestration"]
        AI["Codex / Claude Code<br/>hypotheses, counterexamples, assessments"]
        SKILL["Skill instructions<br/>candidate-driven investigation"]
        SKILL --> AI
    end

    subgraph Local["Local analysis runtime"]
        API["Shared CLI / MCP interface"]
        INGEST["Burp parsers<br/>XML, SQLite, native recovery"]
        DB[("SQLite evidence<br/>raw HTTP and investigation state")]
        JS["Acorn / Babel<br/>JS, JSX, TypeScript, source maps"]
        INDEX["Private source index<br/>modules, API references, input and sink locations"]
        RULES["Execution checks<br/>scope, read rules, TLS, budgets"]
        REPORT["Reports<br/>findings, candidates, refutations, gaps"]

        API --> INGEST --> DB
        DB --> JS --> INDEX
        API --> RULES
        API <--> KB[("SQLite knowledge catalog<br/>CVE, products, PoC URLs and reviews")]
        FEED["Explicit public metadata sync"] --> KB
        DB --> REPORT
    end

    AI <--> API
    INDEX --> AI
    RULES --> PROXY["Burp proxy<br/>127.0.0.1:8888"]
    PROXY <--> TARGET["Authorized target"]
    PROXY --> DB
    REPORT --> AI
```

| Layer | Responsibility | Main location |
| --- | --- | --- |
| Agent workflow | Interpret evidence, investigate candidates, choose controls, assess impact | `SKILL.md`, `agents/` |
| Evidence | Preserve scoped requests/responses, provenance, and credential-material references | `burp_runtime/evidence.py`, `store.py` |
| Bundle analysis | Index captured code and embedded original sources without executing them | `burp_runtime/bundles.py`, `analysis/scan.mjs` |
| Investigation state | Record hypotheses, observations, plans, runs, reviews, and chain links | `burp_runtime/engine.py` |
| Execution | Apply scope, effect restrictions, budgets, proxy routing, and TLS verification | `policy.py`, `transport.py` |
| Optional rendering | Collect page/DOM evidence through sandboxed Obscura and a saved-plan broker | `browser/`, `burp_runtime/browser.py` |
| Reference knowledge | SQLite CVE/PoC catalog, FTS retrieval, provenance, review and metadata synchronization | `knowledge/`, `burp_runtime/knowledge*.py` |

## Quick start

### 1. Install

```sh
git clone https://github.com/EunhoKim98/burp-analyze.git
cd burp-analyze
npm ci --prefix analysis --ignore-scripts --no-audit --no-fund
python3 hooks/install_skill.py --target both
```

The installer creates skill entry points for Codex and Claude Code that reference this checkout. Choose `--target codex` or `--target claude` to install only one. Existing entry points are preserved unless you explicitly use `--force`.

In Codex:

```text
$burp-analyze /absolute/path/capture.burp
```

In Claude Code, ask the agent to use the `burp-analyze` skill with the capture path. Supply the authorized scope and assessment constraints. Keep real captures, credentials, execution projects, and reports outside this repository.

### 2. Create an execution project

Create a configuration file outside the checkout using the JSON below, and set your authorized scope. Use `read_rules` only for endpoints whose read-only behavior is understood.

```json
{
  "proxy": "http://127.0.0.1:8888",
  "scope": ["https://app.example"],
  "read_rules": [],
  "limits": {
    "max_requests": 100,
    "max_per_hypothesis": 12,
    "max_per_endpoint": 24,
    "min_interval_seconds": 1.0,
    "timeout_seconds": 10
  },
  "xxe_canaries": []
}
```

```sh
python3 hooks/runtime.py init --project /absolute/project --config /absolute/config.json
```

An empty `read_rules` list permits offline investigation only. For active reads, each rule specifies an exact origin, path, method, and a reason based on observed behavior. Scope matching respects scheme, host, port, and path boundaries; subdomains must be explicitly included.

HTTPS verification remains enabled. To trust your Burp CA, set `ca_file` to its absolute PEM path in the project configuration.

### 3. Import and inspect evidence

Create an argument file outside the checkout:

```json
{"source": "/absolute/path/traffic.xml"}
```

```sh
python3 hooks/runtime.py call --project /absolute/project evidence_ingest --args-file /absolute/ingest.json
python3 hooks/runtime.py call --project /absolute/project project_status
python3 hooks/runtime.py tools
```

| Input | Behavior and coverage |
| --- | --- |
| Burp XML export | Recommended for inspecting exported HTTP records |
| SQLite input | Opened read-only |
| Native `.burp` / backup | Streaming HTTP/1.x and HTTP/2 recovery using adjacent message lengths; partial and version-dependent |

Use a stable, closed copy of the input. Native recovery reports paired and unpaired signatures; those counts do not establish full project coverage. Empty in-scope imports fail instead of producing a clean assessment.

All imported in-scope variants retain original request/response bytes. Text views are bounded, lossy, and best-effort redacted. The HTTP text index is limited to 2 MiB per request/response; original bytes remain separate. The parser does not currently expose capture timestamps, so physical record order must not be treated as chronology.

## Investigating JavaScript and bundles

```mermaid
flowchart LR
    A["Captured JS / ESM<br/>and inline scripts"] --> B["AST parsing"]
    M["Captured or inline<br/>source maps"] --> S["Embedded<br/>sourcesContent"]
    S --> B
    B --> I["Module, API, input<br/>and sink index"]
    I --> R["Read original code<br/>and correlate HTTP history"]
    R --> H["New or revised<br/>vulnerability hypotheses"]
```

| Capability | What it provides |
| --- | --- |
| JavaScript parsing | Acorn 8.15.0, with Babel parser 7.28.5 for JSX/TypeScript and supported additional syntax |
| Module relationships | Webpack/Browserify wrapper hints, imports, requires, and dynamic dependency references |
| Source maps | Captured maps, inline data maps, embedded original sources, and generated/original location hints |
| API correlation | Syntactic API call sites and links to matching captured HTTP evidence where resolvable |
| Output investigation | HTML/code sink locations and local definition references, alongside text/value assignments for context |
| Coverage tracking | Missing references, parse failures, unsupported inputs, timeouts, and explicit size limits |

```sh
python3 hooks/runtime.py call --project /absolute/project bundle_analyze
```

Use the returned analysis ID in `bundle_search` arguments:

```json
{
  "analysis_id": "b-0123456789ab",
  "kind": "sink",
  "limit": 30,
  "offset": 0
}
```

```sh
python3 hooks/runtime.py call --project /absolute/project bundle_search --args-file /absolute/search.json
```

Read a source using the actual IDs and offsets returned by the index:

```json
{
  "analysis_id": "b-0123456789ab",
  "source_id": "s-0123456789abcdef01234567",
  "offset": 0,
  "limit": 8000
}
```

```sh
python3 hooks/runtime.py call --project /absolute/project bundle_read --args-file /absolute/read.json
```

Follow every `next_offset` when reviewing a result set. `bundle_search` supports `asset`, `module`, `dependency`, `endpoint`, `sink`, `input`, `text_assignment`, `route`, `asset_reference`, and `map`. Source records retain original HTTP evidence IDs.

| Default analysis bound | Value |
| --- | ---: |
| Per source/asset | 16 MiB |
| Total source data | 128 MiB |
| Sources | 2,000 |
| Index items | 100,000 |
| Parser subprocess timeout | 25 seconds |

The byte limits can be raised within the supported maxima of 32 MiB per asset and 256 MiB total. Other limits and exclusions are reported explicitly. CSS/SCSS and other non-JS map sources are preserved and classified separately.

Structural references are investigation hints, not interprocedural taint or control-flow proofs. Source-map locations use the nearest preceding mapping segment and do not prove exact token correspondence. Read offsets use Unicode code points; AST/map columns use UTF-16 units. Indexed source maps, unsupported syntax/encoding, runtime-generated URLs, and missing chunks remain coverage gaps.

Captured code is not executed by static analysis. Source-map paths are not opened as local files, and missing assets are not fetched automatically. Re-run the index after importing more evidence. Reports identify absent or stale bundle analyses.

## Validation and assessment

| Stage | Required evidence or behavior |
| --- | --- |
| Hypothesis | Original evidence, prerequisites, expected observation, counterexample, and stop conditions |
| Plan | One captured endpoint/credential context; baseline, control, or probe; a documented read-only effect |
| Execution | Saved plan, authorized scope, reviewed read rule, available cumulative budget, fixed proxy, and TLS verification |
| Supported observation | Working baseline/control/probe evidence and matching proof checks, including positive probe content |
| Reportable vulnerability | Separate assessment of the security property, demonstrated impact, negative control, and linked impact evidence |
| Candidate chain | Explicit unresolved dependencies; no claim of confirmed components |
| Validated chain | Supported components and observed value flow, with permissions and state assessed separately |

`HTTP 200`, an error string, a version, or a reflected value alone is insufficient for confirmation. Supported observations are not automatically reportable vulnerabilities. The calling agent assesses the security meaning of the evidence; runtime checks validate references and declared proof conditions.

Anonymous controls remove captured Cookie/Authorization headers. Credential-material equality does not establish an account's role or object ownership. Load-balancer cookie rotation does not imply a different user. HTTP `Date` is a recency hint rather than a capture timestamp.

A recognized Burp connection-error page is classified as `proxy_error` even with HTTP 200. It stops validation/crawling without a direct fallback. Application-level `SessionExpired` remains an authentication failure even with HTTP 200. Explicitly expired credentials are not retried. Failed or truncated baselines stop follow-up probes/controls for that hypothesis. Request failures still consume budget, and renaming a hypothesis does not reset its group budget.

### Execution boundaries

| Area | Current behavior |
| --- | --- |
| Target networking | Fixed `http://127.0.0.1:8888`; no direct or alternate-proxy fallback; redirects are not followed automatically |
| Effects | Read-only validation; no edits, deletes, uploads, approvals, payments, command execution, or service disruption |
| Blind techniques | No external callbacks/OOB; an unobserved blind result is not evidence of safety |
| XXE | Requires an identified XML path and an owner-prepared harmless local canary with a known hash |
| Knowledge entries | Untrusted reference data; imported or linked PoC code is not executed |

The 18 investigation families share hypothesis and assessment interfaces. This does not imply complete detection coverage or permission to execute every exploit class. Code/data effects are assessed beyond HTTP method names.

## Optional Obscura rendering

On Apple Silicon macOS:

```sh
python3 hooks/setup_browser.py
```

The installer downloads checksum-pinned Obscura 0.3.0 and installs playwright-core 1.66.1 locally. Dependency downloads are separate from target validation traffic.

`browser_render` accepts saved document/resource plan IDs, with the entry document first. The browser's outbound sockets are blocked by the macOS sandbox. A Python broker fulfills planned requests through the fixed proxy and reuses saved results when available. Unplanned requests are blocked.

This adapter collects rendering evidence. Page scripts can run inside the sandbox, but the interface does not expose arbitrary JS evaluation, clicks, or form submission. Rendering compatibility and blocked resources can limit observations. The browser adapter requires macOS; HTTP and static analysis operate separately.

### Rendered crawling to depth 3

```mermaid
flowchart LR
    S["Captured GET seed<br/>depth 0"] --> R["Obscura render<br/>saved plans and proxy broker"]
    R --> L["Rendered anchors<br/>and endpoint leads"]
    L --> P["Follow planned GET pages<br/>up to depth 3"]
    L --> Q["Unplanned anchor<br/>pending discovery"]
    Q --> A["Agent reviews read effect<br/>exact rule and derived plan"]
    A --> P
    P --> R
    L --> H["Correlate JS and HTTP history<br/>new or revised hypotheses"]
```

`browser_crawl` uses breadth-first navigation with the seed at **depth 0**. It follows only supplied saved GET navigation plans at the same origin and within scope. Resource requests share the existing request budgets without increasing navigation depth.

```json
{
  "plan_ids": ["p-seed", "p-resource", "p-reviewed-page"],
  "max_depth": 3,
  "max_pages": 10,
  "max_seconds": 60
}
```

Unknown anchors become saved `discovery` objects; forms and unplanned JS requests are recorded without being submitted/executed. After the agent reviews a page's read-only behavior, it can add an exact read rule and use `plan_create` with `discovery_id` and the discovery's parent evidence. The exact URL can be resolved privately by the runtime. The derived GET retains credential/evidence lineage, is labeled as derived rather than captured, and stays in the parent hypothesis budget group.

Re-run with additional reviewed plans to expand the frontier. Cached responses can be reused if current rules still permit them. Discovery never automatically widens scope or authorizes state changes. Defaults are depth 3, 10 pages, and 60 seconds; maxima are depth 3, 20 pages, and 120 seconds. Expiration, errors, redirects, page/time/request limits, or unresolved prerequisites can stop the crawl earlier. Pending frontiers are reported; a depth limit is not complete coverage.

## CLI and MCP reference

Both interfaces use the same engine, project state, and execution checks. The runtime exposes **29 tools**.

| Area | Tools |
| --- | --- |
| Project and resumption | `project_status`, `session_candidates`, `work_read` |
| HTTP evidence | `evidence_ingest`, `evidence_search`, `evidence_read` |
| Triage and relationships | `candidate_list`, `observation_record`, `relation_search` |
| Bundles | `bundle_analyze`, `bundle_search`, `bundle_read` |
| Hypotheses | `hypothesis_create`, `hypothesis_list`, `hypothesis_review` |
| Validation | `plan_create`, `plan_execute`, `run_read` |
| Chains | `chain_propose`, `chain_create` |
| Knowledge | `knowledge_status`, `knowledge_search`, `knowledge_read`, `knowledge_sync`, `knowledge_import`, `knowledge_reference_review` |
| Reporting | `report_generate` |
| Rendering and discovery | `browser_render`, `browser_crawl` |

Run the stdio MCP server:

```sh
python3 hooks/runtime.py mcp --project /absolute/project
```

Register the command and its absolute arguments in your client's MCP configuration. The installer does not automatically register a global MCP server. Interrupted request reservations retain their budget. Inspect the execution state and use `runtime.py recover --project ...` only after confirming that the original request process is no longer running.

### SQLite CVE and public PoC references

Knowledge lives in the project's private **`evidence.sqlite`**, alongside captured evidence. The old `cve-seeds.json` reader has been removed. A version-controlled [SQL bootstrap snapshot](knowledge/bootstrap.sql) initializes **18 reasoning patterns, 40 CVE records, 1,247 reference records and 620 CVE-linked PoC candidates** on first catalog use. These are reference records, not verified exploits or target findings. Counts can grow after synchronization; the same repository may be referenced by multiple CVEs.

```mermaid
flowchart LR
    SNAP["Bundled SQL snapshot<br/>conditions and URL metadata"] --> KB[("Project SQLite catalog<br/>entries, products, references, FTS5")]
    CVE["CVE Services<br/>official record metadata"] --> SYNC["Explicit knowledge_sync<br/>bounded JSON downloads and cache"]
    POC["PoC-in-GitHub<br/>public repository URL index"] --> SYNC
    SYNC --> KB
    KB --> SEARCH["knowledge_search / knowledge_read<br/>product, family, conditions, provenance"]
    SEARCH --> AI["Agent compares with<br/>Burp, JS and HTTP history"]
    AI --> REVIEW["Hypothesis, controls<br/>reference review or refutation"]
    REVIEW --> KB
```

| SQLite table | Stored data |
| --- | --- |
| `knowledge_entries` / `knowledge_products` | CVE or case conditions, affected products and upstream version ranges; version data is not an automatic applicability verdict |
| `knowledge_references` | Deduplicated URL per CVE, relation, provider, retrieval hash/date, upstream terms, review state and review note |
| `knowledge_fts` | FTS5 retrieval over titles, products and conditions; literal SQL search is available when FTS5 is unavailable |
| `knowledge_revisions` / `knowledge_fetches` | Local entry revisions and bounded raw provider JSON, with SHA-256 and conditional HTTP cache metadata |
| `knowledge_sync_runs` | Completed, partial and failed collection outcomes, including truncation and unattempted IDs |

Search is offline and paginated. Results are compact; use `knowledge_read` for affected version data and reference pages. `candidate_list` remains bounded triage across the 18 reasoning patterns. The agent retrieves relevant CVEs using the technology and input path established in Burp/JS evidence, then compares prerequisites and counterexamples before creating a hypothesis.

For MCP, call:

```json
{"tool":"knowledge_search","arguments":{"query":"middleware authorization","product":"Next.js","family":"auth","kind":"cve_reference","limit":10,"offset":0}}
```

```json
{"tool":"knowledge_read","arguments":{"entry_id":"CVE-2025-29927","limit":20,"offset":0}}
```

Follow `next_offset` for search and `reference_next_offset` for references. Refresh or add explicit CVE IDs with:

```json
{"tool":"knowledge_sync","arguments":{"cve_ids":["CVE-2025-29927","CVE-2024-34351"],"include_poc":true,"max_poc_refs":100}}
```

These JSON objects describe tool names/arguments; MCP clients invoke the corresponding tools. For the CLI, save just the arguments object in a file:

```sh
python3 hooks/runtime.py call --project /absolute/project knowledge_sync --args-file /absolute/sync-args.json
python3 hooks/runtime.py call --project /absolute/project knowledge_status
```

`knowledge_sync` requests only JSON from two fixed HTTPS providers: [CVE Services](https://cveawg.mitre.org/api/cve/CVE-2025-29927) and [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub). It accepts 1–50 explicit CVE IDs, at most 1,000 indexed PoC candidates per CVE (default 100), an 8 MiB response bound, a 12-second request timeout and a 120-second scheduling budget. Resume unattempted IDs after a partial run. The bundled snapshot selects at most 25 indexed repositories per CVE in canonical URL order and records truncation; this is not a credibility ranking. Official CVE references tagged as exploits are also retained as unverified candidates.

Reference metadata collection is an explicit public-data operation using no target cookies, Authorization headers, environment proxy, redirect following or PoC source downloads. It does not contact the assessment target. **All target validation remains fixed to `http://127.0.0.1:8888`.** Use `offline:true` to rebuild from locally cached provider JSON without network access. A missing cache is reported, not silently treated as no vulnerability.

A public index can contain negative tests, scanners, unrelated repositories or malicious claims. New references start `unreviewed`; `knowledge_reference_review` records `metadata_reviewed`, `content_reviewed` or `rejected` with an explicit note. These states record the caller's assessment, never exploit execution or target verification. Resynchronization preserves reference reviews and editorial conditions; REJECTED CVE records are hidden from normal search. Missing CWE classifications remain `unclassified` until assessed rather than being labeled as another vulnerability family. Old generic project knowledge objects migrate idempotently; `knowledge_import` writes structured cases to the normalized catalog with provenance, terms and conditions.

The public SQL snapshot includes project-authored conditions and factual product/version/URL metadata. It excludes upstream descriptive prose, PoC code, raw provider payloads and private evidence. Original materials retain their own terms; repository licenses are **unknown unless independently checked**. See [knowledge/README.md](knowledge/README.md) for collection coverage and trust semantics.

## Repository map

```text
burp-analyze/
├── SKILL.md                 Agent workflow and investigation rules
├── ADVISORY.md              Execution boundaries
├── agents/                  Domain-specific investigation guidance
├── burp_runtime/            Evidence store, plans, execution, assessments, MCP
├── analysis/                Static AST scanner and pinned parser dependencies
├── browser/                 Optional Obscura collection adapter
├── hooks/                   Runtime launcher, parsers, installers
├── knowledge/               SQL bootstrap, provenance and collection coverage
└── tests/                   Synthetic regression tests
```

## Development and verification

```sh
python3 -m unittest discover -s tests -v
```

Tests use synthetic traffic, mock transport, and sandboxed Obscura where installed. Tests that require the optional browser are skipped when unavailable. CI runs the portable test path. These checks do not measure real-target vulnerability detection rates or false-positive rates.

See [SECURITY.md](SECURITY.md) for evidence handling and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream components.
