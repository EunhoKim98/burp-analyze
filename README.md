# burp-analyze

**Turn Burp traffic into vulnerability hypotheses, then use JavaScript and HTTP history to investigate them.**

A local skill and execution runtime for **Codex and Claude Code**. The agent reasons over captured evidence, follows related APIs and code paths, looks for counterexamples, and plans bounded validation. No separate model API key is required.

[**Version 2.6.0**](CHANGELOG.md#260--2026-12-29) · [Changelog](CHANGELOG.md) · Python 3.12+ · Node.js/npm · Fixed target proxy: **`127.0.0.1:8888`**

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
        API <--> KB[("SQLite knowledge catalog<br/>Source-analyzed cases<br/>and immutable source anchors")]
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
| Reference knowledge | Source-analyzed cases, automatic HTTP/JS retrieval, provenance and review | `knowledge/`, `burp_runtime/knowledge*.py` |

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
| Native `.burp` / backup | Offline HTTP/1.x and HTTP/2 recovery using adjacent message lengths; partial, with unverified transaction pairing. Active validation requires authoritative Burp XML |

Use a stable, closed copy of the input. Native recovery reports paired and unpaired signatures; those counts do not establish full project coverage. Empty in-scope imports fail instead of producing a clean assessment.

Physical adjacency in a native file can connect messages from different transactions. A `native_origins` setting verifies only the intended transport scheme, not request/response pairing. Native recovery therefore cannot authorize active plans or cached browser rendering. Its bundle output is marked incomplete, and recovered records are excluded from observed endpoint matches. Import Burp's authoritative XML export before attributing response/code behavior to an endpoint or running active validation.

When a freshly issued session is absent from adjacency recovery, `evidence_ingest` accepts `native_request_only:true`. It scans bounded independent request frames (up to 64 KiB), preserves offsets and raw request bytes, and imports no response. Such records have status 0 and unverified pairing. They may supply captured credentials through an explicit `credential_evidence_id` at the same origin as an already verified endpoint; they cannot authorize active plans for their own endpoint. Neither physical order nor unpaired response dates establish freshness, account identity or ownership.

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

A redirect to a `SessionExpired` or `SessionTimeout` path also marks the captured session expired, even if its response body is empty. The redirect is not followed.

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

Current scope, read rules and credential health are checked for cached plans too. Output separates `new_run_ids` from `reused_run_ids`; a cached render is evidence replay rather than a fresh session or reachability check. Forms, including forms with a default action, are collected without submission.

A reviewed missing script can use a saved resource plan with `resource_parent_run_id` and `changes.url`. The runtime requires an exact JavaScript `script_src` in that successful, complete HTML response, matching document evidence and captured credential context, an empty-body GET URL change, and an exact read rule. The plan retains parent provenance and existing budgets; it does not fabricate a captured transaction or widen scope.

Dialog/error observation is tested by a fixed local page. Inspect `dialog_events_verified` and `page_error_events_verified`: absent events cannot refute execution when the corresponding capability is false. Returned events contain bounded message fingerprints rather than raw dialog/error text. These channels do not establish victim-context exploitation.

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

Both interfaces use the same engine, project state, and execution checks. The runtime exposes **32 tools**.

| Area | Tools |
| --- | --- |
| Project and resumption | `project_status`, `session_candidates`, `work_read` |
| HTTP evidence | `evidence_ingest`, `evidence_search`, `evidence_read` |
| Triage and relationships | `candidate_list`, `observation_record`, `relation_search` |
| Bundles | `bundle_analyze`, `bundle_search`, `bundle_read` |
| Hypotheses | `hypothesis_create`, `hypothesis_list`, `hypothesis_review` |
| Validation | `plan_create`, `plan_execute`, `run_read` |
| Chains | `chain_propose`, `chain_create` |
| Knowledge | `knowledge_status`, `knowledge_search`, `knowledge_read`, `knowledge_sync`, `knowledge_import`, `knowledge_reference_review`, `knowledge_source_fetch`, `knowledge_source_read`, `knowledge_analysis_record` |
| Reporting | `report_generate` |
| Rendering and discovery | `browser_render`, `browser_crawl` |

Run the stdio MCP server:

```sh
python3 hooks/runtime.py mcp --project /absolute/project
```

Register the command and its absolute arguments in your client's MCP configuration. The installer does not automatically register a global MCP server. Interrupted request reservations retain their budget. Inspect the execution state and use `runtime.py recover --project ...` only after confirming that the original request process is no longer running.

### Source-analyzed knowledge

Knowledge is stored in each private project's **`evidence.sqlite`**. The default corpus contains **110 source-analyzed cases: 108 CVEs and 2 reusable XML/YAML cases**, with 221 selected references and 191 pinned source documents. This includes **100 new cases discovered through public X posts**, each tied to a distinct repository revision. All case analysis and provenance, including X posts, code revisions, selected files and hashes, are bundled in [knowledge/bootstrap.sql](knowledge/bootstrap.sql). See the [complete case list](#knowledge-case-list) below. The public snapshot contains analysis and provenance; original source bodies remain private/cache-only.

```mermaid
flowchart LR
    POC["Selected public PoC / affected implementation"] --> SOURCE["Pinned commit, file, lines and SHA-256"]
    SOURCE --> AI["Codex / Claude reads source<br/>and records case analysis"]
    AI --> KB[("SQLite cases<br/>mechanism, prerequisites, proof, refutations")]
    HTTP["Burp requests and responses"] --> MATCH["Automatic local reference retrieval"]
    JS["JS / bundle / embedded source"] --> MATCH
    KB --> MATCH
    MATCH --> REVIEW["Evidence-linked leads<br/>conditions still to establish"]
```

`evidence_search`, `evidence_read`, `candidate_list`, `bundle_analyze`, `bundle_search` and `bundle_read` automatically return a bounded **`knowledge`** field. Specific product/parser/runtime indicators retrieve the relevant mechanism, applicability conditions, counterexamples and original source locations. A reference lead is not a confirmed vulnerability. These automatic lookups perform no network requests.

| Tool | Purpose |
| --- | --- |
| `knowledge_search` / `knowledge_read` | Search analyzed cases and inspect conditions, source anchors and affected-product facts |
| `knowledge_sync` | Refresh explicit CVE IDs; metadata stays out of default retrieval until source-analyzed. Repository-index collection is opt-in with `include_poc:true`, default selection limit 10 |
| `knowledge_source_fetch` | Cache 1–4 selected text files from a saved GitHub PoC reference at a pinned commit, at most 512 KiB per file |
| `knowledge_source_read` | Page cached source by line, with commit and hash provenance |
| `knowledge_analysis_record` | Store the calling agent's mechanism, prerequisites, proof, refutations, match rules, source evidence and limitations |
| `knowledge_reference_review` | Record an assessment or rejection; rejecting a supporting source disables that case's automatic retrieval |

The calling agent performs the source analysis; no separate model API is required. The runtime checks source identity, hashes, line spans and required fields. It does not establish the truth of semantic claims or execute PoCs. A changed pinned-file hash is rejected.

Case analysis excludes remediation, upgrade advice, popularity metrics, repository activity and generic vulnerability boilerplate. Unanalyzed candidates are hidden from default search; use `include_unanalyzed:true` only when selecting new material for enrichment. The previous unreviewed bulk snapshot is retired when unchanged; private edits and reviewed references are preserved.

Public source collection uses a separate credential-free HTTPS client restricted to saved GitHub repository references, without redirects. It never executes, imports or renders collected code. **Target validation remains fixed to `http://127.0.0.1:8888`.** See [knowledge/README.md](knowledge/README.md) for the compact corpus and analysis contract.

### Knowledge case list

All **110 cases** below are bundled in [knowledge/bootstrap.sql](knowledge/bootstrap.sql). Source links point to reviewed files at immutable commits; X links identify discovery posts. Mechanisms, prerequisites, proof requirements, refutations, matching rules and source hashes are stored in the same SQL snapshot.

| Case | Product / component | Investigation family | References |
| --- | --- | --- | --- |
| `CVE-2020-11022` | jQuery | XSS | [Source](https://github.com/jquery/jquery/blob/75f7e963708b60f37a42b777f35825d33c4f8e7a/src/manipulation.js#L239-L242) |
| `CVE-2020-13405` | Microweber CMS | Information disclosure | [Source](https://github.com/nobleordu/CVE-2020-13405-MicroWeber-PoC/blob/e5e599cdd9ca15aa4b0b8626c97931f74e109148/CVE-2020-13405.html#L26-L32) · [X](https://x.com/NobleOrdu/status/2119398942450303122) |
| `CVE-2021-41773` | Apache HTTP Server | File access / upload | [Source](https://github.com/walnutsecurity/cve-2021-41773/blob/4f50bd2253436f4fa2bab9d10a3106c40bd3f192/cve-2021-41773.py#L96-L118) |
| `CVE-2023-34362` | MOVEit Transfer | SQL injection | [Source](https://github.com/horizon3ai/CVE-2023-34362/blob/5d5f0fa89c290d379553fca82d5e1688776d28da/CVE-2023-34362.py#L40-L65) |
| `CVE-2024-4040` | CrushFTP | Template / shortcode injection | [Source](https://github.com/airbus-cert/CVE-2024-4040/blob/8e6652ae88065e0cc6cd0da8d479a40c249274d4/scan_host.py#L40-L60) |
| `CVE-2024-22243` | Spring Framework | SSRF | [Source](https://github.com/SeanPesce/CVE-2024-22243/blob/ccb8d45d4dff9e35b259ad27a1747633c647a5f1/src/main/java/com/seanpesce/spring/VulnerableWebApp.java#L123-L147) |
| `CVE-2024-34351` | next.js | SSRF | [Source](https://github.com/Voorivex/CVE-2024-34351/blob/8c4a842985870f8a202459f75dbe43309b690ccc/src/app/actions.ts#L1-L8) |
| `CVE-2024-43788` | webpack | XSS | [Source](https://github.com/batzionb/webpack-cve-2024-43788/blob/3668575c66f6ab42b869044dd8000d37ad5ab645/vulnerable-website/index.html#L23-L44) |
| `CVE-2025-29009` | Medical Prescription Attachment Plugin for WooCommerce | File access / upload | [Source](https://github.com/Nxploited/CVE-2025-29009/blob/5edefb39e1cd816fee6ccde0d82021e88bc05152/CVE-2025-29009.py#L216-L238) · [X](https://x.com/DarkWebInformer/status/2111619584738410803) |
| `CVE-2025-29927` | next.js | Authentication / authorization | [Source](https://github.com/EQSTLab/CVE-2025-29927/blob/7b07a4c8fb4018063862d6e5980b579bc6d5e7c0/next15/middleware.ts#L4-L20) |
| `CVE-2025-54769` | LPAR2RRD | File access / upload | [Source](https://github.com/tunahantekeoglu/CVE-2025-54769/blob/2284e623beb02676fd14ade18ebe1f747ac11537/CVE-2025-54769.c#L164-L201) · [X](https://x.com/DarkWebInformer/status/2107528087793463792) |
| `CVE-2026-0740` | Ninja Forms - File Uploads | File access / upload | [Source](https://github.com/0xgh057r3c0n/CVE-2026-0740/blob/f998cc4204da2cf3680851d1d056d33f8c1a90a1/CVE-2026-0740.py#L284-L293) · [X](https://x.com/DarkWebInformer/status/2045201884114239875) |
| `CVE-2026-3891` | Pix for WooCommerce | File access / upload | [Source](https://github.com/m4sh-wacker/CVE-2026-3891-Pix-for-WooCommerce-Plugin-Exploit/blob/ac035940a71b8354c6a2b0d36ee3d91de640756d/CVE-2026-3891.py#L69-L76) · [X](https://x.com/DarkWebInformer/status/2077852414112149998) |
| `CVE-2026-4800` | Lodash template | Code / command injection | [Source](https://github.com/threalwinky/CVE-2026-4800-POC/blob/05f8fb20ca9d446423d8b31dcb4be102aaccf7f9/POCs/poc1.js#L1-L3) · [X](https://x.com/piedpiper1616/status/2039272250529231208) |
| `CVE-2026-5027` | langflow | File access / upload | [Source](https://github.com/yahiahamza/CVE-2026-5027/blob/e305921b8cc4b5840d4f0c1716f1bea81b1c4c31/exploit.py#L78-L86) · [X](https://x.com/DarkWebInformer/status/2039820522565845052) |
| `CVE-2026-9198` | Langflow OSS | Code / command injection | [Source](https://github.com/0xdak/cve-2026-9198_exploit/blob/08beab927be7826193cda9f5a87dc514132681ab/exploit.py#L81-L84) · [X](https://x.com/ThreatWire_/status/2079556726492102846) |
| `CVE-2026-10104` | Product Video Gallery for Woocommerce | XSS | [Source](https://github.com/Ravi-lk/CVE-2026-10104-POC/blob/bdbcb8cc22a1b2db8c9b351387ad4a37be81f87c/CVE-2026-10104.md#L21-L24) · [X](https://x.com/DarkWebInformer/status/2074204969641689479) |
| `CVE-2026-10818` | WPForms Pro | File access / upload | [Source](https://github.com/Nxploited/CVE-2026-10818/blob/7dd57525aa081e3ec2c2087a571ca3a98b2154d1/CVE-2026-10818.py#L43-L45) · [X](https://x.com/Nxploited/status/2081313552137060470) |
| `CVE-2026-12207` | medkey | Object authorization | [Source](https://github.com/r0xkrnl/Medkey-EHR-IDOR-PoC/blob/019552cbe2b1816be99da2e841744b19218db011/medkey_poc.py#L50-L62) · [X](https://x.com/DarkWebInformer/status/2114797787229356193) |
| `CVE-2026-12940` | Langflow OSS | Code / command injection | [Source](https://github.com/biitts/cve-2026-12940-langflow-unauth-rce/blob/7d4a1418aa79fc00eb7a3b4026533b86896e9943/exploit.py#L4-L20) · [X](https://x.com/ThreatWire_/status/2084395940144611489) |
| `CVE-2026-14281` | Automation Web Platform (WAWP) | Authentication / authorization | [Source](https://github.com/murrez/CVE-2026-14281/blob/ff4556be2fd617ba5c15f64724264e7bc078fda0/poc.py#L47-L54) · [X](https://x.com/DarkWebInformer/status/2104293080799027554) |
| `CVE-2026-14284` | keras-team/keras | Unsafe deserialization | [Source](https://github.com/Nxploited/CVE-2026-14284/blob/00f5c6735fa9691e2921893f5d786d095088e08c/CVE-2026-14284.py#L448-L485) · [X](https://x.com/Nxploited/status/2136324201049153725) |
| `CVE-2026-14894` | Super Forms | File access / upload | [Source](https://github.com/Nxploited/CVE-2026-14894/blob/baba7efa699b3b84eefbe2860ccefb273c749af1/CVE-2026-14894.py#L524-L530) · [X](https://x.com/Nxploited/status/2102019539676393503) |
| `CVE-2026-16723` | Fastjson | Unsafe deserialization | [Source](https://github.com/learner330/fastjson-cve-2026-16723/blob/2d8adf6ffea036cb90813a6b03cd5f02813d7bff/exploit.py#L30-L44) · [X](https://x.com/cyber_advising/status/2084978780687200263) |
| `CVE-2026-19478` | GitLab | GraphQL | [Source](https://github.com/dinosn/gitlab-cve-2026-19478-lab/blob/5c2dcfe624e6214d809e2815997224df8b4ee991/poc_cve_2026_19478.py#L22-L26) · [X](https://x.com/Dinosn/status/2091506383313121397) |
| `CVE-2026-19949` | All-in-One WP Migration and Backup | SQL injection | [Source](https://github.com/686f6c61/POC-AIOWPM-CVE-2026-19949/blob/9df2e9a8d419b5568c2a00a2a94b77dd1fbb7370/exploit/04_demo_flip.php#L24-L45) · [X](https://x.com/686f6c61/status/2102841461515673653) |
| `CVE-2026-20251` | Splunk Secure Gateway | Unsafe deserialization | [Source](https://github.com/reactivezero/CVE-2026-20251/blob/8a2ca3f3896ff203d9b3970163dd24cd406c9a0f/poc_cve_2026_20251.py#L110-L125) · [X](https://x.com/DarkWebInformer/status/2070966091870859345) |
| `CVE-2026-20896` | Gitea Docker | Authentication / authorization | [Source](https://github.com/szybnev/cve-2026-20896-gitea-poc/blob/1ecc9e2ce21ec539a0c83b76cbca631cd8ecc205/poc.sh#L69-L77) · [X](https://x.com/DarkWebInformer/status/2074925016731263315) |
| `CVE-2026-21589` | Atlassian Data Center web resources | File access / upload | [Source](https://github.com/MarcusProgram/CVE-2026-21589/blob/52c0899dad92ea6a6a1f8d33818ec100843d0009/cve-2026-21589.py#L21-L23) · [X](https://x.com/L7E7E7T/status/2107510372156764449) |
| `CVE-2026-22226` | TP-Link Archer BE230 / AX73 | Code / command injection | [Source](https://github.com/lucasvanhaaren/cve-2026-22226/blob/08e1991acd73e6de4f647476c3c3adf351890cb9/README.md#L9-L18) · [X](https://x.com/ThreatWire_/status/2080479148988895597) |
| `CVE-2026-26980` | Ghost | SQL injection | [Source](https://github.com/gagaltotal/CVE-2026-26980-Ghost-CMS-Api/blob/9db6f896fe009ab197ffa01ebb84b0d7574cced7/ghost_sqli_cms.go#L553-L575) · [X](https://x.com/DarkWebInformer/status/2070658474262815011) |
| `CVE-2026-31266` | Craft CMS | Authentication / authorization | [Source](https://github.com/0xrixet/cms-security-poc/blob/15dbbdbaee560473d80f7028bd5221f925ec3120/README.md#L18-L40) · [X](https://x.com/0xRIXET/status/2041913036374487079) |
| `CVE-2026-38526` | Krayin CRM | File access / upload | [Source](https://github.com/CerberusMrXi/KrayinCRM-RCE-Exploit-CVE-2026-38526/blob/34b1862821fbd8f881ddf1d0066440b82760a9ae/README.md#L21-L27) · [X](https://x.com/DarkWebInformer/status/2077173816543842480) |
| `CVE-2026-39987` | marimo | Authentication / authorization | [Source](https://github.com/Nxploited/CVE-2026-39987/blob/b936c634c22867c75464290c75fd5e2e6139d267/CVE-2026-39987.py#L1105-L1114) · [X](https://x.com/Nxploited/status/2045411996703531358) |
| `CVE-2026-40487` | Postiz | XSS | [Source](https://github.com/Astaruf/CVE-2026-40487/blob/cf4fba64b25de4151029819dd6c027cf45bab513/poc.py#L1105-L1109) · [X](https://x.com/DarkWebInformer/status/2044834282787463272) |
| `CVE-2026-41042` | Apache Gravitino | Code / command injection | [Source](https://github.com/lulztigre/cve-2026-41042/blob/916608e2be732aaea78a7e1fa24c6e9099e163e7/poc.py#L91-L108) · [X](https://x.com/Lulztigre/status/2093666015720751480) |
| `CVE-2026-42589` | Gotenberg | Code / command injection | [Source](https://github.com/HackfutSecRoot/-GOTENBERG-RCE-CHAIN/blob/39586f5fc02dc0dda8af2b5fff26eb6a228cb9c5/gotenberg_rce.py#L249-L267) · [X](https://x.com/DarkWebInformer/status/2107172815526854807) |
| `CVE-2026-42897` | Exchange Outlook on the web | XSS | [Source](https://github.com/dinosn/CVE-2026-42897/blob/86be0d8b027ea8854b1567308bf0139c1516c8de/poc.py#L126-L149) · [X](https://x.com/l0rdmalware/status/2130083238483726470) |
| `CVE-2026-47668` | DbGate | Code / command injection | [Source](https://github.com/Nxploited/CVE-2026-47668/blob/d801d8a0fdcb9f1afb36a858951afaf69d5ec1e6/README.md#L18-L28) · [X](https://x.com/Nxploited/status/2059289020513890736) |
| `CVE-2026-48282` | Adobe ColdFusion RDS | File access / upload | [Source](https://github.com/imbas007/CVE-2026-48282/blob/49dea0f38eb507fcaafddf9328f5fc3cd788857a/CVE-2026-48282.py#L145-L164) · [X](https://x.com/ThreatWire_/status/2074762327853776963) |
| `CVE-2026-48908` | SP Page Builder extension for Joomla | File access / upload | [Source](https://github.com/papageo75/CVE-2026-48908-PoC/blob/fd70ee951b6323819c83a9314792ea92bca4a08b/sppb_rce.py#L85-L90) · [X](https://x.com/DarkWebInformer/status/2069199981068669014) |
| `CVE-2026-48909` | SP LMS extension for Joomla | Unsafe deserialization | [Source](https://github.com/Is4yev/CVE-2026-48909/blob/47fa0e663a2f4c17ddfdac59eb7b37d409b772c4/CVE-2026-48909.py#L54-L72) · [X](https://x.com/DarkWebInformer/status/2069196731623899316) |
| `CVE-2026-54806` | WP Activity Log | Unsafe deserialization | [Source](https://github.com/joshuavanderpoll/CVE-2026-54806/blob/b50523a8c1fdb863d114335184a32b6f301290cc/cve-2026-54806.py#L174-L184) · [X](https://x.com/cyber_advising/status/2069170426727497792) |
| `CVE-2026-56292` | AcyMailing for Joomla | SQL injection | [Source](https://github.com/nullwhisper/cve-2026-56292-acymailing-sqli/blob/728ffed31e7b4ffd4acc5d297b177de8cb2bb3ba/cve_2026_56292_acymailing_sqli.py#L34-L36) · [X](https://x.com/ThreatWire_/status/2088314258614300725) |
| `CVE-2026-57827` | RSFiles for Joomla | File access / upload | [Source](https://github.com/shinthink/cve-2026-57827/blob/1721983e4570215e98bd51d261d5438088c24dec/cve_2026_57827.py#L233-L243) · [X](https://x.com/ThreatWire_/status/2082746494252106078) |
| `CVE-2026-58025` | MediaWiki | Unsafe deserialization | [Source](https://github.com/shinthink/CVE-2026-58025/blob/819f88b525c70f5f973d8bcac4cd5acfbaf8c6ba/README.md#L26-L39) · [X](https://x.com/ThreatWire_/status/2083385661042708555) |
| `CVE-2026-58048` | cPanel / WP Squared | SQL injection | [Source](https://github.com/tc4dy/CVE-2026-58048-PoC-Exploit/blob/183015bcd22e718a67a79d55edf8c745544e3f79/exploit.py#L230-L246) · [X](https://x.com/cyber_advising/status/2085338402723877044) |
| `CVE-2026-58400` | GeoNetwork formatters | Code / command injection | [Source](https://github.com/BridgerAlderson/GeoNetwork-PreAuth-RCE-PoC/blob/47a933586702bda5b7342f453f11a649549a8435/geonetwork_preauth_rce.py#L125-L146) · [X](https://x.com/BridgerTalha/status/2123372779441713582) |
| `CVE-2026-58457` | Aitemi M300 MT02 | Code / command injection | [Source](https://github.com/J4ck3LSyN-Gen2/CVE-2026-58457/blob/11dcd1a0f276ef380eec56526ddebd0dc9e22cd2/poc.py#L43-L56) · [X](https://x.com/J4ck3LSyN/status/2077900708310118904) |
| `CVE-2026-60004` | Gitea | File access / upload | [Source](https://github.com/imbas007/CVE-2026-60004-POC/blob/9e16dcdcd2d6c6cfbcc9ee543b589215444c716f/cve-2026-60004-poc.py#L14-L18) · [X](https://x.com/ThreatWire_/status/2084361547820802397) |
| `CVE-2026-63030` | WordPress | SQL injection | [Source](https://github.com/0xsha/wp2shell/blob/c51d6d04e6408ce513b6bb6fe582b2d51601927c/wp2shell.py#L254-L269) · [X](https://x.com/luckyhacker43/status/2106750550062612946) |
| `CVE-2026-63077` | TeamCity | Unsafe deserialization | [Source](https://github.com/sfewer-r7/CVE-2026-63077/blob/ee7e7ab18658e8ae1f2b2deafd579cabc8eb672f/CVE-2026-63077.py#L174-L195) · [X](https://x.com/ThreatWire_/status/2086635085042700524) |
| `CVE-2026-64638` | WordPress | XSS | [Source](https://github.com/Boreas37/CVE-2026-64638-PoC-XSS2Shell-/blob/348323df940cafc7da86b9f56c5c5a702da79fd8/xss2shell.py#L35-L41) · [X](https://x.com/DarkWebInformer/status/2113360125993902518) |
| `CVE-2026-66613` | JetEngine | Template / shortcode injection | [Source](https://github.com/aramosf/CVE-2026-66613/blob/826c7c69fc832bffa628bd1748ea07ffb8d9b1b4/driver.php#L1-L25) · [X](https://x.com/aramosf/status/2120267841165312410) |
| `CVE-2026-67358` | J2Store extension for Joomla | Object authorization | [Source](https://github.com/murrez/CVE-J2store-2026/blob/259ad326e34468f85bd56ab3483b554db29e690d/poc/CVE-2026-67358_updateHitCount.py#L21-L47) · [X](https://x.com/murrezsec/status/2090875191911964860) |
| `CVE-2026-72898` | Metabase | SQL injection | [Source](https://github.com/EQSTLab/CVE-2026-72898/blob/123392d97ffaf80e39a0d7c9aa0f5bb1601edc6d/metabase_exploit.py#L32-L39) · [X](https://x.com/ridvanyagli/status/2093081255533228273) |
| `CVE-2026-75650` | Adobe Commerce / Adobe Commerce B2B / Magento Open Source | Template / shortcode injection | [Source](https://github.com/dinosn/cve-2026-75650-magento-validation-lab/blob/f80efa5789e46099424a8f19c0dc8940b33d501b/poc/http_rce_probe.py#L27-L45) · [X](https://x.com/Dinosn/status/2097199036394598602) |
| `CVE-2026-75827` | Grav Blueprint | File access / upload | [Source](https://github.com/abraxas/CVE-2026-75827/blob/fda5f31670bd1f3b4f368f546902f3699b7d48b0/README.md#L43-L55) · [X](https://x.com/abraxas_null/status/2101008803215110221) |
| `CVE-2026-76268` | Splunk Enterprise | Authentication / authorization | [Source](https://github.com/murrez/CVE-2026-76268/blob/8960f042d9947101ee18185903f8ae1965727e08/poc.py#L243-L246) · [X](https://x.com/DarkWebInformer/status/2110412670461419767) |
| `CVE-2026-76565` | Phoca Cart extension for Joomla | XSS | [Source](https://github.com/toanln-cov/CVE-2026-76565/blob/d959c4a178fc3fdb8b264b69d361dd307fcc965f/README.md#L29-L49) · [X](https://x.com/DarkWebInformer/status/2091952765987664090) |
| `CVE-2026-77647` | SPIP | Code / command injection | [Source](https://github.com/Nxploited/CVE-2026-77647/blob/a38745b7db2e7f3bc55451e33b93df197f08d96f/README.md#L63-L77) · [X](https://x.com/Nxploited/status/2114859056905195795) |
| `CVE-2026-82025` | WP File Manager | File access / upload | [Source](https://github.com/rxsklife/CVE-2026-82025/blob/198f170e79610e7dab35498d276f740bd3ca459e/poc.py#L37-L60) · [X](https://x.com/cat3lyst/status/2123174628084363551) |
| `CVE-2026-82222` | GiveWP | Unsafe deserialization | [Source](https://github.com/dinosn/givewp-cve-2026-82222-rce-lab/blob/87742d778b656228070efffd4d68d4cee9ad4c2f/poc/poc.py#L284-L297) · [X](https://x.com/ridvanyagli/status/2094002748647760241) |
| `CVE-2026-82957` | Hyperledger FireFly | SSRF | [Source](https://github.com/hakaioffsec/CVE-2026-82957/blob/8a3c20a4d3c64f93998be56ed39a47bd4ec8a693/cve_2026_82957.py#L13-L18) · [X](https://x.com/DarkWebInformer/status/2110069688788992285) |
| `CVE-2026-84434` | Gravity Forms | File access / upload | [Source](https://github.com/murrez/CVE-2026-84434/blob/7e8532e58a0d71e70a30ffe7ff92b2c393bb580c/poc.py#L628-L647) · [X](https://x.com/murrezsec/status/2101408365419069686) |
| `CVE-2026-85706` | GitLab | File access / upload | [Source](https://github.com/FlowerWitch/CVE-2026-85706_docker_exp/blob/b1b0dc81689c64d74cae045c3bc8cdf917715bf6/README.md#L14-L25) · [X](https://x.com/realraminfp/status/2098499726626935002) |
| `CVE-2026-86350` | Apache Tomcat | HTTP parsing | [Source](https://github.com/abraxas/CVE-2026-86350/blob/3e63f2efdcad15e9618ae3ff342b73a3b90cdf83/CVE-2026-86350-Abraxas-Labs.py#L349-L355) · [X](https://x.com/hacker_infra/status/2103855264114085985) |
| `CVE-2026-87796` | Multi Uploader for Gravity Forms | File access / upload | [Source](https://github.com/abraxas/CVE-2026-87796/blob/2c5848da279ce6fe7ac7ab1cccbbe80a1da53ccc/CVE-2026-87796-Abraxas-Labs.py#L234-L237) · [X](https://x.com/ridvanyagli/status/2100731150075343103) |
| `CVE-2026-87902` | WordPress | File access / upload | [Source](https://github.com/abraxas/CVE-2026-87902/blob/d88e671d535721bc376c699e4e179b80ac2dfcaf/CVE-2026-87902-Abraxas-Labs.py#L300-L312) · [X](https://x.com/DarkWebInformer/status/2102833613620621737) |
| `CVE-2026-88771` | NetScaler ADC / Gateway | Code / command injection | [Source](https://github.com/watchtowrlabs/watchTowr-vs-Citrix-Netscaler-CVE-2026-88771/blob/2e9bae2551e32dddb5b868f8c8dff4acc6e1e7eb/watchTowr-vs-Citrix-Netscaler-CVE-2026-88771.py#L24-L53) · [X](https://x.com/exploitgrid/status/2104661180556185901) |
| `CVE-2026-89079` | Theme My Login | Authentication / authorization | [Source](https://github.com/murrez/CVE-2026-89079/blob/24999343ccd5fc81a8bd51baf2aac43b8f0de14b/README.md#L1-L5) · [X](https://x.com/DarkWebInformer/status/2111160588399268175) |
| `CVE-2026-89274` | WP Recipe Maker | Template / shortcode injection | [Source](https://github.com/murrez/CVE-2026-89274/blob/5157ead849837ee9ff001a41722b9b2eeda64acb/poc.py#L480-L500) · [X](https://x.com/murrezsec/status/2101407735451468227) |
| `CVE-2026-90436` | Apache Axis 1.x (EOL) | Unsafe deserialization | [Source](https://github.com/fixedbyreboot/CVE-2026-90436-POC/blob/c9ac9c042debb2e377451e6b2b80bcb36ad512ec/poc.py#L70-L90) · [X](https://x.com/DarkWebInformer/status/2120982541951766679) |
| `CVE-2026-92229` | Forminator quiz | Template / shortcode injection | [Source](https://github.com/murrez/CVE-2026-92229/blob/2668b2acaa43616172aaea8c39641bd335475f1c/poc.py#L398-L405) · [X](https://x.com/murrezsec/status/2101407178259132883) |
| `CVE-2026-93485` | WordPress | XSS | [Source](https://github.com/DeathShotXD/Comment2Shell/blob/5aee2a2aaedb1718f49bc5ab9f965518fc5c165a/browser_validate.html#L1-L60) · [X](https://x.com/0xDeathShotXD/status/2103303289295233495) |
| `CVE-2026-93638` | Zimbra Collaboration Suite | XSS | [Source](https://github.com/bug-sn1p3r/zimbra-2fa-relogin-xss/blob/ebab2697b4d4a1c7bdfad35610ab9aad4e598794/poc/payloads.txt#L1-L16) · [X](https://x.com/hipdead010/status/2126365426871652530) |
| `CVE-2026-96349` | SiteSkite | Authentication / authorization | [Source](https://github.com/1xPwn/exploit-cve-2026-96349/blob/8362e74b3a3b5295102be57ad38e5ee171c9be6f/exploit.py#L23-L27) · [X](https://x.com/1xPwn/status/2121601177112526881) |
| `CVE-2026-100520` | Laranode | File access / upload | [Source](https://github.com/wvllxe/CVE-2026-100520-laranode-path-traversal/blob/b2bb737551c01fe9d7078f5d49903455c675ce97/poc.py#L53-L66) · [X](https://x.com/DarkWebInformer/status/2106499482879762876) |
| `CVE-2026-102425` | Balbooa Forms extension for Joomla | Code / command injection | [Source](https://github.com/murrez/CVE-2026-102425/blob/3dc43f673f2bb4c6055205668f7c684a0fa8c006/README.md#L39-L70) · [X](https://x.com/PadhiyarRushi/status/2105679008432304592) |
| `CVE-2026-102578` | Moodle question bank | SQL injection | [Source](https://github.com/caveeroo/CVE-2026-102578/blob/69c1d31fb09ed11baeef9863abda022bad8fcd1c/poc.py#L1202-L1212) · [X](https://x.com/caveeroo/status/2117979821334790384) |
| `CVE-2026-103849` | Adobe Commerce / Adobe Commerce B2B / Magento Open Source | Template / shortcode injection | [Source](https://github.com/dinosn/cve-2026-103849-blockstrap-lab/blob/e9ce56baa725bcfdd28570156c0cff1a4203a1e6/poc/blockstrap_probe.php#L35-L65) · [X](https://x.com/Dinosn/status/2111735561803190763) |
| `CVE-2026-106173` | FortiSIEM | File access / upload | [Source](https://github.com/horizon3ai/CVE-2026-106173/blob/e6f3976d181cff580e8025e24a36d0f6624e6e08/README.md#L1-L7) · [X](https://x.com/wanwan_fly/status/2119430992578461797) |
| `CVE-2026-108551` | openapi-typescript-codegen | Code / command injection | [Source](https://github.com/Zombie-Kaiser/CVE-2026-108551-POC/blob/e163d0c26e2288a511e768e96e33f9e041b2ea03/poc/malicious-openapi.json#L1-L10) · [X](https://x.com/DarkWebInformer/status/2114142464588034149) |
| `CVE-2026-114509` | Laravel TokenGuard | Authentication / authorization | [Source](https://github.com/hakaioffsec/GHSA-f9x3-7vq9-cph6-PoC/blob/fef3c946e78d32fba80973cdadcb100f3e548634/poc.py#L69-L73) · [X](https://x.com/fofabot/status/2114655751880745275) |
| `CVE-2026-116512` | weDevs Project Manager | Code / command injection | [Source](https://github.com/Mushr00w/CVE-2026-116512/blob/666b2a0c78ce75ac6ad796121af8a22b73c9a7c9/CVE-2026-116512.py#L200-L215) · [X](https://x.com/exploitgrid/status/2117656999672635848) |
| `CVE-2026-119348` | next.js | HTTP parsing | [Source](https://github.com/aheybati/CVE-2026-119348/blob/90bb674e35dc35aec26f5a3950ae9e2fdea0b846/poc.py#L245-L248) · [X](https://x.com/abbas_heybati/status/2123829999169835476) |
| `CVE-2026-124827` | Django | File access / upload | [Source](https://github.com/joshuavanderpoll/CVE-2026-124827/blob/1bd17212700e9a14e2c44b2ef4ff3c3a628bb4c4/CVE-2026-124827.py#L196-L220) · [X](https://x.com/DarkWebInformer/status/2128190851285213667) |
| `CVE-2026-125812` | WP Rocket | File access / upload | [Source](https://github.com/joshuavanderpoll/CVE-2026-125812/blob/4cfc41f1d44c6ceec38842446c87819fa5dbac49/CVE-2026-125812.py#L117-L128) · [X](https://x.com/DarkWebInformer/status/2127884175814328781) |
| `CVE-2026-126187` | react | Unsafe deserialization | [Source](https://github.com/briskets/CVE-2026-126187-poc/blob/00db5686e2c80036c5b4255c2058bb5ec431f6b9/poc.py#L164-L170) · [X](https://x.com/AlAssaf_H/status/2127263758808473676) |
| `CVE-2026-127016` | misp-modules | Authentication / authorization | [Source](https://github.com/fumioryoto/CVE-2026-127016/blob/7e27c44614f36c89c25f925bf75d82f09b433f00/poc/common.py#L110-L127) · [X](https://x.com/DarkWebInformer/status/2121689397775184030) |
| `CVE-2026-127227` | Keycloak identity brokering | Authentication / authorization | [Source](https://github.com/dinosn/CVE-2026-127227/blob/10292f2c33c8d7e6474109db71236087cce6951c/poc.py#L14-L35) · [X](https://x.com/Dinosn/status/2133180343851348098) |
| `CVE-2026-129448` | Apache Roller | Unsafe deserialization | [Source](https://github.com/Yanixos/APACHE-CVE-2026-129448/blob/4dd81517a220ad62477487408aed17f6d30b6d06/exploit/roller_exploit.py#L79-L87) · [X](https://x.com/DarkWebInformer/status/2123491722927784023) |
| `CVE-2026-131914` | AntiCsrf | Unsafe deserialization | [Source](https://github.com/dinosn/cve-2026-131914-poc/blob/909130896a8f4026a31c78dbaf4af417fd5a0d85/poc.py#L201-L211) · [X](https://x.com/piedpiper1616/status/2125248993181814971) |
| `CVE-2026-132165` | Drupal core | Authentication / authorization | [Source](https://github.com/lxdwnpiper/CVE-2026-132165-Drupal/blob/71a5654c7c04a62324c55993d59182e3ea1ccced/README.md#L13-L25) · [X](https://x.com/_aircorridor/status/2126355070455316945) |
| `CVE-2026-135648` | WP User Frontend | Authentication / authorization | [Source](https://github.com/Nxploited/CVE-2026-135648/blob/f9f49611511efe6a37de28c105835ea63621c8cb/CVE-2026-135648.py#L110-L121) · [X](https://x.com/Nxploited/status/2132872143025160303) |
| `CVE-2026-140097` | vite / vite-plus | Code / command injection | [Source](https://github.com/radvansec/CVE-2026-140097/blob/5e9c60155197470b121bc3f38d009789a2f39ca2/poc.py#L237-L240) · [X](https://x.com/radvansec/status/2131985347768631794) |
| `CVE-2026-141110` | NetScaler SVM | Authentication / authorization | [Source](https://github.com/dinosn/CVE-2026-141110/blob/be1793f0933b046f7a9ba85e5f2232c7a7245af4/poc.py#L118-L123) · [X](https://x.com/Dinosn/status/2131991654957556010) |
| `CVE-2026-142383` | FortiWeb | Authentication / authorization | [Source](https://github.com/I3IT/CVE-2026-142383_FG-IR-26-280/blob/d7594e41be20694b1682088ee0dc12f65a814de6/exploit.py#L3-L26) · [X](https://x.com/PedroGabaldon/status/2132420527612428722) |
| `CVE-2026-142685` | Essential Widgets | Authentication / authorization | [Source](https://github.com/Nxploited/CVE-2026-142685/blob/2dbc5f81ab70451141304158b533c49388a059fd/README.md#L38-L100) · [X](https://x.com/Nxploited/status/2131392164982587429) |
| `CVE-2026-142748` | ASP.NET / .NET Framework | Code / command injection | [Source](https://github.com/Red-Darkin/CVE-2026-142748/blob/fc3355bd109af3c0195c4e9df99d2618109efa44/poc.py#L368-L372) · [X](https://x.com/red_darkin/status/2131065181807525921) |
| `CVE-2026-145672` | LiteLLM | File access / upload | [Source](https://github.com/markmini1234/CVE-2026-145672-poc/blob/194537b92d36419f08ade08a2eb300908022db42/cve_2026_145672_detect.py#L68-L89) · [X](https://x.com/dahaozi130/status/2129951114909085946) |
| `CVE-2026-146888` | MiCollab | Code / command injection | [Source](https://github.com/dinosn/CVE-2026-146888/blob/7afeee1527bc6433b8331e3d7812aaf199e5b507/README.md#L10-L37) · [X](https://x.com/Dinosn/status/2134608579273658698) |
| `CVE-2026-154269` | Drupal core | Object authorization | [Source](https://github.com/dinosn/CVE-2026-154269/blob/356b7b8db6ff7360b22f0e1e2279a5f244b2e40c/poc.py#L241-L260) · [X](https://x.com/Dinosn/status/2133458652224688435) |
| `CVE-2026-155101` | MongoDB Ops Manager | Authentication / authorization | [Source](https://github.com/Dannners/CVE-2026-155101_POC/blob/ef1a9e08a9f64dc2821904eb2f6d75e95d6e5ab9/cve_2026_155101.py#L175-L186) · [X](https://x.com/__Danners__/status/2135877511359734087) |
| `CVE-2026-155121` | MiCollab | Code / command injection | [Source](https://github.com/dinosn/CVE-2026-155121/blob/1c37785c525e04c94b584f21ee5615cccc6293b0/poc.py#L75-L78) · [X](https://x.com/Dinosn/status/2134996134330515582) |
| `CVE-2026-156569` | Webmin | Authentication / authorization | [Source](https://github.com/Nxploited/CVE-2026-156569/blob/dd74851183863ffa3499dc5ad79db890341b8184/README.md#L35-L100) · [X](https://x.com/Nxploited/status/2136325094494396808) |
| `CVE-2026-157914` | Lucee | Authentication / authorization | [Source](https://github.com/dinosn/CVE-2026-157914/blob/2875da8cb68157d833538f78407701fd428befbd/poc.py#L154-L161) · [X](https://x.com/Dinosn/status/2135661905683366074) |
| `CVE-2026-160086` | authentik | Authentication / authorization | [Source](https://github.com/Dannners/CVE-2026-160086_POC/blob/bc5e9aeac691ae2017331bd79e183db887cd236c/poc.py#L49-L65) · [X](https://x.com/__Danners__/status/2137062634793148897) |
| `case:xml-external-entity` | Java DocumentBuilder | XXE | [Source](https://github.com/GoSecure/xxe-workshop/blob/b3d817242a0d63f8f934612d492d34ad0000dab2/23_encoding_xxe/solution/01_atom_feed.xml#L1-L15) |
| `case:yaml-unrestricted-types` | SnakeYAML | Unsafe deserialization | [Source](https://github.com/artsploit/yaml-payload/blob/f4d8cfacc9cae51cb048793dd5a57b0267fbfe1e/README.md#L1-L7) |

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

For the real browser/transport integration path, first install the documented optional Obscura dependencies on Apple Silicon macOS and ensure port **8888 is unused**, then run:

```sh
BURP_RUNTIME_LOOPBACK_TEST=1 python3 -m unittest discover -s tests -p test_loopback_integration.py -v
```

This opt-in suite starts an owned loopback origin and a temporary recording proxy at `127.0.0.1:8888`. The proxy forwards only to that exact test origin and rejects other destinations. An existing listener is left untouched and causes the test to fail. Servers are stopped after testing. No assessment target is contacted.

Checks cover dynamic anchor discovery, exact-rule review and resumption to depth 3, resource execution, cached replay, blocked external/action links, unsubmitted forms, JS/history-linked baseline/control/probe checks, observed-value chains, refutation, expired-session stopping and proxy-failure handling. These are scripted functional cases; they do not establish autonomous model reasoning quality or general false-positive rates. Set `BURP_RUNTIME_AUDIT_DIR` to a private directory to retain fixture request traces.

See [SECURITY.md](SECURITY.md) for evidence handling and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream components.
