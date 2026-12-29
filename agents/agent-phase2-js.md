# JavaScript, bundle, and rendered discovery investigation

Read `../SKILL.md`, `../ADVISORY.md`, and `REASONING.md` first. Run the static stage by default after importing a capture. Use rendering/crawling when it adds relevant evidence and prerequisites hold.

## Build the static index

1. Call `bundle_analyze`. Without target requests, it indexes captured JS/ESM, HTML inline scripts, map JSON, inline data maps, and `sourcesContent`. It provides wrapper/module hints, imports/requires, API calls, HTML/code sinks, and local definition references.
2. Retain the analysis ID. Resume through `work_read(kind=bundle_analysis)` or `project_status`. Refresh after importing new evidence. Record order is not capture time.
3. Page asset/module/dependency/asset_reference/map results through the final `next_offset`. Identify missing modules/chunks/maps. `vendor_path_hint` supports prioritization, not a safety assessment. Preserve same-URL body and credential variants.
4. Read generated code and embedded originals using `bundle_read`. Offsets use Unicode code points; AST/map columns use UTF-16. `original_location` is a mapping-segment hint, not exact token proof. Continue reading generated code if no map exists.

## Investigate candidates, not just files

Start from an HTTP hypothesis's endpoint, parameter, or response field and locate relevant modules. Use the broad index to discover missed relationships. For each candidate, record initial HTTP/JS evidence, history variants, new links, counterexamples/missing prerequisites, and assessment changes.

If code reveals another path, correlate it with actual HTTP history and consider a new hypothesis. File inventories and sink counts do not complete an investigation.

## Connect code and HTTP evidence

- Compare endpoint URLs/methods and `matched_traffic_evidence_ids` with original requests. Separate literals, relative-path guesses, and observed requests. A frontend route is not a server API. Review computed URLs, environment base URLs, and chunk tables in the original source.
- Treat sink `argument_reads`/`via`/`definition` as local references for review. Verify the actual function/call path from source through transformation/encoding to sink. Consider `.text()`/`.val()`, escaping, and textarea contexts as counterexamples. Do not count sinks as vulnerabilities.
- Check whether values from one API satisfy another API's actual prerequisites, with matching account, role, ownership, and business state. Save `observed`/`inferred` relationships with `observation_record`.
- Hypothesis `evidence_ids` use the source record's **original HTTP evidence IDs**. Add source ID/offset details to observations.
- An endpoint seen only in a bundle does not establish existence, authorization, or a read-only effect. script_src/import/sourceMappingURL references are not request permission. Keep missing resources unresolved unless appropriate evidence, rules, and saved plans authorize a read. Do not fetch target files through separate fetch/curl/npm commands.
- Review secret-like strings privately with masking; do not assume they are real secrets or demonstrate authority. Do not use discovered credentials at arbitrary services.

## How Obscura is connected

`browser_render` and `browser_crawl` start checksum-pinned Obscura 0.3.0 under the macOS outbound-network sandbox. A Node collector uses playwright-core over CDP. HTTP requests are fulfilled or aborted by a Python saved-plan broker; actual reads use the fixed proxy and normal engine checks. Cached saved responses can be reused.

The collector returns bounded HTML, body text, rendered anchors, form destinations, request/failure records, and truncation flags. Page JS may run in the sandbox. Caller-supplied JS, clicks, and form submission are not exposed. Static AST parsing remains a separate Acorn/Babel path. Obscura observations do not establish Chromium/victim-context exploit behavior.

Inspect `dialog_events_verified` and `page_error_events_verified`. A fixed local self-test determines whether these event channels were observed; an unsupported channel cannot provide negative execution evidence. Only bounded message fingerprints are returned.

For a missing same-origin JavaScript dependency, review the stored successful HTML and its exact `script_src`, then add a reasoned exact GET rule. A plan with `resource_parent_run_id` and `changes.url` can derive that resource from the verified document evidence and matching captured credential context. Arbitrary references, external hosts, header/body/auth changes and non-script paths are rejected. This does not expand resource or project budgets.

## Crawl up to depth 3

1. Select a valid captured GET seed and one credential context. Create its normal saved plan and necessary reviewed resource plans. A GET method alone does not prove read-only behavior.
2. Call `browser_crawl` with the seed plan first, `max_depth=3`, and bounded pages/time. The seed is depth 0. Assets consume request budgets without increasing navigation depth.
3. Review the returned pages, pending `discoveries`, unplanned requests, and form destinations. Only planned same-origin/in-scope GET navigation is followed. Loops and fragments are deduplicated; distinct queries remain distinct.
4. For a pending anchor, read `work_read(kind=discovery, object_id=...)`. Use the parent evidence and rendered context to assess read-only behavior. Keep state-changing, out-of-scope, unknown-effect, and form-driven paths blocked or unresolved.
5. Within the existing authorization, add an exact read rule with a concrete reason. Attach the discovery's `parent_evidence_id` to a hypothesis, then use `plan_create` with `discovery_id`. The runtime can privately resolve the exact destination; do not alter body, headers, authentication, or origin.
6. A derived GET plan records its rendered parent and original credential provenance and is labeled as derived navigation rather than a captured request. It stays in the parent hypothesis budget group. Do not rename hypotheses to reset budgets.
7. Re-run with the seed and additional reviewed plans to expand the frontier toward depth 3. Cached responses may be reused under currently permitted rules. Refresh any unexecuted plans invalidated by configuration changes.
8. Stop on expiration, invalid documents, redirects, execution errors, or page/time/request limits. Feed discoveries back into JS/history investigation. Report pending depth/frontier and blocked paths rather than claiming full crawl coverage.

Continue the authorized review/plan/crawl loop when `frontier_pending` contains a justified read-only next step. Inspect `resources_pending` separately; a blocked external or unknown-effect request is not permission to execute it. End only with an exhausted planned frontier or explicit stopping/unresolved reasons. Distinguish `new_run_ids` from `reused_run_ids`; replayed content does not prove a current session.

Default limits: depth 3, 10 pages, 60 seconds. Maximum supported values: depth 3, 20 pages, 120 seconds. Rendered anchors are the navigation source; forms, clicks, and JS-only routes without links are not automatically explored.

## Gaps and reporting

Read complete relevant files in pages rather than stopping at 2,000 lines or 200 records. Default static limits are 16 MiB per source, 128 MiB total, 2,000 sources, and 100,000 items. Record exclusions, timeouts, and parse errors. Re-run within supported limits or document the gap; preserve original BLOBs.

Acorn parses JS; Babel ESTree handles JSX/TypeScript and supported additional syntax. CSS/SCSS originals are preserved as non-JS. Unsupported syntax, indexed maps, unsupported compression, and runtime-generated chunks need additional review. A strict parse failure or missing map is not a clean result.

Do not import/eval/execute captured code during static analysis or open source-map paths as local files. State which app/library sources were reviewed, generated/original locations, missing chunks, and paths blocked by encoding, authentication, effect, or crawl constraints.
