# Knowledge catalog

The runtime queries normalized SQLite tables inside each private project. The public `bootstrap.sql` is a reviewable data snapshot, imported once per bootstrap revision; it is not a second runtime JSON store. Private evidence and case imports are never shared between projects.

## Collection sources and trust

- Official records: CVE Services JSON, including CNA and ADP references. See [CVEProject](https://github.com/CVEProject/cvelistV5) and [CVE terms](https://www.cve.org/Legal/TermsOfUse).
- Public repository candidates: [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub). An index entry can be a demonstration, scanner, negative test, unrelated repository or malicious content.
- This snapshot was collected on 2026-12-29 UTC. Retrieval dates, source URLs and SHA-256 hashes are retained per reference. The official records can change afterward.
- Product/version data and URL metadata were collected; original descriptive prose and PoC source code are excluded from the public snapshot. No PoC was executed. Repository licenses remain unknown unless separately reviewed.
- CVE-level `metadata_reviewed` records project-authored conditions and product/category review. Every collected link remains `unreviewed`; this is not a verified exploit corpus.
- The selection is a small web/API-oriented starting corpus, not complete or continuously updated coverage. Missing references and negative results do not imply safety.

## Bundled coverage

There are 40 CVE records, 18 reasoning patterns, 1,247 reference records and 620 CVE-linked PoC candidates after per-CVE URL deduplication. A shared repository can appear under multiple CVEs. The table below shows the repository-index selection only; official references tagged as exploits may add further candidates. Selection uses canonical URL order with a cap of 25 repositories per CVE, without a credibility score.

| CVE | Family | Indexed repositories selected / observed |
| --- | --- | --- |
| CVE-2014-3529 | xxe | 0 / 0 |
| CVE-2017-5638 | rce | 25 / 89 (truncated) |
| CVE-2017-7525 | deserialization | 5 / 5 |
| CVE-2018-11776 | rce | 18 / 18 |
| CVE-2019-0227 | ssrf | 2 / 2 |
| CVE-2020-11022 | xss | 4 / 4 |
| CVE-2020-11023 | xss | 6 / 6 |
| CVE-2021-21346 | deserialization | 0 / 0 |
| CVE-2021-26084 | rce | 25 / 35 (truncated) |
| CVE-2021-26855 | ssrf | 25 / 52 (truncated) |
| CVE-2021-41182 | xss | 1 / 1 |
| CVE-2021-41183 | xss | 0 / 0 |
| CVE-2021-41773 | file-access | 25 / 187 (truncated) |
| CVE-2021-42013 | file-access | 25 / 40 (truncated) |
| CVE-2021-44228 | rce | 25 / 482 (truncated) |
| CVE-2022-1388 | auth | 25 / 66 (truncated) |
| CVE-2022-1471 | deserialization | 7 / 7 |
| CVE-2022-22965 | rce | 25 / 104 (truncated) |
| CVE-2022-26134 | rce | 25 / 72 (truncated) |
| CVE-2022-40684 | auth | 25 / 31 (truncated) |
| CVE-2023-22515 | auth | 25 / 32 (truncated) |
| CVE-2023-22527 | rce | 23 / 23 |
| CVE-2023-27350 | auth | 14 / 14 |
| CVE-2023-34362 | sqli | 22 / 22 |
| CVE-2023-46604 | deserialization | 25 / 47 (truncated) |
| CVE-2023-46747 | auth | 8 / 8 |
| CVE-2023-50164 | file-access | 16 / 16 |
| CVE-2024-10914 | rce | 13 / 13 |
| CVE-2024-22243 | ssrf | 3 / 3 |
| CVE-2024-24919 | file-access | 25 / 57 (truncated) |
| CVE-2024-27198 | auth | 20 / 20 |
| CVE-2024-27199 | file-access | 0 / 0 |
| CVE-2024-27956 | sqli | 15 / 15 |
| CVE-2024-34351 | ssrf | 4 / 4 |
| CVE-2024-4040 | ssti | 19 / 19 |
| CVE-2024-43788 | xss | 1 / 1 |
| CVE-2024-4577 | rce | 25 / 75 (truncated) |
| CVE-2024-4956 | file-access | 17 / 17 |
| CVE-2024-53677 | file-access | 19 / 19 |
| CVE-2025-29927 | auth | 25 / 141 (truncated) |

## Using and extending the catalog

1. Search by an observed product/feature and family with `knowledge_search`; follow `next_offset`. Search is offline and uses literal FTS terms joined with OR; product/family filters narrow the candidates. It does not compare semantic versions or assert reachability.
2. Read conditions, original source links and affected branch data with `knowledge_read`. Follow `reference_next_offset`; rejected references are hidden unless explicitly requested.
3. Use explicit `knowledge_sync` with CVE IDs to collect or refresh public metadata. It can collect up to 1,000 indexed URLs per CVE, reports index truncation and preserves existing reviews/editorial conditions. Use `offline:true` only when the provider JSON is already cached locally. The bundled snapshot contains provenance but not the raw cache.
4. Record an assessment via `knowledge_reference_review(reference_id,status,note)`. `metadata_reviewed` means metadata was assessed, `content_reviewed` means the caller reviewed relevant content, and `rejected` excludes an unsuitable reference from normal views. None means the exploit was executed or a target is vulnerable.
5. Import project-authored cases through `knowledge_import` with ID, family, title, prerequisites, proof, refutations, sources, license/terms and an honest review state. Old generic knowledge objects migrate automatically.
6. Compare product, branch, configuration and reachable input against Burp/JS/history evidence before creating a hypothesis. Keep the original target scope, read rules, budgets and fixed proxy.

The collector fetches only fixed-provider JSON metadata. It has no arbitrary PoC URL fetch, code download or execution interface. Target validation remains at `http://127.0.0.1:8888`; public metadata downloads use a separate credential-free client.

## Maintaining the public snapshot

Review changes as data: project-authored applicability/proof/refutation conditions, factual product and version data, URL metadata and provenance only. Do not export a live project database, raw provider descriptions, imported private cases, target observations or PoC source. Change the bootstrap revision when publishing a new SQL snapshot. `INSERT OR IGNORE` adds missing records while preserving existing project-local edits and reference reviews; use `knowledge_sync` to refresh existing CVE metadata explicitly.
