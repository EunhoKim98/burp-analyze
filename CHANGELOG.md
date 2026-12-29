# Changelog

## 2.6.0 — 2026-12-29

- Add 100 source-reviewed investigation cases discovered through public X posts, with distinct repository revisions and checked post provenance.
- Expand the default SQLite corpus to 110 analyzed cases, 221 selected references and 191 pinned source documents. Preserve existing private edits when importing the new snapshot.
- Refresh the analysis search index per snapshot revision, including cases that already existed as private metadata-only records.
- Record source-specific mechanisms, prerequisites, proof requirements, refutations and technical matching rules for automatic Burp and JavaScript reference retrieval.
- Consolidate all cases, immutable source paths, hashes and X discovery provenance in `knowledge/bootstrap.sql`. List the complete corpus with source links in the main README. Keep original source bodies private; exclude remediation, popularity metrics and repository promotions from case analysis.
- No PoC execution or target requests were performed for this collection. Target validation retains the fixed `127.0.0.1:8888` proxy.

## [2.5.0](https://github.com/EunhoKim98/burp-analyze/releases/tag/v2.5.0) — 2026-12-29

- Store source-analyzed vulnerability mechanisms, prerequisites, proof requirements, refutations and immutable source locations in project-local SQLite.
- Automatically attach relevant knowledge to HTTP evidence search/read, candidate triage and JavaScript bundle analysis/search/read.
- Bundle 10 analyzed cases (8 CVEs and 2 reusable cases), 21 selected references and 18 pinned source documents.
- Add bounded source-text collection, paged source reads and agent-authored analysis with commit, digest and line-span checks. Collected code is never executed.
- Hide metadata-only candidates from default retrieval and retire unchanged legacy bulk references while preserving private edits and reviewed sources.
- Exclude remediation, upgrade advice, popularity metrics and repeated generic text from investigation knowledge.

Validation: 94 local tests passed; the runtime CI passed. Target networking retains the fixed `http://127.0.0.1:8888` proxy. Private captures, credentials, source caches and assessment results are excluded from the repository and release source archives.
