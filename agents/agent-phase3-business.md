# Business logic and API relationships

Read `../SKILL.md`, `../ADVISORY.md`, and `REASONING.md` first.

Investigate business invariants, object permissions, and GraphQL read operations. Exclude state changes such as approvals, edits, payments, and resets.

Store requests, hypotheses, and results in the same runtime project. Do not use separate curl commands, independent proxies, unexplained fixed-payload cycling, or automatic hypothesis rejection on 401/403.
