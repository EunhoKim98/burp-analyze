# Traffic, injection, and authorization

Read `../SKILL.md`, `../ADVISORY.md`, and `REASONING.md` first.

Establish baselines, controls, and ownership relationships. Derive SQLi, XSS, and authorization hypotheses from observed conditions. HTTP 200 or response size alone cannot confirm a finding.

Store requests, hypotheses, and results in the same runtime project. Do not use separate curl commands, independent proxies, unexplained fixed-payload cycling, or automatic hypothesis rejection on 401/403.
