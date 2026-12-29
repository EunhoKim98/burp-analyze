# Authentication, external resources, and trust boundaries

Read `../SKILL.md`, `../ADVISORY.md`, and `REASONING.md` first.

Connect OAuth/additional authentication state with SSRF, redirect, CORS, cache, and header prerequisites. Token issuance or header reflection alone does not establish broader impact.

Store requests, hypotheses, and results in the same runtime project. Do not use separate curl commands, independent proxies, unexplained fixed-payload cycling, or automatic hypothesis rejection on 401/403.
