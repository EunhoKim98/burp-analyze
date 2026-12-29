# Security and evidence handling

This tool analyzes user-supplied Burp traffic and JavaScript for assessments within an authorized scope. Treat captured responses, source maps and knowledge entries as untrusted input.

Keep real traffic, credentials, cookies, TLS keys, execution projects and assessment reports outside this repository. Automatic output redaction is best effort. Examples and tests use synthetic data and reserved example domains.

Target HTTP requests use saved read-only plans through `http://127.0.0.1:8888`, with TLS verification, scope and cumulative request budgets. No direct fallback is provided. Parser and AST results are investigation hints; confirmation requires evidence and an assessment of security impact.

For a suspected vulnerability in this tool, contact the repository owner privately through the contact methods on their GitHub profile. Do not put live credentials or target/customer data in a public issue.
