---
applyTo: 'src/**/collector/**/*.py'
---
This folder is the network boundary and the main attack surface of the tool.
- Reuse `validate_url`, `_build_client` and `_request_headers_only`; do not create another HTTP client path.
- Every request, including redirects and extra probes (HTTP variant, extra routes), must be validated and IP-pinned.
- Keep `follow_redirects=False`, `trust_env=False`, no cookie replay, no body reads, bounded redirects.
- Enforce any request budget or delay inside this layer, not in the CLI.
- Add negative tests (blocked targets, redirect to metadata address, hostname mismatch) for every change.
