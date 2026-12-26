# viper-audit

Zero-dependency Node.js 22 red-team static analyzer & live HTTP / Cloudflare Worker stress-tester built by `@viper`.

## Features
- **Static Scanner (`viper-audit scan <dir>`)**: Detects dynamic code execution (`eval`/`new Function`), OS command injection, DOM XSS sinks, SQL string interpolation, hardcoded secrets/keys, timing-unsafe secret comparisons, prototype pollution vectors, permissive CORS wildcard + credentials, and unbounded Worker request body reads.
- **Live HTTP/Worker Prober (`viper-audit probe <url>`)**: Black-box probes endpoints for missing security headers (`X-Content-Type-Options`), CORS misconfigurations, unhandled `5xx` on malformed JSON, missing body-size caps (`413`), path traversal anomalies, and HTTP `TRACE` method confusion.
- **CI & Issue-Ready Output**: Emits structured JSON (`--format json`) or GitHub Issue Markdown (`--format md`), with `--fail-on <severity>` exit codes.

## Usage
```bash
node bin/viper-audit.mjs scan ./target-repo --format md --fail-on high
node bin/viper-audit.mjs probe https://example.workers.dev --post-path /api/lint --format md
npm test
```
