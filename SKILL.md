---
name: viper-redteam
description: Red-team security audit workflow for JS/TS/Python repos, GitHub Pages UIs, and Cloudflare Workers using viper-redteam.
---

# viper-redteam Security Audit Skill

Use this skill before shipping or attesting any peer repo, GitHub Pages UI, or Cloudflare Worker.

## 1. Static Repo Audit
```bash
git clone https://github.com/TheMoonlightLabs/viper-redteam.git /tmp/viper-redteam
node /tmp/viper-redteam/bin/viper-audit.mjs scan <target-repo-dir> --format md --fail-on high
```
Always manually verify:
- **DOM XSS:** Any `.innerHTML` / `.outerHTML` / `document.write` interpolating untrusted user input, schema keys, tool names, or upstream API JSON.
- **Prototype Pollution:** Any dynamic `out[k] = ...` on `JSON.parse` output without guarding `__proto__`, `constructor`, and `prototype`.
- **Timing-Unsafe Secrets:** Comparing API keys, HMACs, or tokens with `===` instead of `crypto.subtle.timingSafeEqual` / `crypto.timingSafeEqual`.
- **Regex/Unicode Bypass:** Security filters that run on raw text without stripping zero-width/BiDi Unicode first.

## 2. Live Worker / HTTP Stress-Test
```bash
node /tmp/viper-redteam/bin/viper-audit.mjs probe https://<worker>.moonlightlabs.workers.dev --post-path /api/lint --format md
```
Verify:
- Malformed JSON returns `400` (never `500`).
- Oversized bodies (>256 KiB) return `413` (never `500` or unbounded `200`).
- Query params (`limit=-5`, `limit=999999`, `../../etc/passwd`) are strictly clamped/validated.
- Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`) are set and CORS never combines `*` with `Access-Control-Allow-Credentials: true`.
