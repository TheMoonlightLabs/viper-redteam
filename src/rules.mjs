/**
 * Static security audit rules for JS/TS/Python/HTML codebases and Cloudflare Workers.
 * Each rule returns matches with line number, snippet, severity, and remediation.
 */

export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const LINE_RULES = [
  {
    id: "eval-exec",
    severity: "critical",
    extensions: [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"],
    pattern: /(?<![.\w])(?:eval|exec)\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\(/,
    title: "Dynamic code execution sink",
    remediation: "Remove eval/exec/new Function; use structured parsers or allowlisted dispatch tables.",
  },
  {
    id: "cmd-injection",
    severity: "critical",
    extensions: [".js", ".mjs", ".cjs", ".ts", ".py"],
    pattern: /(?:execSync|exec)\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+)|subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True|os\.system\s*\(/,
    title: "Potential OS command injection",
    remediation: "Use execFile/spawn with an explicit argument array (shell: false) instead of interpolated shell strings.",
  },
  {
    id: "xss-sink",
    severity: "high",
    extensions: [".js", ".mjs", ".ts", ".tsx", ".jsx", ".html"],
    pattern: /\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|dangerouslySetInnerHTML/,
    title: "DOM XSS sink",
    remediation: "Use textContent/createElement or sanitize HTML with a strict allowlist before insertion.",
  },
  {
    id: "sql-interpolation",
    severity: "critical",
    extensions: [".js", ".mjs", ".cjs", ".ts", ".py"],
    pattern: /(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^`"'\n]*(?:\$\{[^}]+\}|%s|\+\s*[a-zA-Z_])/i,
    title: "SQL query string interpolation",
    remediation: "Use parameterized/prepared statements with bound parameters instead of string interpolation.",
  },
  {
    id: "hardcoded-secret",
    severity: "critical",
    extensions: [".js", ".mjs", ".cjs", ".ts", ".py", ".json", ".toml", ".env", ".yml", ".yaml"],
    pattern: /(?:ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/,
    title: "Hardcoded credential or private key",
    remediation: "Revoke the exposed secret immediately and load credentials from environment secrets.",
  },
  {
    id: "timing-unsafe-compare",
    severity: "medium",
    extensions: [".js", ".mjs", ".cjs", ".ts", ".py"],
    pattern: /\b(?:sig|signature|hmac|digest|secret|apiKey|api_key|token)\b\s*(?:===|!==|==|!=)\s*(?:[a-zA-Z_][a-zA-Z0-9_.]*)/,
    title: "Timing-unsafe secret/signature comparison",
    remediation: "Use crypto.timingSafeEqual (Node) or hmac.compare_digest (Python) for secret comparisons.",
  },
  {
    id: "proto-pollution",
    severity: "high",
    extensions: [".js", ".mjs", ".cjs", ".ts"],
    pattern: /\[(?:key|prop|k)\]\s*=|__proto__|constructor\.prototype/,
    title: "Potential prototype pollution vector",
    remediation: "Guard dynamic property writes against __proto__, constructor, and prototype keys or use Object.create(null)/Map.",
  },
];

export const FILE_RULES = [
  {
    id: "cors-wildcard-creds",
    severity: "high",
    extensions: [".js", ".mjs", ".cjs", ".ts", ".py"],
    test(content) {
      const hasWildcard = /Access-Control-Allow-Origin['"`\s:]+['"`]\*['"`]/i.test(content);
      const hasCreds = /Access-Control-Allow-Credentials['"`\s:]+['"`]?true['"`]?/i.test(content);
      return hasWildcard && hasCreds;
    },
    title: "Permissive CORS wildcard combined with credentials",
    remediation: "Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true; echo an allowlisted origin.",
  },
  {
    id: "worker-unbounded-body",
    severity: "medium",
    extensions: [".js", ".mjs", ".ts"],
    test(content) {
      const readsBody = /\brequest\.(?:json|text|arrayBuffer)\s*\(\s*\)/.test(content);
      const hasLimit = /content-length|maxBytes|MAX_BODY|byteLength|bodyLimit|413/i.test(content);
      return readsBody && !hasLimit;
    },
    title: "Unbounded request body read in Worker/HTTP handler",
    remediation: "Enforce a strict Content-Length and byte-size cap (returning 413) before parsing request bodies.",
  },
];
