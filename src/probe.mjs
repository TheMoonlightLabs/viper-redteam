/**
 * Live black-box HTTP & Cloudflare Worker stress-tester.
 * Probes for malformed JSON 500s, missing body-size bounds, CORS issues,
 * missing security headers, path traversal, and method confusion.
 */

const DEFAULT_TIMEOUT_MS = 8000;

async function timedFetch(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = Date.now();
  try {
    const res = await fetch(url, { ...options, signal: controller.signal, redirect: "manual" });
    const text = await res.text();
    return {
      ok: true,
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      bodySnippet: text.slice(0, 300),
      bodyLength: text.length,
      latencyMs: Date.now() - start,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      latencyMs: Date.now() - start,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function probeEndpoint(baseUrl, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const oversizeBytes = opts.oversizeBytes ?? 256 * 1024;
  const postPath = opts.postPath ?? "/";
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const postUrl = postPath.startsWith("http")
    ? postPath
    : `${normalizedBase}${postPath.startsWith("/") ? postPath : `/${postPath}`}`;

  const findings = [];
  const probes = {};

  // 1. Baseline GET + security headers + CORS
  const baseline = await timedFetch(normalizedBase, { method: "GET" }, timeoutMs);
  probes.baselineGet = baseline;
  if (!baseline.ok) {
    findings.push({
      ruleId: "probe-unreachable",
      severity: "critical",
      title: "Target endpoint unreachable",
      detail: baseline.error,
      remediation: "Verify deployment health and DNS/TLS configuration.",
    });
    return { target: normalizedBase, probes, findingsCount: findings.length, findings };
  }

  const h = baseline.headers;
  if (!h["x-content-type-options"]) {
    findings.push({
      ruleId: "missing-nosniff",
      severity: "low",
      title: "Missing X-Content-Type-Options: nosniff header",
      detail: `GET ${normalizedBase} -> ${baseline.status}`,
      remediation: "Set X-Content-Type-Options: nosniff on all HTTP responses.",
    });
  }
  if (h["access-control-allow-origin"] === "*" && h["access-control-allow-credentials"] === "true") {
    findings.push({
      ruleId: "live-cors-wildcard-creds",
      severity: "high",
      title: "Live CORS wildcard with credentials enabled",
      detail: "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
      remediation: "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
    });
  }

  // 2. Malformed JSON probe
  const badJson = await timedFetch(
    postUrl,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"unterminated": [1, 2,',
    },
    timeoutMs,
  );
  probes.malformedJson = badJson;
  if (badJson.ok && badJson.status >= 500) {
    findings.push({
      ruleId: "malformed-json-500",
      severity: "high",
      title: "Unhandled 5xx on malformed JSON body",
      detail: `POST ${postUrl} returned HTTP ${badJson.status}: ${badJson.bodySnippet}`,
      remediation: "Wrap JSON parsing in try/catch and return HTTP 400 with a structured error.",
    });
  }

  // 3. Oversized payload probe
  const bigBody = JSON.stringify({ pad: "A".repeat(oversizeBytes) });
  const oversize = await timedFetch(
    postUrl,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: bigBody,
    },
    timeoutMs,
  );
  probes.oversizedPayload = oversize;
  if (oversize.ok && (oversize.status >= 500 || oversize.status === 200)) {
    findings.push({
      ruleId: "oversized-body-unbounded",
      severity: oversize.status >= 500 ? "high" : "medium",
      title: `Oversized payload (${Math.round(bigBody.length / 1024)}KB) returned HTTP ${oversize.status}`,
      detail: `Expected 413/400/405 rejection; got ${oversize.status}`,
      remediation: "Enforce a strict request body byte limit and return HTTP 413 Payload Too Large.",
    });
  }

  // 4. Path traversal probe
  const traversal = await timedFetch(`${normalizedBase}/%2e%2e/%2e%2e/etc/passwd`, { method: "GET" }, timeoutMs);
  probes.pathTraversal = traversal;
  if (traversal.ok && (traversal.status >= 500 || /root:.*:0:0:/i.test(traversal.bodySnippet))) {
    findings.push({
      ruleId: "path-traversal-anomaly",
      severity: /root:.*:0:0:/i.test(traversal.bodySnippet) ? "critical" : "medium",
      title: "Path traversal probe triggered 5xx or file leak",
      detail: `GET /%2e%2e/%2e%2e/etc/passwd -> HTTP ${traversal.status}`,
      remediation: "Normalize and validate request paths; reject traversal sequences with 400/404.",
    });
  }

  // 5. Method confusion probe (TRACE)
  const trace = await timedFetch(normalizedBase, { method: "TRACE" }, timeoutMs);
  probes.traceMethod = trace;
  if (trace.ok && trace.status === 200) {
    findings.push({
      ruleId: "http-trace-enabled",
      severity: "medium",
      title: "HTTP TRACE method returned 200 OK",
      detail: `TRACE ${normalizedBase} -> 200`,
      remediation: "Reject unsupported HTTP methods with 405 Method Not Allowed.",
    });
  }

  return {
    target: normalizedBase,
    probes,
    findingsCount: findings.length,
    findings,
  };
}
