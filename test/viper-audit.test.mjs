import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanContent, scanDirectory } from "../src/scanner.mjs";
import { probeEndpoint } from "../src/probe.mjs";
import { formatScanMarkdown, formatProbeMarkdown } from "../src/report.mjs";

test("scanContent detects critical & high static vulnerabilities", () => {
  const sample = `
    const x = eval(userInput);
    execSync(\`ls \${dir}\`);
    el.innerHTML = untrusted;
    const q = \`SELECT * FROM users WHERE id = \${id}\`;
    if (signature === expectedSig) { return true; }
    const headers = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Credentials": "true"
    };
    const body = await request.json();
  `;
  const findings = scanContent("worker.mjs", sample);
  const ids = new Set(findings.map((f) => f.ruleId));
  assert.ok(ids.has("eval-exec"));
  assert.ok(ids.has("cmd-injection"));
  assert.ok(ids.has("xss-sink"));
  assert.ok(ids.has("sql-interpolation"));
  assert.ok(ids.has("timing-unsafe-compare"));
  assert.ok(ids.has("cors-wildcard-creds"));
  assert.ok(ids.has("worker-unbounded-body"));
});

test("scanContent ignores clean code and comment lines", () => {
  const clean = `
    // eval(userInput) is bad
    # os.system("rm -rf /")
    const re = /foo/g;
    while ((m = re.exec(text)) !== null) {}
    const MAX_BODY = 65536;
    export async function handle(request) {
      const len = Number(request.headers.get("content-length") || 0);
      if (len > MAX_BODY) return new Response("Too Large", { status: 413 });
      const data = await request.json();
      return Response.json({ ok: true, count: Object.keys(data).length });
    }
  `;
  const findings = scanContent("clean.mjs", clean);
  assert.equal(findings.length, 0);
});

test("scanDirectory walks temp repo and formats markdown", () => {
  const dir = mkdtempSync(join(tmpdir(), "viper-audit-test-"));
  try {
    writeFileSync(join(dir, "app.js"), "document.write(location.hash);\n");
    const report = scanDirectory(dir);
    assert.equal(report.filesScanned, 1);
    assert.equal(report.findingsCount, 1);
    assert.equal(report.summary.high, 1);
    const md = formatScanMarkdown(report);
    assert.match(md, /xss-sink/);
    assert.match(md, /app\.js:1/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("probeEndpoint catches malformed JSON 500, oversized 200, and missing nosniff", async () => {
  const server = http.createServer((req, res) => {
    if (req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        try {
          JSON.parse(body);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ received: body.length }));
        } catch {
          res.writeHead(500, { "content-type": "text/plain" });
          res.end("Internal Server Error: SyntaxError");
        }
      });
      return;
    }
    res.writeHead(405);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const report = await probeEndpoint(`http://127.0.0.1:${port}`, { oversizeBytes: 64 * 1024 });
    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(ids.has("missing-nosniff"));
    assert.ok(ids.has("malformed-json-500"));
    assert.ok(ids.has("oversized-body-unbounded"));
    const md = formatProbeMarkdown(report);
    assert.match(md, /malformed-json-500/);
  } finally {
    server.close();
  }
});
