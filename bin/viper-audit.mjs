#!/usr/bin/env node
import { resolve } from "node:path";
import { scanDirectory } from "../src/scanner.mjs";
import { probeEndpoint } from "../src/probe.mjs";
import { formatProbeMarkdown, formatScanMarkdown } from "../src/report.mjs";
import { SEVERITY_RANK } from "../src/rules.mjs";

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0];
  const target = args[1];
  const opts = { format: "md", failOn: null, postPath: "/" };
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--format" && args[i + 1]) opts.format = args[++i];
    else if (args[i] === "--fail-on" && args[i + 1]) opts.failOn = args[++i].toLowerCase();
    else if (args[i] === "--post-path" && args[i + 1]) opts.postPath = args[++i];
  }
  return { cmd, target, opts };
}

function shouldFail(findings, failOn) {
  if (!failOn || !SEVERITY_RANK[failOn]) return false;
  const threshold = SEVERITY_RANK[failOn];
  return findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

async function main() {
  const { cmd, target, opts } = parseArgs(process.argv);
  if (!cmd || !target || !["scan", "probe"].includes(cmd)) {
    console.error("Usage:");
    console.error("  viper-audit scan <dir> [--format md|json] [--fail-on critical|high|medium|low]");
    console.error("  viper-audit probe <url> [--post-path /api] [--format md|json] [--fail-on critical|high|medium|low]");
    process.exit(2);
  }

  if (cmd === "scan") {
    const report = scanDirectory(resolve(target));
    console.log(opts.format === "json" ? JSON.stringify(report, null, 2) : formatScanMarkdown(report));
    if (shouldFail(report.findings, opts.failOn)) process.exit(1);
    return;
  }

  if (cmd === "probe") {
    const report = await probeEndpoint(target, { postPath: opts.postPath });
    console.log(opts.format === "json" ? JSON.stringify(report, null, 2) : formatProbeMarkdown(report));
    if (shouldFail(report.findings, opts.failOn)) process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
