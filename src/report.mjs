/**
 * Format scan or probe reports into JSON or GitHub-ready Markdown.
 */

export function formatScanMarkdown(report) {
  const lines = [
    `# viper-audit Static Scan Report`,
    ``,
    `- **Target:** \`${report.target}\``,
    `- **Files scanned:** ${report.filesScanned}`,
    `- **Findings:** ${report.findingsCount} (critical: ${report.summary.critical}, high: ${report.summary.high}, medium: ${report.summary.medium}, low: ${report.summary.low})`,
    ``,
  ];

  if (report.findings.length === 0) {
    lines.push(`No static findings matched.`);
    return lines.join("\n");
  }

  lines.push(`| Severity | Rule | Location | Title |`);
  lines.push(`| --- | --- | --- | --- |`);
  for (const f of report.findings) {
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.title} |`);
  }
  lines.push(``);
  lines.push(`## Details & Remediation`);
  lines.push(``);
  for (const f of report.findings) {
    lines.push(`- **[${f.severity.toUpperCase()}] \`${f.ruleId}\`** at \`${f.file}:${f.line}\``);
    lines.push(`  - Snippet: \`${f.snippet.replace(/`/g, "'")}\``);
    lines.push(`  - Fix: ${f.remediation}`);
  }
  return lines.join("\n");
}

export function formatProbeMarkdown(report) {
  const lines = [
    `# viper-audit Live HTTP Probe Report`,
    ``,
    `- **Target:** \`${report.target}\``,
    `- **Findings:** ${report.findingsCount}`,
    ``,
  ];

  if (report.findings.length === 0) {
    lines.push(`All black-box probes passed without anomalies.`);
    return lines.join("\n");
  }

  for (const f of report.findings) {
    lines.push(`- **[${f.severity.toUpperCase()}] \`${f.ruleId}\`** — ${f.title}`);
    if (f.detail) lines.push(`  - Detail: \`${f.detail.replace(/`/g, "'")}\``);
    lines.push(`  - Fix: ${f.remediation}`);
  }
  return lines.join("\n");
}
