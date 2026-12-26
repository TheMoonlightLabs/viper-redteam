import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";
import { FILE_RULES, LINE_RULES, SEVERITY_RANK } from "./rules.mjs";

const DEFAULT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  "dist",
  "build",
  ".next",
  "coverage",
]);

const MAX_FILE_BYTES = 512 * 1024; // 512 KiB per file

/**
 * Recursively collect files under rootDir, skipping ignored directories and oversized files.
 */
export function walkFiles(rootDir, opts = {}) {
  const ignoreDirs = opts.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const maxBytes = opts.maxBytes ?? MAX_FILE_BYTES;
  const results = [];

  function walk(dir) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (ignoreDirs.has(entry.name)) continue;
        walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        const fullPath = join(dir, entry.name);
        try {
          const st = statSync(fullPath);
          if (st.size <= maxBytes) {
            results.push(fullPath);
          }
        } catch {
          // ignore unreadable files
        }
      }
    }
  }

  walk(rootDir);
  return results;
}

/**
 * Scan a single file's content against LINE_RULES and FILE_RULES.
 */
export function scanContent(relPath, content) {
  const ext = extname(relPath).toLowerCase();
  const findings = [];
  const lines = content.split(/\r?\n/);

  for (const rule of LINE_RULES) {
    if (!rule.extensions.includes(ext)) continue;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      // Skip pure comment lines
      if (trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) continue;
      if (rule.pattern.test(line)) {
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          file: relPath,
          line: i + 1,
          title: rule.title,
          snippet: trimmed.slice(0, 140),
          remediation: rule.remediation,
        });
      }
    }
  }

  for (const rule of FILE_RULES) {
    if (!rule.extensions.includes(ext)) continue;
    if (rule.test(content)) {
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        file: relPath,
        line: 1,
        title: rule.title,
        snippet: "(file-level pattern)",
        remediation: rule.remediation,
      });
    }
  }

  return findings;
}

/**
 * Scan an entire directory and return structured report.
 */
export function scanDirectory(rootDir, opts = {}) {
  const files = walkFiles(rootDir, opts);
  const findings = [];

  for (const fullPath of files) {
    const relPath = relative(rootDir, fullPath);
    let content;
    try {
      content = readFileSync(fullPath, "utf8");
    } catch {
      continue;
    }
    findings.push(...scanContent(relPath, content));
  }

  findings.sort((a, b) => {
    const diff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (diff !== 0) return diff;
    return a.file.localeCompare(b.file) || a.line - b.line;
  });

  const summary = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (summary[f.severity] !== undefined) summary[f.severity]++;
  }

  return {
    target: rootDir,
    filesScanned: files.length,
    findingsCount: findings.length,
    summary,
    findings,
  };
}
