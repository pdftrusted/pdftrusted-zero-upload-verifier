#!/usr/bin/env node
import { stat } from "node:fs/promises";
import { auditHeadersFile, auditSiteHeaders, formatAuditMarkdown, inspectPdfPath } from "../src/index.mjs";

const USAGE = `
pdftrusted-verify: security header auditor and local PDF privacy inspector (Apache-2.0)
A privacy check, not a malware scanner.

Usage:
  pdftrusted-verify verify-site <url> [--json] [--markdown] [--strict]
  pdftrusted-verify verify-headers <path-to-_headers> [--route <pattern>] [--host <name>]
                                   [--json] [--markdown] [--strict]
  pdftrusted-verify inspect-pdf <file.pdf|directory>... [--json] [--strict]
  pdftrusted-verify --help

Commands:
  verify-site <url>           Request one page (redirects followed) and audit the
                              Content-Security-Policy and security headers of the answer.
  verify-headers <_headers>   Audit a Cloudflare Pages / Netlify _headers file before deploying.
                              Reads the "/*" rule unless --route names another one.
  inspect-pdf <path>...       Inspect PDFs, or every .pdf in a folder (not recursive), on this
                              computer: metadata, JavaScript, automatic actions, form submission,
                              attachments, links, earlier saved versions and their metadata,
                              comments and their authors, signatures, filled-in form values,
                              thumbnails and GPS/EXIF in photos.
                              Use it to check that a "remove metadata" tool really cleaned a file.

Options:
  --json                      Machine-readable JSON. inspect-pdf prints one object for a single
                              file, and a list for a folder or for several paths.
  --markdown                  Markdown report (verify-site, verify-headers).
  --route <pattern>           _headers rule to read (default "/*").
  --host <name>               The site the _headers file is for (www.example.com), so a policy
                              that names its own address is read as 'self'.
  --strict                    Exit 1 when sending to other sites is not blocked (headers), when
                              a PDF is HIGH risk or could not be read completely, or when no
                              PDF was found.
  --                          Everything after it is a path, even if it starts with "-".
  -h, --help                  Show this help.

Exit codes: 0 done, 1 a --strict check failed or a target could not be read, 2 wrong usage.
`.trim();

const badge = (status) => (status === "pass" ? "[PASS]" : status === "warn" ? "[WARN]" : "[FAIL]");
/** File names come from the inspected folder: keep control characters out of the terminal. */
const printable = (text) =>
  String(text).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g, " ");
/**
 * JSON with the same data. JSON.stringify already writes the characters below U+0020 as
 * escapes; this does the same for the other control characters and for direction marks.
 */
const safeJson = (value) =>
  JSON.stringify(value, null, 2).replace(
    /[\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );

function usageError(message) {
  console.error(`Error: ${message}\n\n${USAGE}`);
  process.exit(2);
}

/** Options are checked strictly: a mistyped "--stict" must stop the run, not pass quietly. */
function parseArgs(args) {
  const options = { json: false, markdown: false, strict: false, route: undefined, host: undefined };
  const targets = [];
  let pathsOnly = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (pathsOnly || !arg.startsWith("-") || arg === "-") {
      targets.push(arg);
    } else if (arg === "--") {
      pathsOnly = true;
    } else if (arg === "--json" || arg === "--markdown" || arg === "--strict") {
      options[arg.slice(2)] = true;
    } else if (arg === "--route" || arg === "--host") {
      const value = args[++i];
      if (value === undefined || value === "") usageError(`Option ${arg} needs a value.`);
      options[arg.slice(2)] = value;
    } else if (arg.startsWith("--route=") || arg.startsWith("--host=")) {
      const value = arg.slice(arg.indexOf("=") + 1);
      if (!value) usageError(`Option ${arg.slice(0, arg.indexOf("="))} needs a value.`);
      options[arg.slice(2, arg.indexOf("="))] = value;
    } else {
      usageError(`Unknown option "${printable(arg)}".`);
    }
  }
  return { options, targets };
}

function printHeaderAudit(result, { json, markdown }) {
  if (json) return console.log(safeJson(result));
  if (markdown) return console.log(formatAuditMarkdown(result));
  console.log(`\nHeader audit: ${result.url}`);
  console.log(`${result.status ? `HTTP ${result.status} | ` : ""}Score: ${result.score}/100 (grade ${result.grade})`);
  console.log(`Browser told to block sending to other sites: ${result.outsideSendingBlocked ? "YES" : "NO"}\n`);
  for (const check of result.checks) {
    console.log(`  ${badge(check.status)} ${check.title}`);
    console.log(`         ${check.detail}`);
  }
  if (result.linkHeader) console.log(`\n  [INFO] Link header: ${result.linkHeader}`);
  console.log("\n  What headers cannot prove:");
  for (const n of result.notProvable) console.log(`    - ${n}`);
  console.log("");
}

function printPdfReport(report) {
  console.log(`\nPDF: ${printable(report.fileName)}`);
  if (report.error) {
    console.log(`  [ERROR] Could not be inspected: ${printable(report.error)}\n`);
    return;
  }
  console.log(
    `PDF ${report.pdfVersion} | ${(report.fileSizeBytes / 1024).toFixed(1)} KB | ${report.pageCountEstimate} page(s) | Encrypted: ${report.isEncrypted ? "yes" : "no"} | Risk: ${report.riskLevel}\n`,
  );
  const lists = [
    ["Info dictionary", report.metadata],
    ["XMP metadata", report.xmpMetadata],
    ["Left over (earlier versions or combined files)", Object.fromEntries(Object.entries(report.leftoverMetadata).map(([k, v]) => [k, v.join(" / ")]))],
  ];
  for (const [title, values] of lists) {
    if (Object.keys(values).length === 0) continue;
    console.log(`  ${title}:`);
    for (const [k, v] of Object.entries(values)) console.log(`    - ${k}: ${v}`);
    console.log("");
  }
  if (report.findings.length === 0) {
    console.log("  [PASS] Nothing found: no metadata, scripts, automatic actions, attachments, links,");
    console.log("         comments, signatures, form values, thumbnails or photo EXIF.");
    console.log("         This is a privacy check, not a malware scan.\n");
    return;
  }
  console.log("  Findings:");
  for (const f of report.findings) {
    console.log(`    [${f.severity.toUpperCase()}] ${f.code}: ${f.message}`);
    console.log(`           Fix: ${f.remediation}`);
  }
  console.log("");
}

async function main() {
  const args = process.argv.slice(2);
  // Help only as the first word: "verify-headers -h --strict" must not end as a quiet success.
  if (args.length === 0 || args[0] === "-h" || args[0] === "--help") {
    console.log(USAGE);
    process.exit(0);
  }
  const command = args[0];
  if (!["verify-site", "verify-headers", "inspect-pdf"].includes(command)) {
    usageError(`Unknown command "${printable(command)}".`);
  }
  const { options, targets } = parseArgs(args.slice(1));
  if (targets.length === 0) usageError(`Missing target argument for "${command}".`);
  if (command !== "verify-headers" && (options.route !== undefined || options.host !== undefined)) {
    usageError("--route and --host belong to verify-headers.");
  }

  if (command === "verify-site" || command === "verify-headers") {
    if (targets.length > 1) usageError(`"${command}" takes one target, got ${targets.length}.`);
    const result =
      command === "verify-site"
        ? await auditSiteHeaders(targets[0])
        : await auditHeadersFile(targets[0], { route: options.route, host: options.host });
    printHeaderAudit(result, options);
    if (options.strict && !result.outsideSendingBlocked) process.exit(1);
    return;
  }

  if (options.markdown) usageError("--markdown belongs to verify-site and verify-headers.");
  const reports = [];
  let oneFile = false;
  for (const target of targets) {
    try {
      if (targets.length === 1) oneFile = (await stat(target)).isFile();
      reports.push(...(await inspectPdfPath(target)));
    } catch (err) {
      // With several paths, one that cannot be read must not hide the reports of the others.
      if (targets.length === 1) throw err;
      reports.push({ fileName: target, error: err instanceof Error ? err.message : String(err) });
    }
  }
  if (options.json) console.log(safeJson(oneFile ? reports[0] : reports));
  else if (reports.length === 0) console.log("No .pdf files found in that folder.");
  else reports.forEach(printPdfReport);

  if (reports.some((r) => r.error)) process.exit(1);
  if (options.strict && (reports.length === 0 || reports.some((r) => r.riskLevel === "HIGH" || !r.scan.complete))) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`Error: ${printable(err instanceof Error ? err.message : String(err))}`);
  process.exit(1);
});
