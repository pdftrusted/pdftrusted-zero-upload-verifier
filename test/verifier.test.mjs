import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import {
  auditHeadersFile,
  auditSiteHeaders,
  decodeNameEscapes,
  evaluateHeaders,
  formatAuditMarkdown,
  inspectPdfBuffer,
  inspectPdfPath,
  parseCsp,
  parseCspList,
  parseHeadersFile,
  readHeadersFile,
  readJpegExif,
} from "../src/index.mjs";

const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
// Written by code so that this file holds plain ASCII only.
const NUL = String.fromCharCode(0);
const VT = String.fromCharCode(0x0b);
const ESC = String.fromCharCode(0x1b);
const CSI = String.fromCharCode(0x9b);
const NBSP = String.fromCharCode(0xa0);
const RTL_OVERRIDE = String.fromCharCode(0x202e);
/** True when text holds a control character or a text-direction mark. */
const hasUnsafe = (text) =>
  [...text].some((ch) => {
    const c = ch.codePointAt(0);
    return c < 0x20 || (c >= 0x7f && c <= 0x9f) || (c >= 0x200b && c <= 0x200f) || (c >= 0x2028 && c <= 0x202e) || c === 0xfeff;
  });
/** Run `use(dir)` with a temporary folder that is removed afterwards. */
async function withTempDir(use) {
  const dir = mkdtempSync(join(tmpdir(), "verifier-test-"));
  try {
    return await use(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Build a small PDF from object bodies; `objects` maps number -> body (without "obj"/"endobj"). */
function pdf(objects, { trailer = "/Root 1 0 R", tail = "" } = {}) {
  let out = "%PDF-1.7\n";
  for (const [num, body] of Object.entries(objects)) out += `${num} 0 obj\n${body}\nendobj\n`;
  return Buffer.from(`${out}trailer\n<< ${trailer} >>\n%%EOF\n${tail}`, "latin1");
}

/** A PDF whose catalog and action live inside a compressed object stream. */
function pdfWithObjectStream(hiddenObjects, { typed = true, keyword = "stream\n", beforeKeyword = "\n", dictStart = "" } = {}) {
  const bodies = Object.entries(hiddenObjects);
  let header = "";
  let data = "";
  for (const [num, body] of bodies) {
    header += `${num} ${data.length} `;
    data += `${body}\n`;
  }
  const first = header.length;
  const raw = Buffer.from(header + data, "latin1");
  const packed = deflateSync(raw);
  const head = Buffer.from(
    `%PDF-1.7\n9 0 obj\n<< ${dictStart}${typed ? "/Type /ObjStm " : ""}/N ${bodies.length} /First ${first} /Filter /FlateDecode /Length ${packed.length} >>${beforeKeyword}${keyword}`,
    "latin1",
  );
  const tail = Buffer.from(
    "\nendstream\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    "latin1",
  );
  return Buffer.concat([head, packed, tail]);
}

// ---------------- headers ----------------

test("parseCsp keeps the first occurrence of a directive", () => {
  const csp = parseCsp("default-src 'self'; connect-src 'self' blob:; connect-src https://x.example");
  assert.deepEqual(csp["default-src"], ["'self'"]);
  assert.deepEqual(csp["connect-src"], ["'self'", "blob:"]);
});

test("parseCspList splits several policies joined by commas", () => {
  const list = parseCspList("connect-src 'self', img-src 'self'");
  assert.equal(list.length, 2);
  assert.deepEqual(list[1]["img-src"], ["'self'"]);
});

test("a strict _headers rule scores 100 and blocks sending to other sites", async () => {
  const result = await auditHeadersFile(fixture("_headers"));
  assert.equal(result.outsideSendingBlocked, true);
  assert.equal(result.score, 100);
  assert.equal(result.grade, "A+");
  assert.ok(result.checks.every((c) => c.status === "pass"));
});

test("auditHeadersFile reads another rule with route, and fails on a missing one", async () => {
  const assets = await auditHeadersFile(fixture("_headers"), { route: "/assets/*" });
  assert.equal(assets.outsideSendingBlocked, false);
  await assert.rejects(() => auditHeadersFile(fixture("_headers"), { route: "/nope" }), /No "\/nope" rule/);
});

test("connect-src to another site fails", () => {
  const r = evaluateHeaders({
    "content-security-policy": "default-src 'self'; connect-src 'self' https://api.example; form-action 'self'",
  });
  assert.equal(r.outsideSendingBlocked, false);
  assert.equal(r.checks.find((c) => c.id === "connect-src-local").status, "fail");
});

test("missing form-action fails: it has no fallback to default-src", () => {
  const r = evaluateHeaders({ "content-security-policy": "default-src 'self'" });
  assert.equal(r.checks.find((c) => c.id === "connect-src-local").status, "pass");
  assert.equal(r.checks.find((c) => c.id === "form-action-local").status, "fail");
  assert.equal(r.outsideSendingBlocked, false);
});

const check = (r, id) => r.checks.find((c) => c.id === id);
const csp = (value) => evaluateHeaders({ "content-security-policy": value });

test("an image load from another site is a failure: its address can carry data out", () => {
  const r = csp("default-src 'self'; img-src 'self' https://pixel.example; form-action 'self'");
  assert.equal(check(r, "other-loads-local").status, "fail");
  assert.match(check(r, "other-loads-local").detail, /img-src \(https:\/\/pixel\.example\)/);
  assert.equal(r.outsideSendingBlocked, false);
});

test("a local connect-src does not make an open default-src safe", () => {
  const r = csp("default-src *; connect-src 'self'; form-action 'self'");
  assert.equal(check(r, "connect-src-local").status, "pass");
  assert.equal(check(r, "other-loads-local").status, "fail");
  assert.equal(check(r, "script-src-own").status, "fail");
  assert.equal(r.outsideSendingBlocked, false);
});

test("frames, script-src-elem and 'strict-dynamic' that reach other sites fail", () => {
  const frame = csp("default-src 'self'; frame-src https://evil.example; form-action 'self'");
  assert.match(check(frame, "other-loads-local").detail, /frame-src \(https:\/\/evil\.example\)/);
  assert.equal(frame.outsideSendingBlocked, false);

  const elem = csp("default-src 'self'; script-src 'self'; script-src-elem https://cdn.example; form-action 'self'");
  assert.match(check(elem, "script-src-own").detail, /script-src-elem \(https:\/\/cdn\.example\)/);
  assert.equal(elem.outsideSendingBlocked, false);

  const dynamic = csp("default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; form-action 'self'");
  assert.equal(check(dynamic, "script-src-own").status, "fail");
  assert.equal(dynamic.outsideSendingBlocked, false);

  // Nonces, hashes and 'unsafe-inline' name no other site.
  const inline = csp("default-src 'self'; script-src 'self' 'nonce-abc' 'unsafe-inline' 'wasm-unsafe-eval'; form-action 'self'");
  assert.equal(inline.outsideSendingBlocked, true);
});

test("fallback chains are followed: worker-src and frame-src use child-src first", () => {
  const r = csp("default-src 'self'; child-src https://frames.example; form-action 'self'");
  assert.match(check(r, "other-loads-local").detail, /frame-src \(https:\/\/frames\.example\)/);
  assert.match(check(r, "other-loads-local").detail, /worker-src \(https:\/\/frames\.example\)/);
});

test("the audited page's own host written in full counts as this site", () => {
  const value = "default-src 'self'; connect-src 'self' https://www.example.com wss://www.example.com; form-action 'self'";
  const own = evaluateHeaders({ "content-security-policy": value }, { url: "https://www.example.com/tools" });
  assert.equal(own.outsideSendingBlocked, true);
  const other = evaluateHeaders({ "content-security-policy": value }, { url: "https://www.example.org/" });
  assert.equal(other.outsideSendingBlocked, false);
  assert.equal(csp(value).outsideSendingBlocked, false, "without an address the host cannot be compared");
  const sub = evaluateHeaders({ "content-security-policy": "default-src 'self' https://*.example.com; form-action 'self'" }, { url: "https://www.example.com/" });
  assert.equal(sub.outsideSendingBlocked, false, "other subdomains are other servers");
});

test("a _headers rule that removes the policy for some pages fails the file", async () => {
  const dir = mkdtempSync(join(tmpdir(), "verifier-headers-"));
  try {
    const file = join(dir, "_headers");
    const strict = "default-src 'self'; form-action 'self'";
    writeFileSync(file, `/*\n  Content-Security-Policy: ${strict}\n/embed/*\n  ! Content-Security-Policy\n`);
    const removed = await auditHeadersFile(file);
    assert.equal(removed.outsideSendingBlocked, false);
    assert.match(check(removed, "csp-not-removed").detail, /\/embed\/\*/);
    writeFileSync(file, `/*\n  Content-Security-Policy: ${strict}\n/embed/*\n  X-Robots-Tag: noindex\n`);
    assert.equal((await auditHeadersFile(file)).outsideSendingBlocked, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a directive with no sources means 'none'", () => {
  const r = csp("default-src 'self'; connect-src; form-action 'none'");
  assert.deepEqual(r.cspPolicies[0]["connect-src"], ["'none'"]);
  assert.equal(check(r, "connect-src-local").status, "pass");
  assert.equal(r.outsideSendingBlocked, true);
});

test("a report-only policy does not count as enforced", () => {
  const r = evaluateHeaders({ "content-security-policy-report-only": "default-src 'self'; form-action 'self'" });
  assert.equal(r.checks.find((c) => c.id === "csp-present").status, "fail");
  assert.match(r.checks[0].detail, /Report-Only/);
  assert.equal(r.outsideSendingBlocked, false);
});

test("with two policies the stricter connect-src wins", () => {
  const r = evaluateHeaders({
    "content-security-policy": "connect-src *; form-action 'self', connect-src 'self'",
  });
  assert.equal(r.checks.find((c) => c.id === "connect-src-local").status, "pass");
});

test("_headers parsing joins a repeated header", () => {
  const rules = parseHeadersFile("/*\n  Link: <a>\n  Link: <b>\n");
  assert.equal(rules["/*"].link, "<a>, <b>");
});

test("markdown report names what headers cannot prove", () => {
  const md = formatAuditMarkdown(evaluateHeaders({ "content-security-policy": "default-src 'self'; form-action 'self'" }));
  assert.match(md, /\| Status \| Check \| Details \|/);
  assert.match(md, /Browser told to block sending to other sites:\*\* YES/);
  assert.match(md, /What headers cannot prove/);
  assert.match(md, /own address \('self'\)/);
  assert.match(md, /\\<meta http-equiv\\>/, "HTML in our own text is shown, not dropped");
});

test("header values cannot act as Markdown or HTML in a report", () => {
  const md = formatAuditMarkdown(
    evaluateHeaders(
      {
        "content-security-policy": "default-src 'self'; form-action 'self'",
        "permissions-policy": "camera=() <img src=x> | [click](https://evil.example) `code` @someone",
      },
      { url: "https://x.example/`|<b>" },
    ),
  );
  // Values sit in code spans, where HTML, links and @names are plain text; the value cannot
  // close the span (no backtick is left) or split the table cell (the pipe is escaped).
  const line = md.split("\n").find((l) => l.includes("Permissions-Policy:"));
  assert.ok(line.endsWith("| `Permissions-Policy: camera=() <img src=x> \\| [click](https://evil.example) 'code' @someone` |"), line);
  assert.equal(line.split("`").length, 3, "exactly one code span");
  const heading = md.split("\n")[0];
  assert.equal(heading.split("`").length, 3, heading);
});

test("control characters and direction marks in a header value do not reach a report", () => {
  const r = evaluateHeaders(
    {
      "content-security-policy": `default-src 'self'; form-action 'self'; frame-ancestors https://a.example${ESC}[2J`,
      "permissions-policy": `camera=()${ESC}[31mRED\r::error::injected${CSI}0m${RTL_OVERRIDE}desrever`,
      link: `</a>; rel=preload${ESC}[0m`,
    },
    { url: `https://x.example/${ESC}[0m` },
  );
  const shown = [...r.checks.map((c) => c.detail), r.url, r.linkHeader].join(" ");
  assert.ok(!hasUnsafe(shown), JSON.stringify(shown));
  assert.match(shown, /RED ::error::injected 0m desrever/);
  assert.ok(!hasUnsafe(formatAuditMarkdown(r).replace(/\n/g, "")));
});

test("a directive that holds a non-ASCII character is skipped, as browsers skip it", () => {
  // A no-break space makes a browser drop the whole directive, so the next one decides.
  const hidden = csp(`default-src${NBSP}'self'; default-src *; form-action${NBSP}'self'; form-action *`);
  assert.equal(hidden.outsideSendingBlocked, false);
  assert.match(check(hidden, "csp-present").detail, /non-ASCII.*default-src, form-action/);
  const dropped = csp(`default-src 'self'${NBSP}; form-action 'self'${NBSP}`);
  assert.equal(check(dropped, "csp-present").status, "fail", "no directive is left");
  assert.equal(dropped.outsideSendingBlocked, false);
  assert.deepEqual(parseCsp(`connect-src${NBSP}'none'; img-src 'self'`), { "img-src": ["'self'"] });
  // A vertical tab is not CSP white space, so this names no directive a browser knows.
  assert.equal(parseCsp(`connect-src${VT}'self'`)["connect-src"], undefined);
  assert.deepEqual(parseCsp("default-src\t'self'")["default-src"], ["'self'"]);
});

test("without a local default-src the answer is NO: it limits every load type not listed", () => {
  const listed =
    "connect-src 'self'; script-src 'self'; img-src 'self'; media-src 'self'; font-src 'self'; style-src 'self'; " +
    "frame-src 'self'; child-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; form-action 'self'";
  const r = csp(listed);
  assert.equal(check(r, "other-loads-local").status, "fail");
  assert.match(check(r, "other-loads-local").detail, /default-src \(not set/);
  assert.equal(r.outsideSendingBlocked, false);
  assert.equal(csp(`default-src 'none'; ${listed}`).outsideSendingBlocked, true);
});

test("reports sent to another site are a NO", () => {
  const strict = "default-src 'self'; form-action 'self'";
  const reportUri = csp(`${strict}; report-uri https://collector.example/csp`);
  assert.equal(check(reportUri, "reports-stay-local").status, "fail");
  assert.match(check(reportUri, "reports-stay-local").detail, /collector\.example/);
  assert.equal(reportUri.outsideSendingBlocked, false);
  assert.equal(reportUri.score, csp(strict).score, "the check carries no points");

  const endpoints = evaluateHeaders({
    "content-security-policy": `${strict}; report-to main`,
    "reporting-endpoints": 'main="https://collector.example/r"',
  });
  assert.equal(endpoints.outsideSendingBlocked, false);
  const reportTo = evaluateHeaders({
    "content-security-policy": strict,
    "report-to": '{"group":"x","max_age":1,"endpoints":[{"url":"https:\\/\\/collector.example\\/r"}]}',
  });
  assert.equal(reportTo.outsideSendingBlocked, false);
  const reportOnly = evaluateHeaders({
    "content-security-policy": strict,
    "content-security-policy-report-only": "default-src 'none'; report-uri //collector.example/csp",
  });
  assert.equal(reportOnly.outsideSendingBlocked, false);

  // Reports to the site itself stay on the site.
  const own = evaluateHeaders(
    { "content-security-policy": `${strict}; report-uri /csp https://www.example.com/csp`, "reporting-endpoints": 'main="/reports"' },
    { url: "https://www.example.com/" },
  );
  assert.equal(check(own, "reports-stay-local").status, "pass");
  assert.equal(own.outsideSendingBlocked, true);
});

test("framing, device features and referrer: an open value is not a pass", () => {
  const strict = "default-src 'self'; form-action 'self'";
  const status = (headers, id) => check(evaluateHeaders({ "content-security-policy": strict, ...headers }), id).status;
  const framed = (value, extra = {}) => status({ "content-security-policy": `${strict}; frame-ancestors ${value}`, ...extra }, "clickjacking-defense");
  assert.equal(framed("*"), "warn");
  assert.equal(framed("https: http:"), "warn");
  assert.equal(framed("*", { "x-frame-options": "DENY" }), "warn", "frame-ancestors replaces X-Frame-Options");
  assert.equal(framed("'self'"), "pass");
  assert.equal(framed("'none'"), "pass");
  assert.equal(status({ "x-frame-options": "sameorigin" }, "clickjacking-defense"), "pass");
  assert.equal(status({ "x-frame-options": "ALLOWALL" }, "clickjacking-defense"), "warn");

  assert.equal(status({ "permissions-policy": "camera=*, microphone=()" }, "permissions-policy"), "warn");
  assert.equal(status({ "permissions-policy": "camera=(), geolocation=(*)" }, "permissions-policy"), "warn");
  assert.equal(status({ "permissions-policy": "camera=(), microphone=(self)" }, "permissions-policy"), "pass");

  assert.equal(status({ "referrer-policy": "no-referrer, unsafe-url" }, "referrer-policy"), "warn", "the last known value is the one used");
  assert.equal(status({ "referrer-policy": "unsafe-url, strict-origin-when-cross-origin" }, "referrer-policy"), "pass");
  assert.equal(status({ "referrer-policy": "no-referrer, a-future-policy" }, "referrer-policy"), "pass");
  assert.equal(status({ "referrer-policy": "never" }, "referrer-policy"), "warn");
});

test("a _headers file is read the way Cloudflare Pages reads it", async () => {
  const strict = "default-src 'self'; form-action 'self'";
  const parsed = readHeadersFile(
    `# note\n/*\nContent-Security-Policy: ${strict}\n\tX-Test: a:b\nnot a header\n  ! Content-Security-Policy:\n/app/*\n! Content-Security-Policy\n`,
  );
  assert.equal(parsed.rules["/*"]["content-security-policy"], strict, "indentation is not needed");
  assert.equal(parsed.rules["/*"]["x-test"], "a:b");
  assert.deepEqual(parsed.removed["/*"], [], "with a colon it is a broken header line, not a removal");
  assert.deepEqual(parsed.removed["/app/*"], ["content-security-policy"]);
  assert.deepEqual(parsed.ignored.map((x) => x.line), [5, 6]);

  await withTempDir(async (dir) => {
    const file = join(dir, "_headers");
    const audit = async (text, options) => {
      writeFileSync(file, text);
      return auditHeadersFile(file, options);
    };
    assert.equal((await audit(`/*\nContent-Security-Policy: ${strict}\n`)).outsideSendingBlocked, true);

    const removed = await audit(`/*\n  Content-Security-Policy: ${strict}\n/app/*\n! Content-Security-Policy\n`);
    assert.equal(removed.outsideSendingBlocked, false, "a removal that is not indented still removes");

    // The host drops a line over 2,000 characters, and with it the whole policy.
    const long = await audit(`/*\n  Content-Security-Policy: ${strict}; img-src 'self' ${"data: ".repeat(420)}\n  X-Frame-Options: DENY\n`);
    assert.equal(check(long, "csp-present").status, "fail");
    assert.equal(long.outsideSendingBlocked, false);
    assert.match(check(long, "headers-file-lines").detail, /line 2 longer than 2000 characters/);

    const reports = await audit(`/*\n  Content-Security-Policy: ${strict}\n/app/*\n  Reporting-Endpoints: main="https://collector.example/r"\n`);
    assert.equal(check(reports, "reports-stay-local").status, "fail");
    assert.match(check(reports, "reports-stay-local").detail, /\/app\/\*/);
    assert.equal(reports.outsideSendingBlocked, false);

    // A policy that names the site's own address: the tool can compare it once it knows the host.
    const named = `/*\n  Content-Security-Policy: default-src 'self' https://www.example.com; form-action 'self'; report-uri https://www.example.com/csp\n`;
    assert.equal((await audit(named)).outsideSendingBlocked, false);
    assert.equal((await audit(named, { host: "www.example.com" })).outsideSendingBlocked, true);
    assert.equal((await audit(named, { host: "www.example.org" })).outsideSendingBlocked, false);
  });
});

test("verify-site: redirects are followed, and an error page is not an audit of the site", async () => {
  const headers = { "content-security-policy": "default-src 'self'; form-action 'self'" };
  const server = createServer((req, res) => {
    if (req.url === "/moved") return res.writeHead(302, { location: "/ok" }).end();
    res.writeHead(req.url === "/ok" ? 200 : 402, headers).end("x");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const ok = await auditSiteHeaders(`${base}/moved`);
    assert.equal(ok.status, 200);
    assert.equal(ok.url, `${base}/ok`);
    assert.equal(ok.outsideSendingBlocked, true);
    assert.equal(check(ok, "page-answered"), undefined);

    const paused = await auditSiteHeaders(`${base}/paused`);
    assert.equal(paused.status, 402);
    assert.equal(paused.outsideSendingBlocked, false);
    assert.match(check(paused, "page-answered").detail, /HTTP 402/);
    assert.equal(paused.score, ok.score, "the check carries no points");

    await assert.rejects(() => auditSiteHeaders("ftp://example.com/"), /Unsupported protocol/);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

// ---------------- PDFs ----------------

const PAGES = { 2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", 3: "<< /Type /Page /Parent 2 0 R >>" };

test("a clean minimal PDF passes with a complete scan", () => {
  const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES }), { fileName: "clean.pdf" });
  assert.equal(r.pdfVersion, "1.7");
  assert.equal(r.pageCountEstimate, 1);
  assert.equal(r.riskLevel, "LOW");
  assert.equal(r.findings.length, 0);
  assert.equal(r.scan.complete, true);
  assert.deepEqual(r.hiddenData.commentAuthors, []);
  assert.equal(r.hiddenData.filledFormFields + r.hiddenData.imagesWithExif + r.hiddenData.pageThumbnails, 0);
});

test("JavaScript, metadata and incremental saves in plain objects", () => {
  const r = inspectPdfBuffer(
    pdf(
      {
        1: "<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >> >>",
        ...PAGES,
        4: "<< /Author (Jane Doe) /Creator (Writer) >>",
        5: "<< /Type /Annot /A << /S /URI /URI (https://tracker.example/hit) >> >>",
      },
      { trailer: "/Root 1 0 R /Info 4 0 R", tail: "%%EOF\n" },
    ),
  );
  assert.equal(r.riskLevel, "HIGH");
  assert.equal(r.metadata.Author, "Jane Doe");
  assert.equal(r.incrementalRevisions, 2);
  assert.deepEqual(r.externalUris, ["https://tracker.example/hit"]);
  for (const code of ["EMBEDDED_JAVASCRIPT", "OPEN_ACTION", "METADATA_PRESENT", "INCREMENTAL_UPDATES", "EXTERNAL_URIS"]) {
    assert.ok(r.findings.some((f) => f.code === code), code);
  }
});

test("JavaScript hidden in a compressed object stream is found", () => {
  const r = inspectPdfBuffer(
    pdfWithObjectStream({
      1: "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
      4: "<< /S /JavaScript /JS (app.alert\\(1\\)) >>",
    }),
  );
  assert.equal(r.scan.objectStreams, 1);
  assert.equal(r.scan.objectStreamsRead, 1);
  assert.equal(r.scan.complete, true);
  assert.equal(r.riskLevel, "HIGH");
  assert.ok(r.findings.some((f) => f.code === "EMBEDDED_JAVASCRIPT"));
});

test("names written with #-escapes are decoded", () => {
  assert.equal(decodeNameEscapes("/S /J#61vaScript /J#53"), "/S /JavaScript /JS");
  const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /J#61vaScript /J#53 (x) >> >>", ...PAGES }));
  assert.equal(r.riskLevel, "HIGH");
});

test("hex UTF-16 and indirect Info values are read", () => {
  const author = Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from("Jane Doe", "utf16le").swap16()]).toString("hex");
  const r = inspectPdfBuffer(
    pdf(
      { 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 4: `<< /Author <${author}> /Title 5 0 R >>`, 5: "(Secret salary list)" },
      { trailer: "/Root 1 0 R /Info 4 0 R" },
    ),
  );
  assert.equal(r.metadata.Author, "Jane Doe");
  assert.equal(r.metadata.Title, "Secret salary list");
  assert.ok(r.findings.some((f) => f.code === "METADATA_PRESENT"));
  // Control characters in a value never reach the terminal.
  const esc = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 4: "<< /Title (a\\033[31mb\\233c) >>" }, { trailer: "/Root 1 0 R /Info 4 0 R" }));
  assert.equal(esc.metadata.Title, "a [31mb c");
});

test("form submission and automatic actions are flagged", () => {
  const r = inspectPdfBuffer(
    pdf({ 1: "<< /Type /Catalog /Pages 2 0 R /AA << /WC << /S /SubmitForm /F (https://collect.example) >> >> >>", ...PAGES }),
  );
  assert.ok(r.findings.some((f) => f.code === "SUBMIT_FORM"));
  assert.ok(r.findings.some((f) => f.code === "AUTOMATIC_ACTIONS"));
});

test("an encrypted PDF is reported as not fully read, never as clean", () => {
  const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 6: "<< /Filter /Standard /V 4 >>" }, { trailer: "/Root 1 0 R /Encrypt 6 0 R" }));
  assert.equal(r.isEncrypted, true);
  assert.equal(r.scan.complete, false);
  assert.ok(r.findings.some((f) => f.code === "INCOMPLETE_SCAN"));
});

test("an object stream with an unsupported filter makes the scan incomplete", () => {
  const raw = Buffer.from(
    "%PDF-1.7\n9 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /LZWDecode /Length 4 >>\nstream\nabcd\nendstream\nendobj\ntrailer\n<< >>\n%%EOF\n",
    "latin1",
  );
  const r = inspectPdfBuffer(raw);
  assert.equal(r.scan.complete, false);
  assert.ok(r.findings.some((f) => f.code === "INCOMPLETE_SCAN"));
});

test("comment authors, filled form values, thumbnails and app data are found; values are not copied", () => {
  const r = inspectPdfBuffer(
    pdf({
      1: "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R 8 0 R] >> /PieceInfo << /Editor << /Private 9 0 R >> >> >>",
      2: PAGES[2],
      3: "<< /Type /Page /Parent 2 0 R /Thumb 10 0 R /Annots [5 0 R 6 0 R] >>",
      5: "<< /Type /Annot /Subtype /Text /T (Ravi Kumar) /Contents (Please check) >>",
      6: "<< /Type /Annot /Subtype /Widget /FT /Tx /T (pan_number) /V (ABCDE1234F) >>",
      8: "<< /FT /Btn /T (agree) /V /Off >>",
    }),
  );
  assert.deepEqual(r.hiddenData.commentAuthors, ["Ravi Kumar"]);
  assert.equal(r.hiddenData.filledFormFields, 1);
  assert.deepEqual(r.hiddenData.filledFieldNames, ["pan_number"]);
  assert.equal(r.hiddenData.pageThumbnails, 1);
  assert.equal(r.hiddenData.appPrivateData, true);
  for (const code of ["COMMENT_AUTHORS", "FORM_VALUES", "PAGE_THUMBNAILS", "APP_PRIVATE_DATA"]) {
    assert.ok(r.findings.some((f) => f.code === code), code);
  }
  assert.equal(r.riskLevel, "MEDIUM");
  assert.ok(!JSON.stringify(r).includes("ABCDE1234F"), "a form value must never appear in the report");
});

/** A JPEG holding only an EXIF block (camera "Canon X1"), with or without a GPS position. */
function jpegWithExif({ gps }) {
  const t = Buffer.alloc(74);
  t.write("MM", 0, "latin1");
  t.writeUInt16BE(42, 2);
  t.writeUInt32BE(8, 4);
  t.writeUInt16BE(3, 8); // IFD0: Make, Model, GPS pointer
  t.writeUInt16BE(0x010f, 10), t.writeUInt16BE(2, 12), t.writeUInt32BE(6, 14), t.writeUInt32BE(68, 18);
  t.writeUInt16BE(0x0110, 22), t.writeUInt16BE(2, 24), t.writeUInt32BE(3, 26), t.write("X1\0", 30, "latin1");
  t.writeUInt16BE(0x8825, 34), t.writeUInt16BE(4, 36), t.writeUInt32BE(1, 38), t.writeUInt32BE(50, 42);
  t.writeUInt32BE(0, 46);
  t.writeUInt16BE(gps ? 1 : 0, 50); // GPS IFD: one latitude entry, or none
  t.writeUInt16BE(0x0002, 52), t.writeUInt16BE(5, 54), t.writeUInt32BE(3, 56), t.writeUInt32BE(0, 60);
  t.writeUInt32BE(0, 64);
  t.write("Canon\0", 68, "latin1");
  const payload = Buffer.concat([Buffer.from("Exif\0\0", "latin1"), t]);
  const head = Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0, 0]);
  head.writeUInt16BE(payload.length + 2, 4);
  return Buffer.concat([head, payload, Buffer.from([0xff, 0xda, 0, 2, 0xff, 0xd9])]);
}

function pdfWithPhoto(jpeg) {
  return Buffer.concat([
    Buffer.from(
      `%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n${PAGES[2]}\nendobj\n3 0 obj\n${PAGES[3]}\nendobj\n` +
        `7 0 obj\n<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.length} >>\nstream\n`,
      "latin1",
    ),
    jpeg,
    Buffer.from("\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n", "latin1"),
  ]);
}

test("a photo with a GPS position is HIGH; camera-only EXIF is LOW", () => {
  assert.deepEqual(readJpegExif(jpegWithExif({ gps: true })), { gps: true, camera: "Canon X1" });
  const withGps = inspectPdfBuffer(pdfWithPhoto(jpegWithExif({ gps: true })));
  assert.equal(withGps.hiddenData.imagesWithGps, 1);
  assert.equal(withGps.riskLevel, "HIGH");
  assert.equal(withGps.findings[0].code, "IMAGE_GPS_LOCATION");
  const cameraOnly = inspectPdfBuffer(pdfWithPhoto(jpegWithExif({ gps: false })));
  assert.equal(cameraOnly.hiddenData.imagesWithGps, 0);
  assert.equal(cameraOnly.hiddenData.imagesWithExif, 1);
  assert.equal(cameraOnly.riskLevel, "LOW");
  assert.match(cameraOnly.findings.find((f) => f.code === "IMAGE_EXIF").message, /Canon X1/);
  assert.equal(readJpegExif(Buffer.from([0xff, 0xd8, 0xff, 0xda, 0, 2])), null);
});

/** A PDF from raw parts (strings or Buffers), for cases the pdf() helper cannot express. */
const raw = (...parts) => Buffer.concat(parts.map((p) => (typeof p === "string" ? Buffer.from(p, "latin1") : p)));
const BODY =
  "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n";
const TRAILER = "trailer\n<< /Root 1 0 R >>\n%%EOF\n";
const codes = (r) => r.findings.map((f) => f.code);

test("bytes inside a stream and text inside a string are not read as names", () => {
  const noise = Buffer.from("\xff\xd8 /JS (app.alert(1)) /S /JavaScript /Launch /OpenAction << >> /XFA \xff\xd9", "latin1");
  const r = inspectPdfBuffer(
    raw(
      "%PDF-1.7\n",
      BODY,
      `7 0 obj\n<< /Type /XObject /Subtype /Image /Filter /DCTDecode /Length ${noise.length} >>\nstream\n`,
      noise,
      "\nendstream\nendobj\n",
      "8 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (https://example.com/JavaScript/JS /OpenAction << /S /Launch) >> >>\nendobj\n",
      "% a comment that says /JS (x) and /Launch\n",
      TRAILER,
    ),
  );
  assert.deepEqual(codes(r), ["EXTERNAL_URIS"]);
  assert.equal(r.riskLevel, "LOW");
  assert.deepEqual(r.externalUris, ["https://example.com/JavaScript/JS /OpenAction << /S /Launch"]);
  assert.equal(r.scan.complete, true);
});

test("a wrong /Length cannot hide an object", () => {
  const hidden = "abc\nendstream\nendobj\n8 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n9 0 obj\n<< /Length 3 >>\nstream\nabc";
  const r = inspectPdfBuffer(
    raw("%PDF-1.7\n", BODY, `7 0 obj\n<< /Length ${hidden.length} >>\nstream\n`, hidden, "\nendstream\nendobj\n", TRAILER),
  );
  assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"));
  assert.equal(r.riskLevel, "HIGH");
});

test("an object without endobj does not swallow the next one", () => {
  const r = inspectPdfBuffer(raw("%PDF-1.7\n", BODY, "7 0 obj\n<< /A (never closed\n8 0 obj\n<< /S /JavaScript /JS (x) >>\nendobj\n", TRAILER));
  assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"));
});

test("an object stream without /Type is still read", () => {
  const r = inspectPdfBuffer(
    pdfWithObjectStream(
      { 1: "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>", 4: "<< /S /JavaScript /JS (app.alert\\(1\\)) >>" },
      { typed: false },
    ),
  );
  assert.equal(r.scan.objectStreamsRead, 1);
  assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"));
});

test("a /JS key alone names a resource; the /JavaScript name, or a rendition action with /JS, is a script", () => {
  const withObjects = (...objects) => inspectPdfBuffer(raw("%PDF-1.7\n", BODY, ...objects, TRAILER));
  const font = withObjects("7 0 obj\n<< /Font << /JS 8 0 R >> >>\nendobj\n", "8 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
  assert.deepEqual(codes(font), []);
  // Resources may be named /JS, /AA or /EF and need no /Type.
  const resources = (text, extra = {}) =>
    inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", 2: PAGES[2], 3: `<< /Type /Page /Parent 2 0 R /Resources << ${text} >> >>`, ...extra }));
  assert.deepEqual(codes(resources("/ExtGState << /JS 5 0 R >>", { 5: "<< /ca 0.5 /CA 0.5 >>" })), []);
  assert.deepEqual(codes(resources("/ColorSpace << /JS 5 0 R >>", { 5: "[/CalGray << /WhitePoint [0.95 1 1.09] >>]" })), []);
  assert.deepEqual(codes(resources("/Font << /Z 5 0 R /AA 6 0 R >>", { 5: "<< /Type /Font >>", 6: "<< /Type /Font >>" })), []);
  assert.deepEqual(codes(resources("/ExtGState << /AA << /ca 0.5 >> /EF << /ca 0.5 >> >>")), []);

  // The action type may be a reference to a name object.
  const byReference = withObjects("7 0 obj\n<< /S 9 0 R /JS 8 0 R >>\nendobj\n", "8 0 obj\n<< /Length 1 >>\nstream\nx\nendstream\nendobj\n", "9 0 obj\n/JavaScript\nendobj\n");
  assert.ok(codes(byReference).includes("EMBEDDED_JAVASCRIPT"));
  const rendition = withObjects("7 0 obj\n<< /S /Rendition /JS (app.alert\\(1\\)) >>\nendobj\n");
  assert.ok(codes(rendition).includes("EMBEDDED_JAVASCRIPT"));
});

test("white space and comments that PDF readers accept cannot hide a script", () => {
  const SCRIPT = "/S /JavaScript /JS (app.alert\\(1\\))";
  const bodies = {
    "a NUL byte after each name": `<< /S /JavaScript${NUL}/JS${NUL}(app.alert\\(1\\)) >>`,
    "a % inside a hex string": `<< /X <41%42> ${SCRIPT} >>`,
    "a comment that says >>stream": `<< %>>stream\n${SCRIPT} >>`,
    "a comment that says endobj": `<< %endobj\n${SCRIPT} >>`,
    "brackets inside hex strings": "<< /X <41(42> /S /JavaScript /JS <6170702e616c657274283129> /Y <43)44> >>",
  };
  for (const [name, body] of Object.entries(bodies)) {
    const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>", ...PAGES, 4: body }));
    assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"), name);
    assert.equal(r.riskLevel, "HIGH", name);
  }
  const launch = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 5: `<< /Type /Annot /Subtype /Link /A << /S /Launch${NUL}/F (readme.txt) >> >>` }));
  assert.ok(codes(launch).includes("LAUNCH_ACTION"));
  const encrypted = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES }, { trailer: `/Root 1 0 R /Encrypt${NUL}6 0 R` }));
  assert.equal(encrypted.isEncrypted, true);
});

test("an object stream is read whatever follows the word stream; one that is not read is never an all-clear", () => {
  const hidden = { 1: "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>", 4: "<< /S /JavaScript /JS (app.alert\\(1\\)) >>" };
  const variants = {
    "a space after stream": { keyword: "stream \n" },
    "a carriage return and line feed after stream": { keyword: "stream\r\n" },
    "a NUL byte before stream": { beforeKeyword: NUL },
    "a comment that says endobj in its dictionary": { dictStart: "%endobj\n" },
  };
  for (const [name, options] of Object.entries(variants)) {
    const r = inspectPdfBuffer(pdfWithObjectStream(hidden, options));
    assert.equal(r.scan.objectStreamsRead, 1, name);
    assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"), name);
  }
  // Named as an object stream but with no data the tool can unpack: say so.
  const unread = inspectPdfBuffer(raw("%PDF-1.7\n", BODY, "9 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Length 4 >>\nendobj\n", TRAILER));
  assert.equal(unread.scan.objectStreams, 1);
  assert.equal(unread.scan.objectStreamsRead, 0);
  assert.equal(unread.scan.complete, false);
});

test("metadata in the trailer, under escaped names and in UTF-16LE is read", () => {
  const inTrailer = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES }, { trailer: "/Root 1 0 R /Info << /Author (Jane Doe) /Title (Salary list) >>" }));
  assert.deepEqual(inTrailer.metadata, { Author: "Jane Doe", Title: "Salary list" });
  const info = (body) => inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 4: body }, { trailer: "/Root 1 0 R /Info 4 0 R" }));
  const spaced = info("<< /Producer (Writer) /Document#20Owner (Jane Doe) /Client#20Name (Acme Traders) >>");
  assert.equal(spaced.metadata["Document Owner"], "Jane Doe");
  assert.equal(spaced.metadata["Client Name"], "Acme Traders");
  assert.ok(codes(spaced).includes("METADATA_PRESENT"));
  const le = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from("Jane Doe", "utf16le")]).toString("hex");
  assert.equal(info(`<< /Author <${le}> >>`).metadata.Author, "Jane Doe");
  // A direction mark in a value (UTF-8 bytes of U+202E) and an escape code in a name.
  const marked = info("<< /Title (abc\\342\\200\\256def) /A#1bB (x) >>");
  assert.ok(!hasUnsafe(Object.entries(marked.metadata).flat().join(" ")), JSON.stringify(marked.metadata));
});

test("XMP: any field that is not on the technical list is reported, whatever prefix it uses", () => {
  const packet = (inner, ns = "") =>
    `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" ` +
    `xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:pdfx="http://ns.adobe.com/pdfx/1.3/" xmlns:tiff="http://ns.adobe.com/tiff/1.0/" ${ns}>${inner}</rdf:Description></rdf:RDF></x:xmpmeta>`;
  const company = inspectPdfBuffer(pdfWithXmp(packet("<pdfx:Company>Acme Traders</pdfx:Company><pdfx:Manager>Ravi Kumar</pdfx:Manager><tiff:Artist>Jane Doe</tiff:Artist>")));
  assert.deepEqual(company.xmpMetadata, { "pdfx:Company": "Acme Traders", "pdfx:Manager": "Ravi Kumar", "tiff:Artist": "Jane Doe" });
  assert.equal(company.riskLevel, "MEDIUM");
  const otherPrefix = inspectPdfBuffer(pdfWithXmp(packet("<d:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></d:creator>", 'xmlns:d="http://purl.org/dc/elements/1.1/"')));
  assert.deepEqual(otherPrefix.xmpMetadata, { "d:creator": "Jane Doe" });
  const gps = inspectPdfBuffer(pdfWithXmp(packet("", 'xmlns:e="http://ns.adobe.com/exif/1.0/" e:GPSLatitude="26,50.1N" e:GPSLongitude="80,56.2E"')));
  assert.equal(gps.hiddenData.xmpGps, true);
  assert.equal(gps.riskLevel, "HIGH");
});

test("comment text, signatures and attachments reached through a reference are found", () => {
  const withAnnot = (extra) =>
    inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", 2: PAGES[2], 3: "<< /Type /Page /Parent 2 0 R /Annots [5 0 R] >>", ...extra }));
  const note = withAnnot({ 5: "<< /Type /Annot /Subtype /Text /Contents (Cut the salary to 50k) >>" });
  assert.deepEqual(codes(note), ["COMMENTS"]);
  assert.equal(note.hiddenData.comments, 1);
  assert.equal(note.riskLevel, "MEDIUM");
  assert.ok(!JSON.stringify(note).includes("50k"), "the note's text is not copied into the report");

  const projection = withAnnot({ 5: "<< /Type /Annot /Subtype /Projection /T (Ravi Kumar) /Contents (x) >>" });
  assert.deepEqual(projection.hiddenData.commentAuthors, ["Ravi Kumar"]);

  const attachment = withAnnot({
    5: "<< /Type /Annot /Subtype /FileAttachment /FS 6 0 R >>",
    6: "<< /Type /Filespec /F (notes.txt) /EF 7 0 R >>",
    7: "<< /F 8 0 R >>",
    8: "<< /Length 5 >>\nstream\nnotes\nendstream",
  });
  assert.ok(codes(attachment).includes("EMBEDDED_ATTACHMENTS"));

  const signed = inspectPdfBuffer(
    pdf({
      1: "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] /SigFlags 3 >> >>",
      ...PAGES,
      5: "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /V 6 0 R >>",
      6: "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /Name (Jane Doe) /Location (Lucknow) /Reason (I approve) /ByteRange [0 1 2 3] /Contents <00> >>",
    }),
  );
  assert.equal(signed.hiddenData.signatures, 1);
  const finding = signed.findings.find((f) => f.code === "DIGITAL_SIGNATURE");
  assert.equal(finding.severity, "medium");
  assert.match(finding.message, /Jane Doe/);
  assert.match(finding.message, /Lucknow/);
});

test("words that look like PDF syntax inside a title are not read as objects; a whole script action is", () => {
  const info = (title) =>
    inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 4: `<< /Title (${title}) /Producer (Writer) >>` }, { trailer: "/Root 1 0 R /Info 4 0 R" }));
  for (const title of ["How 12 0 obj works", "The endobj keyword", "Section 4 1 obj syntax"]) {
    const r = info(title);
    assert.equal(r.metadata.Title, title);
    assert.equal(r.scan.complete, true, title);
    assert.equal(r.riskLevel, "MEDIUM", title);
    assert.deepEqual(codes(r), ["METADATA_PRESENT"], title);
  }
  // A known limit, on the careful side: a complete script action written out as text is
  // reported, because a cross-reference table can point a reader into the middle of a string.
  const example = info("7 0 obj << /S /JavaScript /JS 8 0 R >> endobj");
  assert.equal(example.metadata.Title, "7 0 obj << /S /JavaScript /JS 8 0 R >> endobj");
  assert.ok(codes(example).includes("EMBEDDED_JAVASCRIPT"));
});

test("/OpenAction is flagged for an action, not for a page to show first", () => {
  const open = (value, extra = "") =>
    inspectPdfBuffer(pdf({ 1: `<< /Type /Catalog /Pages 2 0 R /OpenAction ${value} >>`, ...PAGES, ...extra }));
  assert.deepEqual(codes(open("[3 0 R /Fit]")), []);
  assert.deepEqual(codes(open("7 0 R", { 7: "[3 0 R /XYZ 0 0 0]" })), []);
  assert.deepEqual(codes(open("7 0 R", { 7: "<< /S /GoTo /D [3 0 R /Fit] >>" })), []);
  assert.deepEqual(codes(open("<< /D [3 0 R /Fit] /S /GoTo >>")), []);
  assert.deepEqual(codes(open("7 0 R", { 7: "<< /S /GoToR /F (other.pdf) >>" })), ["OPEN_ACTION"]);
  assert.deepEqual(codes(open("<< /S /Named /N /Print >>")), ["OPEN_ACTION"]);
  assert.deepEqual(codes(open("<< /S /GoTo /D [3 0 R /Fit] /Next << /S /Named /N /Print >> >>")), ["OPEN_ACTION"]);
  assert.deepEqual(codes(open("7 0 R")), ["OPEN_ACTION"], "a missing target is not assumed harmless");
  assert.deepEqual(codes(open("<< /S /Named /N /Print /X /GoTo >>")), ["OPEN_ACTION"], "a stray /GoTo name does not make it harmless");
});

test("an XFA form is reported and the scan is not complete", () => {
  const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R /AcroForm << /XFA [(template) 7 0 R] >> >>", ...PAGES }));
  assert.ok(codes(r).includes("XFA_FORM"));
  assert.equal(r.scan.complete, false);
  assert.match(r.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /XFA/);
});

test("custom Info entries are read; software, dates and file standards stay low", () => {
  const info = (body) =>
    inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 4: body }, { trailer: "/Root 1 0 R /Info 4 0 R" }));
  const custom = info("<< /Company (Acme Traders) /AuthorEmail (jane@example.com) /SourceModified (D:20240101120000) /Producer (Writer) >>");
  assert.equal(custom.metadata.Company, "Acme Traders");
  assert.equal(custom.metadata.AuthorEmail, "jane@example.com");
  assert.match(custom.findings.find((f) => f.code === "METADATA_PRESENT").message, /\(Company, AuthorEmail\)/);
  const software = info("<< /Producer (Writer) /CreationDate (D:20240101120000) /PTEX.Fullbanner (This is pdfTeX) /Trapped /False >>");
  assert.deepEqual(codes(software), ["SOFTWARE_METADATA"]);
  assert.equal(software.riskLevel, "LOW");
});

test("metadata left in an earlier saved version, or kept from a combined source file, is found", () => {
  const r = inspectPdfBuffer(
    raw(
      "%PDF-1.7\n",
      BODY,
      "4 0 obj\n<< /Author (Jane Doe) /Company (Acme Traders) /Producer (Writer) >>\nendobj\n",
      "5 0 obj\n<< /Type /Annot /Subtype /Highlight /T (Ravi Kumar) >>\nendobj\n",
      "trailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n",
      "4 0 obj\n<< /Producer (Cleaner) >>\nendobj\n5 0 obj\n<< /Type /Annot /Subtype /Highlight >>\nendobj\n",
      "trailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n",
    ),
  );
  assert.deepEqual(r.metadata, { Producer: "Cleaner" });
  assert.deepEqual(r.leftoverMetadata, { Author: ["Jane Doe"], Company: ["Acme Traders"] });
  assert.deepEqual(r.hiddenData.commentAuthors, ["Ravi Kumar"]);
  for (const code of ["LEFTOVER_METADATA", "COMMENT_AUTHORS", "SOFTWARE_METADATA", "INCREMENTAL_UPDATES"]) {
    assert.ok(codes(r).includes(code), code);
  }
  assert.equal(r.riskLevel, "MEDIUM");

  // A PDF made by combining files keeps each source file's Info under its structure tree.
  const combined = inspectPdfBuffer(
    pdf(
      {
        1: "<< /Type /Catalog /Pages 2 0 R /StructTreeRoot 6 0 R >>",
        ...PAGES,
        4: "<< /Producer (Combiner) >>",
        6: "<< /Type /StructTreeRoot /K [7 0 R] >>",
        7: "<< /S /Part /P 6 0 R /Info 8 0 R >>",
        8: "<< /Title (Offer letter draft) /Author (mgupta) /Producer (Writer) >>",
      },
      { trailer: "/Root 1 0 R /Info 4 0 R" },
    ),
  );
  assert.deepEqual(combined.metadata, { Producer: "Combiner" });
  assert.deepEqual(combined.leftoverMetadata, { Title: ["Offer letter draft"], Author: ["mgupta"] });
  assert.equal(combined.incrementalRevisions, 1);
});

test("a text string that never ends makes the scan incomplete", () => {
  const r = inspectPdfBuffer(raw("%PDF-1.7\n", BODY, "7 0 obj\n<< /Type /Annot /Subtype /Text /Contents (never closed /T (Ravi Kumar) >>\nendobj\n", TRAILER));
  assert.equal(r.scan.complete, false);
  assert.match(r.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /never ends/);
});

test("/Encrypt written with a #-escape is still seen", () => {
  const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES }, { trailer: "/Root 1 0 R /Encr#79pt 6 0 R" }));
  assert.equal(r.isEncrypted, true);
  assert.equal(r.scan.complete, false);
});

function pdfWithXmp(xml, { compressed = false } = {}) {
  const data = compressed ? deflateSync(Buffer.from(xml, "utf8")) : Buffer.from(xml, "utf8");
  return raw(
    "%PDF-1.7\n",
    BODY,
    `7 0 obj\n<< /Type /Metadata /Subtype /XML ${compressed ? "/Filter /FlateDecode " : ""}/Length ${data.length} >>\nstream\n`,
    data,
    "\nendstream\nendobj\n",
    TRAILER,
  );
}
const xmpPacket = (inner) => `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description ${inner}</rdf:Description></rdf:RDF></x:xmpmeta>`;

test("XMP: only fields that name a person, a place or the content raise the level", () => {
  const standard = inspectPdfBuffer(pdfWithXmp(xmpPacket('pdfaid:part="1" pdfaid:conformance="B" xmp:CreatorTool="Writer" pdf:Producer="Lib">')));
  assert.deepEqual(codes(standard), ["SOFTWARE_METADATA"]);
  assert.equal(standard.riskLevel, "LOW");
  assert.deepEqual(standard.xmpMetadata, {});

  const personal = inspectPdfBuffer(
    pdfWithXmp(
      xmpPacket(
        'pdf:Keywords="salary, 2024"><dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator>' +
          '<dc:title><rdf:Alt><rdf:li xml:lang="x-default">Pay &amp; bonus</rdf:li></rdf:Alt></dc:title><dc:subject/>',
      ),
      { compressed: true },
    ),
  );
  assert.deepEqual(personal.xmpMetadata, { "dc:creator": "Jane Doe", "dc:title": "Pay & bonus", "pdf:Keywords": "salary, 2024" });
  assert.match(personal.findings.find((f) => f.code === "METADATA_PRESENT").message, /XMP: dc:creator, dc:title, pdf:Keywords/);
  assert.equal(personal.riskLevel, "MEDIUM");

  const gps = inspectPdfBuffer(pdfWithXmp(xmpPacket('exif:GPSLatitude="26,50.1N" exif:GPSLongitude="80,56.2E">')));
  assert.equal(gps.hiddenData.xmpGps, true);
  assert.equal(gps.findings[0].code, "XMP_GPS_LOCATION");
  assert.equal(gps.riskLevel, "HIGH");
});

test("a JPEG wrapped in FlateDecode is read; one in a filter this tool cannot undo is reported", () => {
  const photo = (filter, data) =>
    raw(
      "%PDF-1.7\n",
      BODY,
      `7 0 obj\n<< /Type /XObject /Subtype /Image /Filter ${filter} /Length ${data.length} >>\nstream\n`,
      data,
      "\nendstream\nendobj\n",
      TRAILER,
    );
  const wrapped = inspectPdfBuffer(photo("[/FlateDecode /DCTDecode]", deflateSync(jpegWithExif({ gps: true }))));
  assert.equal(wrapped.hiddenData.imagesWithGps, 1);
  const unreadable = inspectPdfBuffer(photo("[/LZWDecode /DCTDecode]", Buffer.from("\x80\x0b\x60\x50\x22\x0c\x0c\x85\x01", "latin1")));
  assert.equal(unreadable.scan.complete, false);
  assert.match(unreadable.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /1 photo/);
});

test("a filter list may name a filter through a reference, as readers allow", () => {
  const photo = (filter, extra) =>
    raw(
      "%PDF-1.7\n",
      BODY,
      extra,
      `7 0 obj\n<< /Type /XObject /Subtype /Image /Filter ${filter} /Length ${jpegWithExif({ gps: true }).length} >>\nstream\n`,
      jpegWithExif({ gps: true }),
      "\nendstream\nendobj\n",
      TRAILER,
    );
  // A reader takes "[6 0 R]" with object 6 holding /DCTDecode as a JPEG.
  const viaRef = inspectPdfBuffer(photo("[6 0 R]", "6 0 obj\n/DCTDecode\nendobj\n"));
  assert.equal(viaRef.hiddenData.imagesWithGps, 1);
  assert.equal(viaRef.scan.complete, true);
  // A reference that does not lead to a name cannot be undone: the photo is reported as not read.
  const unknown = inspectPdfBuffer(photo("[6 0 R]", "6 0 obj\n(DCTDecode)\nendobj\n"));
  assert.equal(unknown.scan.complete, false);
  assert.match(unknown.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /1 photo/);
});

test("object streams that claim millions of objects are left unread quickly, and the scan says so", () => {
  // 1,200,000 objects "1 0 " in one stream: over the limit for the whole file.
  const n = 1_200_000;
  const head = "1 0 ".repeat(n);
  const packed = deflateSync(Buffer.from(head + "<< >>\n", "latin1"));
  const started = Date.now();
  const r = inspectPdfBuffer(
    raw(
      "%PDF-1.7\n",
      BODY,
      `9 0 obj\n<< /Type /ObjStm /N ${n} /First ${head.length} /Filter /FlateDecode /Length ${packed.length} >>\nstream\n`,
      packed,
      "\nendstream\nendobj\n",
      TRAILER,
    ),
  );
  assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`);
  assert.equal(r.scan.complete, false);
  assert.match(r.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /object stream/);
});

test("a child field that takes its type from a parent counts as filled", () => {
  const r = inspectPdfBuffer(
    pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 6: "<< /FT /Tx /T (address) /Kids [7 0 R] >>", 7: "<< /Parent 6 0 R /T (line1) /V (12 Park Road) >>" }),
  );
  assert.equal(r.hiddenData.filledFormFields, 1);
  assert.deepEqual(r.hiddenData.filledFieldNames, ["line1"]);
  assert.ok(!JSON.stringify(r).includes("Park Road"));
});

test("a file with no objects or no end is not an all-clear; a linearized file is not an incremental save", () => {
  const empty = inspectPdfBuffer(Buffer.from("%PDF-1.7\n%%EOF\n", "latin1"));
  assert.equal(empty.scan.complete, false);
  assert.deepEqual(codes(empty), ["INCOMPLETE_SCAN"]);
  const cutShort = inspectPdfBuffer(raw("%PDF-1.7\n", BODY, "7 0 obj\n<< /Length 900 >>\nstream\nabc"));
  assert.equal(cutShort.scan.complete, false);
  assert.match(cutShort.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /no end marker/);
  const linearized = inspectPdfBuffer(
    raw("%PDF-1.7\n9 0 obj\n<< /Linearized 1 /L 500 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n", BODY, TRAILER),
  );
  assert.equal(linearized.incrementalRevisions, 1);
  assert.deepEqual(codes(linearized), []);
});

test("inputs built to be slow still finish quickly", () => {
  const bodies = {
    "strings that never close": "(".repeat(200000),
    "links that never close": "/URI (".repeat(100000),
    "many empty links": "/URI () ".repeat(100000),
    "angle brackets": "< ".repeat(200000),
    "object headers without endobj": "1 0 obj\n".repeat(100000),
    "number runs": "1 ".repeat(300000),
    "one long number": "1".repeat(300000),
    "comments": "% c\r".repeat(100000),
    "dictionary ends": `${">> ".repeat(100000)}stream`,
    "open filter lists": "/Subtype /Image /Filter [".repeat(50000) + ">>\nstream\nx\nendstream",
    "unclosed XMP tags": `/Type /Metadata >>\nstream\n${"<dc:title>".repeat(100000)}\nendstream`,
    "streams with a missing length": "7 0 obj << /Type /Metadata /Length 9 0 R >> stream\n".repeat(20000),
    "info references": "/Info 4 0 R ".repeat(100000),
    "script references": "/JS 8 0 R ".repeat(100000),
    "dictionaries opened after /OpenAction": "/OpenAction << ".repeat(20000),
    "open-action references": "/OpenAction 8 0 R ".repeat(30000),
    "many different info references": Array.from({ length: 20000 }, (_, k) => `/Info ${k + 100} 0 R`).join(" "),
  };
  for (const [name, body] of Object.entries(bodies)) {
    const file = raw("%PDF-1.7\n", BODY, `7 0 obj\n<< ${body}\nendobj\n8 0 obj\n<< /Type /Font >>\nendobj\n`, TRAILER);
    // Best of three, so a busy or sleeping machine does not fail the test; a slow pattern is slow every time.
    let best = Infinity;
    for (let attempt = 0; attempt < 3 && best >= 5000; attempt++) {
      const started = performance.now();
      inspectPdfBuffer(file);
      best = Math.min(best, performance.now() - started);
    }
    assert.ok(best < 5000, `${name}: ${Math.round(best)} ms`);
  }
  // The same pattern packed into a compressed object stream: a file under 1 kB.
  const packed = deflateSync(Buffer.from(`7 0 ${"/OpenAction << ".repeat(20000)}`, "latin1"), { level: 9 });
  const small = raw("%PDF-1.7\n", BODY, `9 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length ${packed.length} >>\nstream\n`, packed, "\nendstream\nendobj\n", TRAILER);
  assert.ok(small.length < 1024, `${small.length} bytes`);
  const started = performance.now();
  inspectPdfBuffer(small);
  assert.ok(performance.now() - started < 5000, "a small packed file");
});

const cli = (args, options = {}) =>
  spawnSync(process.execPath, [fileURLToPath(new URL("../bin/cli.mjs", import.meta.url)), ...args], { encoding: "utf8", ...options });
const CLEAN = () => pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES });

test("a folder named like a PDF is skipped; one unreadable file does not hide the others", () =>
  withTempDir(async (dir) => {
    writeFileSync(join(dir, "a.pdf"), CLEAN());
    writeFileSync(join(dir, "b.pdf"), "this is not a PDF");
    mkdirSync(join(dir, "folder.pdf"));
    const reports = await inspectPdfPath(dir);
    assert.deepEqual(reports.map((r) => r.fileName), ["a.pdf", "b.pdf"]);
    assert.equal(reports[0].riskLevel, "LOW");
    assert.match(reports[1].error, /Invalid PDF file/);
    const run = cli(["inspect-pdf", dir]);
    assert.equal(run.status, 1, "a file that could not be read is an error");
    assert.match(run.stdout, /PDF: a\.pdf[\s\S]*PDF: b\.pdf\n\s+\[ERROR\] Could not be inspected/);
  }));

test("the CLI: help, exit codes and options", () =>
  withTempDir((dir) => {
    const a = join(dir, "a.pdf");
    writeFileSync(a, CLEAN());
    assert.equal(cli(["--help"]).status, 0);
    assert.match(cli(["--help"]).stdout, /Usage:/);
    assert.notEqual(cli(["verify-headers", "-h", "--strict"]).status, 0, "help only as the first word");
    assert.equal(cli(["inspect-pdf", a, "--strict"]).status, 0);
    assert.equal(cli(["verify-headers", fixture("_headers"), "--strict"]).status, 0);
    assert.equal(cli(["verify-headers", fixture("_headers"), "--route", "/assets/*", "--strict"]).status, 1);
    assert.equal(cli(["verify-headers", fixture("_headers"), "--route=/assets/*", "--strict"]).status, 1);
    assert.equal(cli(["verify-headers", fixture("_headers"), "--host", "www.example.com", "--strict"]).status, 0);

    // Wrong usage is exit 2, and never a quiet pass.
    const mistyped = cli(["inspect-pdf", a, "--stict"]);
    assert.equal(mistyped.status, 2);
    assert.match(mistyped.stderr, /Unknown option "--stict"/);
    assert.equal(cli(["nonsense"]).status, 2);
    assert.equal(cli(["inspect-pdf"]).status, 2);
    assert.equal(cli(["verify-headers", fixture("_headers"), "--route"]).status, 2);
    assert.equal(cli(["verify-headers", fixture("_headers"), fixture("_headers")]).status, 2);
    assert.equal(cli(["verify-site", "https://a.example/", "https://b.example/"]).status, 2);
    assert.equal(cli(["inspect-pdf", a, "--markdown"]).status, 2);
    assert.equal(cli(["inspect-pdf", a, "--host", "x"]).status, 2);
  }));

test("the CLI: several paths, JSON shape and empty folders", () =>
  withTempDir((dir) => {
    const a = join(dir, "a.pdf");
    const risky = join(dir, "risky.pdf");
    const empty = join(dir, "empty");
    writeFileSync(a, CLEAN());
    writeFileSync(risky, pdf({ 1: "<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >> >>", ...PAGES }));
    writeFileSync(join(dir, "--x.pdf"), CLEAN());
    mkdirSync(empty);

    const one = cli(["inspect-pdf", a, "--json"]);
    assert.equal(JSON.parse(one.stdout).fileName, "a.pdf", "one file gives one object");
    const folder = cli(["inspect-pdf", dir, "--json"]);
    assert.deepEqual(JSON.parse(folder.stdout).map((r) => r.fileName), ["--x.pdf", "a.pdf", "risky.pdf"]);
    assert.equal(folder.status, 0);
    assert.equal(cli(["inspect-pdf", dir, "--strict"]).status, 1);

    const two = cli(["inspect-pdf", a, risky, "--json"]);
    assert.deepEqual(JSON.parse(two.stdout).map((r) => r.riskLevel), ["LOW", "HIGH"]);
    assert.equal(two.status, 0);
    assert.equal(cli(["inspect-pdf", a, risky, "--strict"]).status, 1);

    const missing = cli(["inspect-pdf", a, join(dir, "missing.pdf"), "--json"]);
    const list = JSON.parse(missing.stdout);
    assert.equal(list[0].fileName, "a.pdf");
    assert.match(list[1].error, /ENOENT|no such file/);
    assert.equal(missing.status, 1, "a path that cannot be read is an error, with or without --strict");
    assert.equal(cli(["inspect-pdf", join(dir, "missing.pdf")]).status, 1);

    assert.equal(cli(["inspect-pdf", empty]).status, 0);
    assert.equal(cli(["inspect-pdf", empty, "--strict"]).status, 1, "nothing inspected is not a pass");
    assert.equal(cli(["inspect-pdf", "--", "--x.pdf"], { cwd: dir }).status, 0, "after -- a name may start with a dash");
    assert.equal(cli(["inspect-pdf", "--x.pdf"], { cwd: dir }).status, 2);

    // A file name cannot recolour the terminal: JSON keeps the real name, written as an escape.
    const odd = `odd${CSI}31m${RTL_OVERRIDE}.pdf`;
    writeFileSync(join(dir, odd), CLEAN());
    const text = cli(["inspect-pdf", join(dir, odd)]).stdout;
    assert.match(text, /PDF: odd 31m \.pdf/);
    const json = cli(["inspect-pdf", join(dir, odd), "--json"]).stdout;
    assert.ok(!hasUnsafe(json.replace(/\n/g, "")));
    assert.equal(JSON.parse(json).fileName, odd);
  }));

test("the README's example PDFs give the findings the README shows", async () => {
  const { buildAgreementPdf, buildHiddenScriptPdf } = await import("../examples/make-examples.mjs");
  const codes = (report) => report.findings.map((f) => f.code);

  const script = inspectPdfBuffer(buildHiddenScriptPdf());
  assert.equal(script.riskLevel, "HIGH");
  assert.equal(script.scan.complete, true);
  assert.equal(script.scan.objectStreamsRead, 1);
  assert.deepEqual(codes(script), ["EMBEDDED_JAVASCRIPT", "OPEN_ACTION", "METADATA_PRESENT"]);
  assert.equal(script.metadata.Author, "Jane Doe");

  const agreement = inspectPdfBuffer(buildAgreementPdf());
  assert.equal(agreement.riskLevel, "HIGH");
  assert.equal(agreement.scan.complete, true);
  assert.deepEqual(codes(agreement), ["IMAGE_GPS_LOCATION", "METADATA_PRESENT", "COMMENT_AUTHORS", "COMMENTS", "FORM_VALUES"]);
  assert.deepEqual(agreement.hiddenData.commentAuthors, ["Sunita Sharma"]);
  assert.deepEqual(agreement.hiddenData.filledFieldNames, ["pan_number"]);
  assert.deepEqual(agreement.hiddenData.cameras, ["Canon EOS 200D"]);
  // The typed-in value and the note text are counted, never copied into a report.
  const printed = JSON.stringify(agreement);
  assert.ok(!printed.includes("ABCDE1234F"));
  assert.ok(!printed.includes("clause 4"));
});

test("non-PDF and empty input are rejected", () => {
  assert.throws(() => inspectPdfBuffer(Buffer.from("not a pdf at all")), /Invalid PDF file/);
  assert.throws(() => inspectPdfBuffer(Buffer.alloc(0)), /empty/);
});

// ---------------- files built to mislead the scan (second review) ----------------

const JS_ACTION = "<< /S /JavaScript /JS (app.alert\\(1\\)) >>";
const PAGES_TEXT = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n";

test("a comment inside an object header, and an endstream spelt out after it, cannot hide a script", () => {
  const r = inspectPdfBuffer(
    raw(
      "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>\nendobj\n",
      PAGES_TEXT,
      "4 0 obj\n<< /S /GoTo /D [3 0 R /Fit] >>\nendobj\n",
      "5 0 obj\n<< /Length 1 >>\nstream\nx\nendstream\nendobj\n",
      `4 0 %note\nobj\n${JS_ACTION}\nendobj\n%endstream\n`,
      TRAILER,
    ),
  );
  assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"));
  assert.ok(codes(r).includes("OPEN_ACTION"));
});

test("a trailer is read wherever it sits: after a stream, before a spelt-out endstream, or inside stream data", () => {
  const info = "4 0 obj\n<< /Author (Jane Doe) /Title (Salary list) >>\nendobj\n";
  const afterStream = inspectPdfBuffer(
    raw("%PDF-1.7\n", BODY, info, "6 0 obj\n<< /Length 1 >>\nstream\nx\nendstream\nendobj\n", "trailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n%endstream\n"),
  );
  assert.equal(afterStream.metadata.Author, "Jane Doe");

  // A cross-reference table and trailer that a reader reaches through "startxref", in the middle of stream data.
  const hidden = "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R /Info 4 0 R >>\nstartxref\n0\n%%EOF\n";
  const inStream = inspectPdfBuffer(
    raw("%PDF-1.7\n", BODY, info, `6 0 obj\n<< /Length ${hidden.length} >>\nstream\n${hidden}\nendstream\nendobj\n`, TRAILER),
  );
  assert.equal(inStream.metadata.Author, "Jane Doe");
  assert.ok(codes(inStream).includes("METADATA_PRESENT"));
});

test("the names /stream and /endobj do not end an object", () => {
  const info = inspectPdfBuffer(
    pdf(
      { 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 5: "<< /Producer (Writer) /X /endobj /Author (Jane Doe) /Company (Acme Payroll) >>" },
      { trailer: "/Root 1 0 R /Info 5 0 R" },
    ),
  );
  assert.equal(info.metadata.Author, "Jane Doe");
  assert.equal(info.metadata.Company, "Acme Payroll");

  const field = inspectPdfBuffer(
    pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 6: "<< /Type /Annot /Subtype /Widget /FT /Tx /X /endobj /T (pan_number) /V (ABCDE1234F) >>" }),
  );
  assert.deepEqual(field.hiddenData.filledFieldNames, ["pan_number"]);

  // Annotations written in place in an array, after a /stream name: each one is read on its own.
  const annots = inspectPdfBuffer(
    pdf({
      1: "<< /Type /Catalog /Pages 2 0 R >>",
      2: PAGES[2],
      3: "<< /Type /Page /Parent 2 0 R /Annots 4 0 R >>",
      4:
        "[ << /Type /Annot /Subtype /Square /Rect [0 0 1 1] >> /stream " +
        `<< /Type /Annot /Subtype /Widget /FT /Tx /T (pan) /V (ABCDE1234F) /AA << /PO ${JS_ACTION} >> >> ` +
        "<< /Type /Annot /Subtype /Text /T (Ravi Kumar) /Contents (note) >> ]",
    }),
  );
  for (const code of ["EMBEDDED_JAVASCRIPT", "AUTOMATIC_ACTIONS", "COMMENT_AUTHORS", "COMMENTS", "FORM_VALUES"]) {
    assert.ok(codes(annots).includes(code), code);
  }
  assert.deepEqual(annots.hiddenData.commentAuthors, ["Ravi Kumar"]);
  assert.deepEqual(annots.hiddenData.filledFieldNames, ["pan"]);
});

/** An object stream whose dictionary entries are written by `dict({ n, first })`. */
function pdfWithObjectStreamDict(hiddenObjects, dict, extra = "") {
  let header = "";
  let data = "";
  for (const [num, body] of Object.entries(hiddenObjects)) {
    header += `${num} ${data.length} `;
    data += `${body}\n`;
  }
  const packed = deflateSync(Buffer.from(header + data, "latin1"));
  const entries = dict({ n: Object.keys(hiddenObjects).length, first: header.length });
  return raw(
    "%PDF-1.7\n",
    extra,
    `9 0 obj\n<< ${entries} /Filter /FlateDecode /Length ${packed.length} >>\nstream\n`,
    packed,
    "\nendstream\nendobj\n",
    PAGES_TEXT,
    TRAILER,
  );
}

test("an object stream is read when /N, /First or /Type is a reference or has a + sign; one that cannot be read is reported", () => {
  const hidden = { 1: "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>", 4: JS_ACTION };
  const cases = {
    "/N by reference": [({ first }) => `/N 7 0 R /First ${first}`, "7 0 obj\n2\nendobj\n"],
    "/Type and /N by reference": [({ first }) => `/Type 8 0 R /N 7 0 R /First ${first}`, "7 0 obj\n2\nendobj\n8 0 obj\n/ObjStm\nendobj\n"],
    "/N with a + sign": [({ first }) => `/N +2 /First +${first}`, ""],
  };
  for (const [name, [dict, extra]] of Object.entries(cases)) {
    const r = inspectPdfBuffer(pdfWithObjectStreamDict(hidden, dict, extra));
    assert.equal(r.scan.objectStreamsRead, 1, name);
    assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"), name);
    assert.equal(r.scan.complete, true, name);
  }
  // /N points to an object that is not in the file: the stream is counted and reported as not read.
  const missing = inspectPdfBuffer(pdfWithObjectStreamDict(hidden, ({ first }) => `/N 70 0 R /First ${first}`));
  assert.equal(missing.scan.complete, false);
  assert.match(missing.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /compressed object stream/);
});

test("XMP is read when /Type is a reference, or when a /Metadata entry points to the stream", () => {
  const xml = xmpPacket(
    'exif:GPSLatitude="26,50.1N" exif:GPSLongitude="80,56.2E"><dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator>',
  );
  const catalog = "<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >>";
  const files = {
    "indirect /Type and /Subtype": pdf({ 1: catalog, ...PAGES, 6: `<< /Type 7 0 R /Subtype 8 0 R /Length ${xml.length} >>\nstream\n${xml}\nendstream`, 7: "/Metadata", 8: "/XML" }),
    "no /Type at all": pdf({ 1: catalog, ...PAGES, 6: `<< /Length ${xml.length} >>\nstream\n${xml}\nendstream` }),
  };
  for (const [name, file] of Object.entries(files)) {
    const r = inspectPdfBuffer(file);
    assert.equal(r.hiddenData.xmpGps, true, name);
    assert.equal(r.xmpMetadata["dc:creator"], "Jane Doe", name);
    assert.equal(r.findings[0].code, "XMP_GPS_LOCATION", name);
  }
});

test("objects that sit inside another object's string are still read for values", () => {
  // A "(" after the page's dictionary runs over the next two objects; a reader reads them through the cross-reference table.
  const open = inspectPdfBuffer(
    raw(
      "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] >> >>\nendobj\n",
      "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
      "3 0 obj\n<< /Type /Page /Parent 2 0 R /Annots [5 0 R 6 0 R] >> (\nendobj\n",
      "5 0 obj\n<< /Type /Annot /Subtype /Text /T (Ravi Kumar) /Contents (Salary of Jane) >>\nendobj\n",
      "6 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Tx /T (pan_number) /V (ABCDE1234F) >>\nendobj\n",
      "% )\n",
      TRAILER,
    ),
  );
  assert.deepEqual(open.hiddenData.commentAuthors, ["Ravi Kumar"]);
  assert.deepEqual(open.hiddenData.filledFieldNames, ["pan_number"]);

  // A whole object written inside a title, with balanced brackets, is read too.
  const inTitle = inspectPdfBuffer(
    pdf(
      {
        1: "<< /Type /Catalog /Pages 2 0 R >>",
        ...PAGES,
        4: "<< /Title (x\n5 0 obj << /Type /Annot /Subtype /Text /T (Ravi Kumar) /Contents (note) >> endobj\n) /Producer (Writer) >>",
      },
      { trailer: "/Root 1 0 R /Info 4 0 R" },
    ),
  );
  assert.deepEqual(inTitle.hiddenData.commentAuthors, ["Ravi Kumar"]);
});

test("EXIF in a JPEG 2000 photo is read; a bare JPEG 2000 codestream has none", () => {
  const tiff = jpegWithExif({ gps: true }).subarray(12, 86);
  const box = (type, data) => {
    const head = Buffer.alloc(8);
    head.writeUInt32BE(8 + data.length, 0);
    head.write(type, 4, "latin1");
    return Buffer.concat([head, data]);
  };
  const jp2 = Buffer.concat([
    Buffer.from("0000000c6a5020200d0a870a", "hex"),
    box("ftyp", Buffer.from("jp2 \0\0\0\0jp2 ", "latin1")),
    box("uuid", Buffer.concat([Buffer.from("4a706754696666457869662d3e4a5032", "hex"), tiff])),
    box("jp2c", Buffer.from([0xff, 0x4f, 0xff, 0x51])),
  ]);
  const image = (data, filter = "/JPXDecode") =>
    raw("%PDF-1.7\n", BODY, `7 0 obj\n<< /Type /XObject /Subtype /Image /Filter ${filter} /Length ${data.length} >>\nstream\n`, data, "\nendstream\nendobj\n", TRAILER);
  const photo = inspectPdfBuffer(image(jp2));
  assert.equal(photo.hiddenData.imagesWithGps, 1);
  assert.equal(photo.findings[0].code, "IMAGE_GPS_LOCATION");
  assert.equal(photo.scan.complete, true);

  const bare = inspectPdfBuffer(image(Buffer.from([0xff, 0x4f, 0xff, 0x51, 0, 0])));
  assert.deepEqual(codes(bare), []);
  assert.equal(bare.scan.complete, true);

  const unreadable = inspectPdfBuffer(image(Buffer.from("\x80\x0b\x60\x50\x22\x0c\x0c\x85\x01", "latin1"), "[/LZWDecode /JPXDecode]"));
  assert.equal(unreadable.scan.complete, false);
});

/** ASCII85 as PDF writers produce it: "z" for four zero bytes, lines of 70 characters, "~>" at the end. */
function ascii85(data) {
  let out = "";
  for (let i = 0; i < data.length; i += 4) {
    const chunk = Buffer.alloc(4);
    data.copy(chunk, 0, i, i + 4);
    const n = Math.min(4, data.length - i);
    let v = chunk.readUInt32BE(0);
    if (v === 0 && n === 4) {
      out += "z";
      continue;
    }
    let digits = "";
    for (let k = 0; k < 5; k++) {
      digits = String.fromCharCode(33 + (v % 85)) + digits;
      v = Math.floor(v / 85);
    }
    out += digits.slice(0, n + 1);
  }
  return `${out.replace(/.{70}/g, "$&\n")}~>`;
}

test("ASCII85 and ASCIIHex layers are undone; data that breaks their rules is reported as not read", () => {
  const photo = (filter, data) =>
    raw("%PDF-1.7\n", BODY, `7 0 obj\n<< /Type /XObject /Subtype /Image /Filter ${filter} /Length ${data.length} >>\nstream\n`, data, "\nendstream\nendobj\n", TRAILER);
  const jpeg = jpegWithExif({ gps: true });
  for (const [filter, data] of [
    ["[/ASCII85Decode /DCTDecode]", ascii85(jpeg)],
    ["[/A85 /DCT]", ascii85(jpeg).replace("~>", "")],
    ["[/ASCIIHexDecode /DCTDecode]", `${jpeg.toString("hex").toUpperCase().replace(/.{64}/g, "$& \n")}>`],
    ["[/AHx /DCTDecode]", jpeg.toString("hex")],
    ["[/ASCII85Decode /FlateDecode /DCTDecode]", ascii85(deflateSync(jpeg))],
  ]) {
    const r = inspectPdfBuffer(photo(filter, Buffer.from(data, "latin1")));
    assert.equal(r.hiddenData.imagesWithGps, 1, filter);
    assert.equal(r.scan.complete, true, filter);
  }
  // A lone last digit stands for no byte, as readers take it.
  const whole = Buffer.concat([jpeg, Buffer.alloc((4 - (jpeg.length % 4)) % 4)]);
  const lone = inspectPdfBuffer(photo("[/ASCII85Decode /DCTDecode]", Buffer.from(`${ascii85(whole).replace("~>", "")}!~>`, "latin1")));
  assert.equal(lone.hiddenData.imagesWithGps, 1);
  // A digit outside ASCII85, a "z" inside a group, a group over 32 bits, a byte that is not
  // hex, and a filter name that is an object key elsewhere: none is guessed at.
  for (const [filter, data] of [
    ["[/ASCII85Decode /DCTDecode]", "s4IA0{s4IA0~>"],
    ["[/ASCII85Decode /DCTDecode]", "s4zA0~>"],
    ["[/ASCII85Decode /DCTDecode]", "uuuuu~>"],
    ["[/ASCIIHexDecode /DCTDecode]", "FFD8 FG>"],
    ["[/constructor /DCTDecode]", "FFD8"],
  ]) {
    const r = inspectPdfBuffer(photo(filter, Buffer.from(data, "latin1")));
    assert.equal(r.scan.complete, false, `${filter} ${data}`);
    assert.match(r.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /1 photo/);
  }
  // A script in an object stream behind ASCII85 and Flate.
  const objects = `5 0 ${JS_ACTION}\n`;
  const packed = ascii85(deflateSync(Buffer.from(objects, "latin1")));
  const r = inspectPdfBuffer(
    raw(
      "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n",
      PAGES_TEXT,
      `9 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter [/ASCII85Decode /FlateDecode] /Length ${packed.length} >>\nstream\n`,
      packed,
      "\nendstream\nendobj\n",
      TRAILER,
    ),
  );
  assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"), codes(r).join());
  assert.equal(r.scan.complete, true);
});

test("numbers written as +4 or 4.0, which readers take as 4, are read as 4", () => {
  const info = "<< /Author (Jane Doe) >>";
  for (const ref of ["4.0 0 R", "+4 0 R", "4 0.0 R"]) {
    const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 4: info }, { trailer: `/Root 1 0 R /Info ${ref}` }));
    assert.equal(r.metadata.Author, "Jane Doe", ref);
  }
  // An object header written the same way, after a harmless decoy with the same number.
  for (const header of ["4.0 0 obj", "+4 0 obj", "4 +0 obj"]) {
    const r = inspectPdfBuffer(
      raw("%PDF-1.7\n", BODY, "4 0 obj\n<< /Producer (Writer) >>\nendobj\n", `${header}\n${info}\nendobj\n`, "trailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n"),
    );
    assert.equal(r.metadata.Author, "Jane Doe", header);
  }
  // A name that contains digits and a decimal number are left as they are.
  const names = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 4: "<< /F1.0 5 /Scale 0.5 /Author (Jane Doe) >>" }, { trailer: "/Root 1 0 R /Info 4 0 R" }));
  assert.equal(names.metadata.Author, "Jane Doe");
});

/**
 * A PDF with a cross-reference table. `objects` is a list of [number, text], the text holding
 * the whole object as written; number null keeps it out of the table. `point` moves an entry
 * forward by some characters, and `before` is text in front of "%PDF-".
 */
function pdfWithXref(objects, trailer, { before = "", point = {} } = {}) {
  let body = "%PDF-1.7\n";
  const offsets = new Map();
  for (const [num, text] of objects) {
    if (num !== null) offsets.set(num, body.length + (point[num] ?? 0));
    body += text;
  }
  const size = Math.max(...offsets.keys()) + 1;
  let xref = `xref\n0 ${size}\n0000000000 65535 f \n`;
  for (let n = 1; n < size; n++) xref += offsets.has(n) ? `${String(offsets.get(n)).padStart(10, "0")} 00000 n \n` : "0000000000 65535 f \n";
  return Buffer.from(`${before}${body}${xref}trailer\n<< /Size ${size} ${trailer} >>\nstartxref\n${body.length}\n%%EOF\n`, "latin1");
}

/** A PDF whose cross-reference section is a stream: rows of [type, position, generation], PNG "Up" rows when `predictor`. */
function pdfWithXrefStream(objects, trailer, { predictor = false, filter = "/FlateDecode", recovery = false } = {}) {
  let body = "%PDF-1.7\n";
  const rows = [[0, 0, 0]];
  for (const [num, text] of objects) {
    rows[num] = [1, body.length, 0];
    body += text;
  }
  const self = rows.length;
  rows[self] = [1, body.length, 0];
  for (let n = 0; n < rows.length; n++) rows[n] ??= [0, 0, 0];
  const bytes = rows.map(([t, o, g]) => [t, (o >>> 24) & 255, (o >>> 16) & 255, (o >>> 8) & 255, o & 255, g]);
  let data = Buffer.from(bytes.flat());
  let parms = "";
  if (predictor) {
    const out = [];
    bytes.forEach((row, r) => out.push(2, ...row.map((v, i) => (v - (r ? bytes[r - 1][i] : 0)) & 255)));
    data = Buffer.from(out);
    parms = "/DecodeParms << /Predictor 12 /Columns 6 >>";
  }
  if (filter === "/FlateDecode") data = deflateSync(data);
  const head = `${self} 0 obj\n<< /Type /XRef /Size ${rows.length} /W [1 4 1] ${filter ? `/Filter ${filter}` : ""} ${parms} ${recovery ? "" : trailer} /Length ${data.length} >>\nstream\n`;
  const end = recovery ? `\nendstream\nendobj\ntrailer\n<< ${trailer} >>\nstartxref\n999999\n%%EOF\n` : `\nendstream\nendobj\nstartxref\n${body.length}\n%%EOF\n`;
  return Buffer.concat([Buffer.from(body + head, "latin1"), data, Buffer.from(end, "latin1")]);
}

const CATALOG = (extra = "") => `1 0 obj\n<< /Type /Catalog /Pages 2 0 R ${extra} >>\nendobj\n`;
const PAGE_OBJECTS = [
  [2, "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"],
  [3, "3 0 obj\n<< /Type /Page /Parent 2 0 R /Annots [5 0 R] >>\nendobj\n"],
];
const NOTE = "<< /Type /Annot /Subtype /Text /Rect [1 1 9 9] /T (Ann Author) /Contents (note) >>";

test("references in every form readers take: '4 .0 R', '1-7 0 R', a sign and a line break, '4 0R', a long generation", () => {
  const info = "<< /Author (Jane Doe) >>";
  for (const [ref, num] of [["4 .0 R", 4], ["1-7 0 R", 17], ["+\n4 0 R", 4], ["4 0R", 4], ["4 00000000000 R", 4], ["4 0.R", 4]]) {
    const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, [num]: info }, { trailer: `/Root 1 0 R /Info ${ref}` }));
    assert.equal(r.metadata.Author, "Jane Doe", JSON.stringify(ref));
    assert.equal(r.scan.complete, true);
  }
  // A comment's author behind such a reference.
  const r = inspectPdfBuffer(pdf({ 1: "<< /Type /Catalog /Pages 2 0 R >>", ...PAGES, 5: "<< /Type /Annot /Subtype /Text /T 6 .0 R /Contents (x) >>", 6: "(Ann Author)" }));
  assert.deepEqual(r.hiddenData.commentAuthors, ["Ann Author"]);
});

test("headers that only the cross-reference table points to are read the way readers read them", () => {
  for (const header of ["4 .0 obj", "4 0- obj", "4 --0 obj", "4+0 obj", "4.. obj", "4 0obj", "4 + obj", "4 00000000000 obj", "4 0 %note\nobj"]) {
    const r = inspectPdfBuffer(
      pdfWithXref(
        [[1, CATALOG("/OpenAction 4 0 R")], ...PAGE_OBJECTS, [4, `${header}\n${JS_ACTION}\nendobj\n`], [5, `5 0 obj\n${NOTE}\nendobj\n`]],
        "/Root 1 0 R",
      ),
    );
    assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"), `${JSON.stringify(header)}: ${codes(r).join()}`);
    assert.equal(r.scan.complete, true, header);
  }
  // Positions count from "%PDF-", wherever it sits in the first 1024 bytes.
  const shifted = inspectPdfBuffer(
    pdfWithXref([[1, CATALOG()], ...PAGE_OBJECTS, [4, "4 .0 obj\n<< /Author (Jane Doe) >>\nendobj\n"]], "/Root 1 0 R /Info 4 0 R", { before: "JUNK\n".repeat(20) }),
  );
  assert.equal(shifted.metadata.Author, "Jane Doe");
  // A position inside a number: "12 0 obj" read from its "2" is object 2, whatever another object 2 says.
  const inside = inspectPdfBuffer(
    pdfWithXref(
      [[1, CATALOG()], [null, "2 0 obj\n<< /Title (Decoy) >>\nendobj\n"], ...PAGE_OBJECTS, [2, "12 0 obj\n<< /Author (Jane Doe) >>\nendobj\n"]],
      "/Root 1 0 R /Info 2 0 R",
      { point: { 2: 1 } },
    ),
  );
  assert.ok([inside.metadata.Author, ...(inside.leftoverMetadata?.Author ?? [])].includes("Jane Doe"), JSON.stringify(inside.metadata));
});

test("cross-reference streams are read, with PNG predictors; a damaged file's /XRef objects too", () => {
  const objects = [[1, CATALOG("/OpenAction 4 0 R")], ...PAGE_OBJECTS, [4, `4 .0 obj\n${JS_ACTION}\nendobj\n`], [5, "5 0- obj\n<< /Author (Jane Doe) >>\nendobj\n"]];
  for (const options of [{}, { predictor: true }, { filter: "" }, { recovery: true }]) {
    const r = inspectPdfBuffer(pdfWithXrefStream(objects, "/Root 1 0 R /Info 5 0 R", options));
    assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"), `${JSON.stringify(options)}: ${codes(r).join()}`);
    assert.equal(r.metadata.Author, "Jane Doe", JSON.stringify(options));
    assert.equal(r.scan.complete, true, JSON.stringify(options));
  }
  // A section behind a filter that readers undo and this tool does not is reported as not read.
  const lzw = inspectPdfBuffer(pdfWithXrefStream(objects, "/Root 1 0 R", { filter: "/LZWDecode" }));
  assert.equal(lzw.scan.complete, false);
  assert.match(lzw.findings.find((f) => f.code === "INCOMPLETE_SCAN").message, /cross-reference/);
});

test("an object stream is read through /F (which readers take before /Filter) and through a PNG predictor", () => {
  const objects = `5 0 ${JS_ACTION} `;
  const plain = Buffer.from(objects, "latin1");
  const up = [];
  for (let i = 0; i < plain.length; i += 4) up.push(2, ...[0, 1, 2, 3].map((k) => ((plain[i + k] ?? 0) - (i ? plain[i - 4 + k] : 0)) & 255));
  for (const [dict, data] of [
    ["/F /FlateDecode", deflateSync(plain)],
    ["/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >>", deflateSync(Buffer.from(up))],
    ["/Filter [/FlateDecode] /DecodeParms [<< /Predictor 12 /Columns 4 >>]", deflateSync(Buffer.from(up))],
  ]) {
    const r = inspectPdfBuffer(
      raw(
        "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n",
        PAGES_TEXT,
        `9 0 obj\n<< /Type /ObjStm /N 1 /First 4 ${dict} /Length ${data.length} >>\nstream\n`,
        data,
        "\nendstream\nendobj\n",
        TRAILER,
      ),
    );
    assert.ok(codes(r).includes("EMBEDDED_JAVASCRIPT"), `${dict}: ${codes(r).join()}`);
    assert.equal(r.scan.complete, true, dict);
  }
});

test("an XMP GPS position needs a value: property names in a schema description are not one", () => {
  const schema = xmpPacket(
    'xmlns:pdfaSchema="http://www.aiim.org/pdfa/ns/schema#"><pdfaSchema:property><rdf:Seq><rdf:li>exif:GPSLatitude</rdf:li><rdf:li>exif:GPSLongitude</rdf:li></rdf:Seq></pdfaSchema:property>',
  );
  const r = inspectPdfBuffer(pdfWithXmp(schema));
  assert.equal(r.hiddenData.xmpGps, false);
  assert.ok(!codes(r).includes("XMP_GPS_LOCATION"));
  // An element with a value, and an attribute with one, are positions.
  for (const inner of ['><exif:GPSLatitude>26,50.1N</exif:GPSLatitude>', 'exif:GPSLongitude="80,56.2E">']) {
    assert.equal(inspectPdfBuffer(pdfWithXmp(xmpPacket(inner))).hiddenData.xmpGps, true, inner);
  }
  // An empty one is not.
  assert.equal(inspectPdfBuffer(pdfWithXmp(xmpPacket('><exif:GPSLatitude></exif:GPSLatitude>'))).hiddenData.xmpGps, false);
});
