/**
 * Content-Security-Policy and security header auditor.
 * No dependencies: Node.js built-in fetch() and fs only.
 *
 * What a header check can show: whether the browser is told to refuse connections, form
 * posts and resource loads to other sites, and whether it is told to send its own reports
 * to another site. What it cannot show: what the site's own server does with requests sent
 * to it ('self'), or channels CSP does not cover (page navigation, WebRTC). `notProvable`
 * in the result lists these so a report never overstates what was checked.
 */

import { readFile } from "node:fs/promises";

/** Sources that keep a request on the page's own site or inside the browser. */
const LOCAL_SOURCES = new Set(["'self'", "'none'", "blob:", "data:", "filesystem:", "mediastream:"]);
/** True for a source written as the audited page's own host (https://www.example.com), which is the same as 'self'. */
const isOwnHost = (t, ownHost) => {
  if (!ownHost) return false;
  const host = t.toLowerCase().replace(/^(?:https?|wss?):\/\//, "").replace(/\/.*$/, "");
  return host === ownHost || host === `${ownHost}:443`;
};
/**
 * 'strict-dynamic' lets a trusted script load further scripts from any address, so it does
 * not keep scripts on this site. Every other quoted keyword ('unsafe-inline', nonces, hashes,
 * 'report-sample'...) names no site.
 */
const staysLocal = (t, ownHost) => {
  const l = t.toLowerCase();
  if (LOCAL_SOURCES.has(l) || (l.startsWith("'") && l !== "'strict-dynamic'")) return true;
  return isOwnHost(t, ownHost);
};
/**
 * Loads that can carry data out in a URL (image beacons, styles, fonts, frames that receive
 * postMessage, workers...). Each one follows its CSP fallback chain.
 */
const OTHER_FETCH_DIRECTIVES = [
  "img-src",
  "media-src",
  "font-src",
  "style-src",
  "style-src-elem",
  "frame-src",
  "child-src",
  "worker-src",
  "manifest-src",
  "object-src",
];
/** CSP Level 3 fallback chains (directive -> what it falls back to, in order). */
const FALLBACKS = {
  "script-src-elem": ["script-src", "default-src"],
  "style-src-elem": ["style-src", "default-src"],
  "worker-src": ["child-src", "script-src", "default-src"],
  "frame-src": ["child-src", "default-src"],
};
const REFERRER_POLICIES = [
  "no-referrer",
  "no-referrer-when-downgrade",
  "same-origin",
  "origin",
  "strict-origin",
  "origin-when-cross-origin",
  "strict-origin-when-cross-origin",
  "unsafe-url",
];
/** Cloudflare Pages ignores a `_headers` line longer than this (workers-sdk, MAX_LINE_LENGTH). */
const MAX_HEADERS_LINE = 2000;
/** Cloudflare Pages stops reading a `_headers` file after this many rules (MAX_HEADER_RULES). */
const MAX_HEADERS_RULES = 100;

export const NOT_PROVABLE = [
  "Requests to the site's own address ('self') are allowed by CSP. Whether that server keeps uploaded data cannot be seen from headers; a static host with no server code cannot receive them.",
  "CSP does not control page navigation or window.open (a script could open another site's address with data in it), WebRTC connections or DNS prefetching.",
  "A policy set with <meta http-equiv> inside the HTML is not read by verify-site; only response headers are.",
];

/**
 * Control characters and text-direction marks out: a header value must not move the cursor,
 * recolour a terminal or reorder the text of a report.
 */
const printable = (text) =>
  String(text).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g, " ");

/**
 * Parse one Content-Security-Policy value into directive -> tokens, as a browser does (CSP
 * Level 3, "parse a serialized CSP"): split on ";", strip ASCII white space, skip a directive
 * that holds a non-ASCII character, first occurrence wins.
 * @param {string | null | undefined} headerValue
 * @returns {Record<string, string[]>}
 */
export function parseCsp(headerValue) {
  /** @type {Record<string, string[]>} */
  const directives = {};
  if (!headerValue || typeof headerValue !== "string") return directives;
  for (const rawPart of headerValue.split(";")) {
    if (/[^\u0000-\u007f]/.test(rawPart)) continue;
    const tokens = rawPart.split(/[\t\n\f\r ]+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    // A directive with no sources means 'none'.
    if (!(name in directives)) directives[name] = tokens.length > 1 ? tokens.slice(1) : ["'none'"];
  }
  return directives;
}

/** Directives of a CSP header value that a browser skips because they hold a non-ASCII character. */
function skippedDirectives(headerValue) {
  return String(headerValue || "")
    .split(/[;,]/)
    .filter((part) => /[^\u0000-\u007f]/.test(part))
    .map((part) => part.trim().split(/\s+/)[0].replace(/[^\u0020-\u007e]/g, "?"));
}

/**
 * Several policies can arrive in one header joined by commas (or in several headers).
 * Every one of them is enforced, so a request must pass all of them.
 * @param {string} headerValue
 * @returns {Array<Record<string, string[]>>}
 */
export function parseCspList(headerValue) {
  if (!headerValue) return [];
  return headerValue
    .split(",")
    .map(parseCsp)
    .filter((policy) => Object.keys(policy).length > 0);
}

/**
 * Read a Cloudflare Pages `_headers` file the way Cloudflare's own parser does (workers-sdk,
 * parseHeaders): lines are trimmed, so indentation does not matter; a line that starts with
 * "/" or "scheme://" opens a rule; "! Name" removes a header; a line over 2,000 characters
 * is ignored. Netlify uses the same file format.
 * @param {string} rawText
 * @returns {{ rules: Record<string, Record<string, string>>, removed: Record<string, string[]>, ignored: Array<{ line: number, reason: string }> }}
 */
export function readHeadersFile(rawText) {
  /** @type {Record<string, Record<string, string>>} */
  const rules = {};
  /** @type {Record<string, string[]>} */
  const removed = {};
  const ignored = [];
  let route = null;
  const lines = String(rawText || "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#")) continue;
    if (line.length > MAX_HEADERS_LINE) {
      ignored.push({ line: i + 1, reason: `longer than ${MAX_HEADERS_LINE} characters` });
      continue;
    }
    if (/^(?:[^\s]+:\/\/|\/)/.test(line)) {
      if (!(line in rules) && Object.keys(rules).length >= MAX_HEADERS_RULES) {
        ignored.push({ line: i + 1, reason: `and the lines after it come after the ${MAX_HEADERS_RULES}-rule limit` });
        break;
      }
      route = line;
      rules[route] ||= {};
      removed[route] ||= [];
      continue;
    }
    if (!route) {
      ignored.push({ line: i + 1, reason: "comes before any path" });
      continue;
    }
    if (!line.includes(":")) {
      if (line.startsWith("! ")) removed[route].push(line.slice(2).trim().toLowerCase());
      else ignored.push({ line: i + 1, reason: "is not a name: value pair" });
      continue;
    }
    const colon = line.indexOf(":");
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!name || name.includes(" ") || !value) {
      ignored.push({ line: i + 1, reason: !value ? "has no value" : "has no valid header name" });
      continue;
    }
    // A header repeated under one rule is joined with ", " like an HTTP client would.
    rules[route][name] = rules[route][name] ? `${rules[route][name]}, ${value}` : value;
  }
  return { rules, removed, ignored };
}

/**
 * Parse a Cloudflare Pages / Netlify `_headers` file into route -> header maps.
 * @param {string} rawText
 * @returns {Record<string, Record<string, string>>}
 */
export function parseHeadersFile(rawText) {
  return readHeadersFile(rawText).rules;
}

function normalizeHeaders(rawHeaders) {
  /** @type {Record<string, string>} */
  const out = {};
  if (!rawHeaders) return out;
  if (typeof rawHeaders.forEach === "function") {
    rawHeaders.forEach((value, key) => {
      out[String(key).toLowerCase()] = String(value);
    });
    return out;
  }
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value !== undefined && value !== null) out[key.toLowerCase()] = String(value);
  }
  return out;
}

/** Tokens of a directive in one policy, following CSP's fallback chain. */
function sourcesOf(policy, directive) {
  for (const name of [directive, ...(FALLBACKS[directive] || ["default-src"])]) {
    if (policy[name]) return policy[name];
  }
  return null;
}

/**
 * Every enforced policy must allow a load, so a directive is limited to this site when at
 * least one policy limits it. Returns that list, or null with the outside sources found.
 */
function limitedList(policies, directive, ownHost) {
  const lists = policies.map((p) => sourcesOf(p, directive)).filter(Boolean);
  const local = lists.find((list) => list.every((t) => staysLocal(t, ownHost)));
  if (local) return { local, outside: [] };
  return { local: null, outside: lists.length ? [...new Set(lists.flat().filter((t) => !staysLocal(t, ownHost)))] : null };
}

/**
 * Addresses on other sites that the browser is told to send its own reports to: CSP
 * violation reports (report-uri, also of a report-only policy) and the endpoints named by
 * Reporting-Endpoints and Report-To. A report holds the page address and the blocked
 * address, and a script can put data into both.
 * @param {Record<string, string>} headers lower-cased names
 * @param {string | null} ownHost
 * @returns {string[]}
 */
function outsideReportTargets(headers, ownHost) {
  const urls = [];
  for (const name of ["content-security-policy", "content-security-policy-report-only"]) {
    for (const policy of parseCspList(headers[name] || "")) urls.push(...(policy["report-uri"] || []));
  }
  for (const name of ["reporting-endpoints", "report-to"]) {
    // Report-To is JSON, where a slash may be written "\/".
    for (const m of (headers[name] || "").replace(/\\\//g, "/").matchAll(/"((?:https?:)?\/\/[^"\s]{1,2000})"/gi)) urls.push(m[1]);
  }
  const outside = urls.filter((u) => {
    const m = /^(?:[a-z][a-z0-9+.-]*:)?\/\/([^/?#]+)/i.exec(u);
    if (!m) return false; // a path on this site
    return m[1].toLowerCase() !== ownHost && m[1].toLowerCase() !== `${ownHost}:443`;
  });
  return [...new Set(outside)];
}

/**
 * Evaluate HTTP response headers.
 * @param {Headers | Record<string, string | undefined>} rawHeaders
 * @param {{ url?: string, status?: number, source?: string, host?: string }} [meta] `host`
 *   names the site the headers are for when `url` is not a web address (a `_headers` file).
 */
export function evaluateHeaders(rawHeaders, meta = {}) {
  const headers = normalizeHeaders(rawHeaders);
  const cspRaw = headers["content-security-policy"] || "";
  const reportOnly = headers["content-security-policy-report-only"] || "";
  const policies = parseCspList(cspRaw);
  let ownHost = meta.host ? String(meta.host).toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "") : null;
  try {
    if (!ownHost && /^https?:\/\//i.test(meta.url || "")) ownHost = new URL(meta.url).host.toLowerCase();
  } catch {
    ownHost = null;
  }

  /** @type {Array<{ id: string, title: string, status: "pass" | "warn" | "fail", weight: number, detail: string }>} */
  const checks = [];
  const add = (id, title, status, weight, detail) => checks.push({ id, title, status, weight, detail: printable(detail) });

  // 1. An enforced policy exists.
  const skipped = skippedDirectives(cspRaw);
  add(
    "csp-present",
    "Content-Security-Policy is enforced",
    policies.length ? "pass" : "fail",
    10,
    (policies.length
      ? "An enforced Content-Security-Policy header is present."
      : cspRaw.trim()
        ? "The Content-Security-Policy header holds no directive a browser can use, so nothing is blocked."
        : reportOnly
          ? "Only Content-Security-Policy-Report-Only is set: the browser reports but does not block."
          : "No Content-Security-Policy header: the browser is not told to block anything.") +
      (skipped.length
        ? ` Browsers skip a directive that holds a non-ASCII character (such as a no-break space); skipped here: ${skipped.join(", ")}.`
        : ""),
  );

  // 2. connect-src: fetch, XHR, WebSocket, EventSource, sendBeacon.
  //    Passes when at least one enforced policy limits it to local sources.
  const connect = limitedList(policies, "connect-src", ownHost);
  if (connect.local) {
    add("connect-src-local", "Scripts cannot connect to other sites (connect-src)", "pass", 30,
      `connect-src allows only: ${connect.local.join(" ")}`);
  } else if (!connect.outside) {
    add("connect-src-local", "Scripts cannot connect to other sites (connect-src)", "fail", 30,
      "Neither connect-src nor default-src is set, so fetch/XHR/WebSocket may reach any site.");
  } else {
    add("connect-src-local", "Scripts cannot connect to other sites (connect-src)", "fail", 30,
      `connect-src allows other sites: ${connect.outside.join(", ")}`);
  }

  // 3. form-action has no fallback to default-src: without it, forms may post anywhere.
  const formLists = policies.map((p) => p["form-action"]).filter(Boolean);
  const formStays = (t) => ["'self'", "'none'"].includes(t.toLowerCase()) || isOwnHost(t, ownHost);
  const formLocal = formLists.find((list) => list.every(formStays));
  add("form-action-local", "Forms cannot post to other sites (form-action)", formLocal ? "pass" : "fail", 10,
    formLocal
      ? `form-action allows only: ${formLocal.join(" ")}`
      : formLists.length
        ? `form-action allows other sites: ${[...new Set(formLists.flat().filter((t) => !formStays(t)))].join(", ")}`
        : "form-action is not set (it does not fall back to default-src), so a form may post anywhere.");

  // 4. Other loads that can carry data out in a URL (image beacons, frames, styles, fonts...).
  //    default-src itself must be local: it is what limits every load type not listed here.
  const leaks = [];
  const fallback = limitedList(policies, "default-src", ownHost);
  if (!fallback.local) {
    leaks.push(fallback.outside
      ? `default-src (${fallback.outside.join(" ")})`
      : "default-src (not set, so load types that are not listed, such as prefetch, are not limited)");
  }
  for (const d of OTHER_FETCH_DIRECTIVES) {
    const r = limitedList(policies, d, ownHost);
    if (!r.local) leaks.push(r.outside ? `${d} (${r.outside.join(" ")})` : `${d} (not limited)`);
  }
  add("other-loads-local", "Images, styles, fonts, frames and workers load only from this site", leaks.length ? "fail" : "pass", 10,
    leaks.length
      ? `These can load from other sites, and a request URL can carry data out: ${leaks.join("; ")}`
      : "default-src and img, media, font, style, frame, worker, manifest and object loads are limited to this site.");

  // 5. Scripts: none from other sites (script-src and script-src-elem; 'strict-dynamic' opens it).
  const scriptLeaks = [];
  let scriptShown = null;
  for (const d of ["script-src", "script-src-elem"]) {
    const r = limitedList(policies, d, ownHost);
    if (r.local) scriptShown ??= `${d}: ${r.local.join(" ")}`;
    else scriptLeaks.push(r.outside ? `${d} (${r.outside.join(" ")})` : `${d} (not limited)`);
  }
  add("script-src-own", "Scripts come only from this site (script-src)", scriptLeaks.length ? "fail" : "pass", 10,
    scriptLeaks.length ? `Scripts may load from other sites: ${scriptLeaks.join("; ")}` : scriptShown);

  // 6. object-src 'none'.
  const objectLocked = policies.some((p) => {
    const list = sourcesOf(p, "object-src");
    return list && list.length === 1 && list[0].toLowerCase() === "'none'";
  });
  add("object-src-none", "Plugins are disabled (object-src 'none')", objectLocked ? "pass" : "warn", 5,
    objectLocked ? "<object> and <embed> are disabled." : "object-src 'none' is recommended.");

  // 7. Clickjacking. frame-ancestors replaces X-Frame-Options where a browser knows both.
  const xfo = (headers["x-frame-options"] || "").trim().toUpperCase();
  const ancestorLists = policies.map((p) => p["frame-ancestors"]).filter(Boolean);
  const ancestorsLocal = ancestorLists.find((list) => list.every(formStays));
  const framed = ancestorLists.length ? Boolean(ancestorsLocal) : xfo === "DENY" || xfo === "SAMEORIGIN";
  add("clickjacking-defense", "Other sites cannot frame the page", framed ? "pass" : "warn", 10,
    ancestorLists.length
      ? ancestorsLocal
        ? `frame-ancestors ${ancestorsLocal.join(" ")}`
        : `frame-ancestors lets other sites frame the page: ${[...new Set(ancestorLists.flat().filter((t) => !formStays(t)))].join(", ")}`
      : framed
        ? `X-Frame-Options: ${xfo}`
        : "Neither X-Frame-Options (DENY or SAMEORIGIN) nor frame-ancestors is set.");

  // 8. MIME sniffing.
  const nosniff = (headers["x-content-type-options"] || "").trim().toLowerCase() === "nosniff";
  add("mime-nosniff", "No MIME sniffing (X-Content-Type-Options)", nosniff ? "pass" : "warn", 5,
    nosniff ? "X-Content-Type-Options: nosniff" : "X-Content-Type-Options: nosniff is not set.");

  // 9. Referrer. A list is a fallback chain: the browser uses the last policy it knows.
  const refHeader = (headers["referrer-policy"] || "").toLowerCase();
  const refPolicy = refHeader.split(",").map((t) => t.trim()).filter((t) => REFERRER_POLICIES.includes(t)).pop() || "";
  const strongRef = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"].includes(refPolicy);
  add("referrer-policy", "Full page addresses are not sent to other sites (Referrer-Policy)", strongRef ? "pass" : "warn", 5,
    strongRef
      ? `Referrer-Policy: ${refPolicy}`
      : refPolicy
        ? `Referrer-Policy is permissive (${refPolicy}).`
        : refHeader
          ? `Referrer-Policy holds no policy a browser knows (${refHeader}).`
          : "Referrer-Policy is not set.");

  // 10. Permissions-Policy. "feature=*" gives the feature to every site in a frame.
  const permPolicy = headers["permissions-policy"] || "";
  const openFeatures = permPolicy
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.slice(p.indexOf("=") + 1).replace(/"[^"]*"/g, "").includes("*"))
    .map((p) => p.split("=")[0].trim());
  add("permissions-policy", "Device features are limited (Permissions-Policy)", permPolicy && !openFeatures.length ? "pass" : "warn", 5,
    !permPolicy
      ? "Permissions-Policy is not set."
      : openFeatures.length
        ? `Permissions-Policy gives these features to every site (*): ${openFeatures.join(", ")}`
        : `Permissions-Policy: ${permPolicy}`);

  // 11. The browser's own reports (CSP violations, crashes, deprecations) stay on this site.
  const reportTargets = outsideReportTargets(headers, ownHost);
  add("reports-stay-local", "Browser reports are not sent to another site", reportTargets.length ? "fail" : "pass", 0,
    reportTargets.length
      ? `Reports go to: ${reportTargets.join(", ")}. A report holds the page address and the blocked address, and a script can put data into both.`
      : "No report-uri, Reporting-Endpoints or Report-To address points to another site.");

  // 12. The answer is a real page, not an error page of the host.
  if (typeof meta.status === "number" && (meta.status < 200 || meta.status >= 400)) {
    add("page-answered", "The address answered with a page", "fail", 0,
      `The address answered HTTP ${meta.status}. These are the headers of an error page, which need not match the site's real pages.`);
  }

  let score = 0;
  for (const check of checks) {
    if (check.status === "pass") score += check.weight;
    else if (check.status === "warn") score += Math.round(check.weight * 0.4);
  }
  const statusOf = (id) => checks.find((c) => c.id === id)?.status;
  // The browser is told to refuse every request to other sites that CSP controls:
  // connections, form posts, scripts, and loads whose URL could carry data; and it is not
  // told to send reports elsewhere.
  const outsideSendingBlocked =
    ["csp-present", "connect-src-local", "form-action-local", "other-loads-local", "script-src-own", "reports-stay-local"].every(
      (id) => statusOf(id) === "pass",
    ) && statusOf("page-answered") !== "fail";

  return {
    url: meta.url ? printable(meta.url) : null,
    source: meta.source || "live-http",
    status: meta.status ?? null,
    outsideSendingBlocked,
    score,
    grade: score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F",
    cspPolicies: policies,
    checks,
    notProvable: NOT_PROVABLE,
    linkHeader: headers["link"] ? printable(headers["link"]) : null,
  };
}

/**
 * Audit a local Cloudflare Pages / Netlify `_headers` file before deployment.
 * Reads the rule for `route` (default "/*"). Rules for other paths are not merged in, but a
 * rule that removes the policy, or sends reports to another site, fails the audit.
 * @param {string} filePath
 * @param {{ route?: string, host?: string }} [options] `host` is the site the file is for
 *   (www.example.com), so a policy that names its own host is read as 'self'.
 */
export async function auditHeadersFile(filePath, options = {}) {
  const raw = await readFile(filePath, "utf8");
  const { rules, removed, ignored } = readHeadersFile(raw);
  const targetRoute = options.route || "/*";
  if (!rules[targetRoute]) {
    throw new Error(`No "${targetRoute}" rule in ${filePath}. Rules found: ${Object.keys(rules).join(", ") || "none"}`);
  }
  const meta = { url: `${filePath} (${targetRoute})`, source: "static-headers-file", host: options.host };
  const result = evaluateHeaders(rules[targetRoute], meta);
  const check = (id, title, status, detail) => result.checks.push({ id, title, status, weight: 0, detail: printable(detail) });

  // Cloudflare Pages: a line "! Header-Name" under a rule removes that header for its pages.
  const removedOn = Object.keys(removed).filter((route) => removed[route].includes("content-security-policy"));
  check("csp-not-removed", "No rule removes the policy for some pages", removedOn.length ? "fail" : "pass",
    removedOn.length
      ? `These rules remove Content-Security-Policy ("! Content-Security-Policy"): ${removedOn.join(", ")}`
      : "No rule in the file removes Content-Security-Policy.");

  // Reports sent elsewhere by a rule for other paths.
  const ownHost = options.host ? String(options.host).toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "") : null;
  const reportingRules = Object.keys(rules)
    .filter((route) => route !== targetRoute && outsideReportTargets(rules[route], ownHost).length)
    .map((route) => `${route} (${outsideReportTargets(rules[route], ownHost).join(", ")})`);
  if (reportingRules.length) {
    const reports = result.checks.find((c) => c.id === "reports-stay-local");
    const own = reports.status === "fail" ? `${reports.detail} ` : "";
    reports.status = "fail";
    reports.detail = printable(`${own}Other rules send reports to another site: ${reportingRules.join("; ")}`);
  }

  if (ignored.length) {
    check("headers-file-lines", "Every line of the file is used", "warn",
      `The host ignores ${ignored.length} line(s): ${ignored.slice(0, 5).map((x) => `line ${x.line} ${x.reason}`).join("; ")}${ignored.length > 5 ? "; ..." : ""}`);
  }
  if (removedOn.length || reportingRules.length) result.outsideSendingBlocked = false;
  return result;
}

/**
 * Fetch a live URL (a GET that follows redirects) and audit the final response's headers.
 * @param {string} targetUrl
 * @param {{ timeoutMs?: number }} [options]
 */
export async function auditSiteHeaders(targetUrl, options = {}) {
  const parsed = new URL(targetUrl);
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Use http:// or https://.`);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 15000);
  try {
    const response = await fetch(parsed.toString(), {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: { "user-agent": "pdftrusted-zero-upload-verifier/1.0" },
    });
    await response.body?.cancel?.();
    return evaluateHeaders(response.headers, {
      url: response.url || parsed.toString(),
      status: response.status,
      source: "live-http",
    });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Render an audit result as a Markdown report.
 * @param {ReturnType<typeof evaluateHeaders>} result
 * @returns {string}
 */
export function formatAuditMarkdown(result) {
  // Header values come from the audited site. They go into code spans, where Markdown, HTML,
  // links and @mentions are not active; a backtick cannot close the span and a pipe cannot
  // split the table cell.
  const code = (text) => `\`${printable(text).replace(/`/g, "'").replace(/\|/g, "\\|")}\``;
  const lines = [
    `## Header audit: ${code(result.url || "target")}`,
    "",
    `- **Browser told to block sending to other sites:** ${result.outsideSendingBlocked ? "YES" : "NO"}`,
    `- **Score:** **${result.score}/100 (grade ${result.grade})**`,
    `- **Source:** \`${result.source}\``,
    "",
    "| Status | Check | Details |",
    "| :--- | :--- | :--- |",
  ];
  for (const check of result.checks) {
    const icon = check.status === "pass" ? "PASS" : check.status === "warn" ? "WARN" : "FAIL";
    lines.push(`| **${icon}** | ${check.title} | ${code(check.detail)} |`);
  }
  lines.push("", "**What headers cannot prove:**", ...result.notProvable.map((n) => `- ${n.replace(/[<>]/g, "\\$&")}`));
  return lines.join("\n");
}
