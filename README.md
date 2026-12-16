# PDFTrusted Zero-Upload Verifier

**Don't trust a "your files stay private" banner. Verify it yourself.**

A **zero-dependency** Node.js CLI, library, and GitHub Action that checks two things anyone can verify independently:

1. **Does a website actually tell your browser to block sending your files to other sites?** (`verify-site` & pre-deploy `verify-headers`)
2. **What is still hidden inside a PDF on your own disk?** (`inspect-pdf` — 100% offline, catches hidden GPS coordinates in photos, compressed-stream `/JavaScript`, reviewer names, filled form values, leftover metadata from earlier saves, and more)

**0 npm dependencies** · **Node.js 20+** · **78 adversarial tests** · **236 real PDFs benchmarked** · **Apache-2.0**

Built by [PDFTrusted](https://www.pdftrusted.com) — browser-only PDF tools that never upload your files.

---

## See What It Catches in 10 Milliseconds

Run `inspect-pdf` on a seemingly normal rental agreement (built by `examples/make-examples.mjs` with fake sample data):

```text
$ node ./bin/cli.mjs inspect-pdf ./examples/agreement.pdf

PDF: agreement.pdf
PDF 1.7 | 1.4 KB | 1 page(s) | Encrypted: no | Risk: HIGH

  Info dictionary:
    - Title: Rental agreement
    - Author: Ramesh Gupta
    - Producer: make-examples.mjs

  Findings:
    [HIGH]   IMAGE_GPS_LOCATION: 1 photo(s) inside the PDF carry a GPS position (EXIF): where the photo was taken. Camera: Canon EOS 200D.
             Fix: Remove the photos' EXIF data, or rebuild the PDF from clean images, before sharing.
    [MEDIUM] METADATA_PRESENT: Document carries descriptive metadata (Title, Author).
             Fix: Remove the Info dictionary and XMP metadata before publishing.
    [MEDIUM] COMMENT_AUTHORS: Comments or markups carry author names (Sunita Sharma).
             Fix: Delete or flatten the comments, or clear their author names, before sharing.
    [MEDIUM] COMMENTS: 1 comment(s) or markup(s) carry note text.
             Fix: Read the notes, then delete or flatten the comments before sharing.
    [MEDIUM] FORM_VALUES: 1 form field(s) hold filled-in values (fields: pan_number). The values stay in the file even where they are not shown.
             Fix: Check the values, or clear or flatten the form, before sharing.
```

And check a site's Zero-Upload `Content-Security-Policy` before deploying to Cloudflare Pages or Netlify:

```text
$ node ./bin/cli.mjs verify-headers ./test/fixtures/_headers

Header audit: ./test/fixtures/_headers (/*)
Score: 100/100 (grade A+)
Browser told to block sending to other sites: YES

  [PASS] Content-Security-Policy is enforced
  [PASS] Scripts cannot connect to other sites (connect-src: 'self' blob: data:)
  [PASS] Forms cannot post to other sites (form-action: 'self')
  [PASS] Images, styles, fonts, frames and workers load only from this site
  [PASS] Scripts come only from this site (script-src)
  [PASS] Browser reports are not sent to another site
  [PASS] No rule removes the policy for some pages
```

---

## Try It in 10 Seconds

Requires **Node.js 20+**. Nothing to install (`0` external packages):

```bash
git clone https://github.com/pdftrusted/pdftrusted-zero-upload-verifier.git
cd pdftrusted-zero-upload-verifier

# 1. Audit any live website's Zero-Upload CSP & security headers
node ./bin/cli.mjs verify-site https://your-site.example

# 2. Audit a Cloudflare Pages / Netlify _headers file before deploy
node ./bin/cli.mjs verify-headers ./test/fixtures/_headers --strict

# 3. Inspect a local PDF (or an entire folder of PDFs) 100% offline
node ./bin/cli.mjs inspect-pdf ./some-file.pdf

# 4. Try it right now on the two bundled synthetic examples
node ./examples/make-examples.mjs
node ./bin/cli.mjs inspect-pdf ./examples
```

Or install directly from GitHub in any Node.js project:

```bash
npm install github:pdftrusted/pdftrusted-zero-upload-verifier
npx pdftrusted-verify --help
```

---

## Why Developers & Security Teams Use This

- **Catches what `grep` and basic metadata viewers miss** — Unpacks FlateDecode (with PNG & TIFF predictors), ASCII85, ASCIIHex, compressed `ObjStm` object streams, `#`-escaped PDF names (`/J#61vaScript`), UTF-16LE/BE hex strings, indirect Info dictionaries, and EXIF GPS blocks inside embedded JPEG & JPEG 2000 images.
- **Real browser-spec CSP engine** — Follows full CSP fallback chains (`worker-src` -> `child-src` -> `script-src` -> `default-src`), catches missing `form-action` (which has *no* fallback to `default-src`), blocks `report-uri`/`Reporting-Endpoints` data exfiltration, ignores `-Report-Only` headers, and parses Cloudflare Pages `_headers` overrides (`! Content-Security-Policy`).
- **Drop-in GitHub Action for CI/CD** — Automatically fails a pull request if a commit loosens CSP, adds a third-party tracker/API sink, or removes headers on a sub-route.
- **Fast & DoS-resistant** — Caps decompressed streams against zip/PDF bombs (`32 MB` per object stream, `256 MB` per file, `512 MB` max input). Benchmarked on a standard laptop (Node 26):
  - **201-page PDF (0.2 MB)** -> **~12 ms**
  - **26 MB PDF** -> **~165 ms**
  - **105 MB PDF** -> **~480 ms**
  - **236 real-world PDFs** (veraPDF + qpdf + real test suites) -> **211 read in full**, 22 encrypted & 2 damaged honestly marked `INCOMPLETE_SCAN`, 1 non-PDF refused.
- **Radically honest — never gives a fake green check** — Every header report prints *"What headers cannot prove"* (`'self'` server behavior, `window.open`, WebRTC, DNS prefetch), and `inspect-pdf` marks encrypted, XFA, or unsupported-filter PDFs as `INCOMPLETE_SCAN` instead of pretending they are clean.

---

## Drop-In GitHub Action

Fail any pull request that weakens your site's zero-upload headers:

```yaml
- uses: actions/checkout@v7
- uses: pdftrusted/pdftrusted-zero-upload-verifier@v1
  with:
    mode: headers                  # or "site" with a live URL in target
    target: ./out/_headers
    route: /*                      # optional
    host: www.your-site.example    # optional (mode: headers)
    strict: "true"                 # default; only "false" disables failing on NO
```

Outputs a sanitized Markdown audit table straight to the GitHub Actions log (header values are escaped in code spans and stripped of control/bidi characters so untrusted headers can never inject Markdown or move the terminal cursor).

---

## Hidden Script Example (Compressed Object Stream)

A plain text search of `examples/hidden-script.pdf` finds nothing — the script and author name are compressed inside an `/ObjStm` stream. `inspect-pdf` unpacks and flags them in milliseconds:

```text
$ node ./bin/cli.mjs inspect-pdf ./examples/hidden-script.pdf

PDF: hidden-script.pdf
PDF 1.7 | 0.8 KB | 1 page(s) | Encrypted: no | Risk: HIGH

  Info dictionary:
    - Title: Secret salary list
    - Author: Jane Doe
    - Producer: make-examples.mjs

  Findings:
    [HIGH]   EMBEDDED_JAVASCRIPT: PDF contains JavaScript (a /JavaScript action or script list).
             Fix: Do not open it in a reader that runs scripts; flatten or rebuild the PDF before sharing.
    [MEDIUM] OPEN_ACTION: PDF runs an action automatically when it is opened (/OpenAction).
             Fix: Check what the action does, or remove it by rebuilding the PDF.
    [MEDIUM] METADATA_PRESENT: Document carries descriptive metadata (Title, Author).
             Fix: Remove the Info dictionary and XMP metadata before publishing.
```

> **Tip:** Run `inspect-pdf --strict` on the output of *any* "remove PDF metadata" tool. Exit code `0` confirms a complete scan with no `HIGH` findings (no scripts, launch actions, or photo GPS coordinates); check `MEDIUM`/`LOW` lines for remaining metadata, comments, or incremental saves.

---

## Programmatic ESM Library

```js
import {
  auditHeadersFile,
  auditSiteHeaders,
  formatAuditMarkdown,
  inspectPdfPath,
} from "pdftrusted-zero-upload-verifier";

const audit = await auditHeadersFile("./out/_headers", { host: "www.your-site.example" });
console.log(audit.outsideSendingBlocked, audit.score, audit.grade);
console.log(formatAuditMarkdown(audit));

for (const report of await inspectPdfPath("./contracts/")) {
  if (report.error) console.log(report.fileName, "could not be read:", report.error);
  else console.log(report.fileName, report.riskLevel, report.scan.complete, report.findings.map((f) => f.code));
}
```

Also exported: `evaluateHeaders`, `parseCsp`, `parseCspList`, `parseHeadersFile`, `readHeadersFile`, `inspectPdfBuffer`, `inspectPdfFile`, `decodeNameEscapes`, `readJpegExif`, and `NOT_PROVABLE`.

---

## CLI Options & Exit Codes

| Option | Commands | Effect |
| :--- | :--- | :--- |
| `--json` | all | Machine-readable JSON output (single object for 1 file, array for folders/multiple paths) |
| `--markdown` | `verify-site`, `verify-headers` | Sanitized GitHub Markdown audit table for PRs and security reviews |
| `--route <pattern>` | `verify-headers` | `_headers` rule to audit (default `/*`) |
| `--host <name>` | `verify-headers` | Target hostname so full-origin URLs in CSP count as `'self'` |
| `--strict` | all | Exit `1` if outside sending is not blocked, if a PDF is `HIGH` risk / `INCOMPLETE_SCAN`, or if no PDF is found |
| `--` | all | Treat all following arguments as paths (even if starting with `-`) |

**Exit codes:** `0` passed · `1` `--strict` failure or unreadable target · `2` invalid CLI usage.

---

<details>
<summary><strong>Full Reference: All 12 CSP & Security Header Checks</strong></summary>

| Check | Weight | Passes when |
| :--- | ---: | :--- |
| Content-Security-Policy is enforced | 10 | Enforced `Content-Security-Policy` header with >= 1 usable directive (`-Report-Only` does not count) |
| Scripts cannot connect to other sites | 30 | `connect-src` (or `default-src`) names no other site |
| Forms cannot post to other sites | 10 | `form-action` is `'self'` or `'none'` (no fallback to `default-src`) |
| Images, styles, fonts, frames and workers stay local | 10 | `default-src` and `img-src`, `media-src`, `font-src`, `style-src`, `style-src-elem`, `frame-src`, `child-src`, `worker-src`, `manifest-src`, `object-src` name no other site |
| Scripts come only from this site | 10 | `script-src` and `script-src-elem` name no other site and do not use `'strict-dynamic'` |
| Plugins are disabled | 5 | `object-src 'none'` |
| Other sites cannot frame the page | 10 | `frame-ancestors` is `'self'` or `'none'` (or `X-Frame-Options: DENY` / `SAMEORIGIN` when unset) |
| No MIME sniffing | 5 | `X-Content-Type-Options: nosniff` |
| Referrer privacy | 5 | `Referrer-Policy` is `no-referrer`, `same-origin`, `strict-origin`, or `strict-origin-when-cross-origin` |
| Device features limited | 5 | `Permissions-Policy` gives no feature to `*` |
| Browser reports stay local | 0 | No `report-uri`, `Reporting-Endpoints`, or `Report-To` points to another site |
| Valid page response / file rules | 0 | Live URL is not an error status; `_headers` has no `! Content-Security-Policy` removal rule |

**Headline `YES`** requires the first five checks to pass, no external reporting endpoint, no policy removal rule, and a non-error HTTP response. Grades: `A+` >= 95, `A` >= 85, `B` >= 70, `C` >= 50, else `F`.

</details>

<details>
<summary><strong>Full Reference: All 22 PDF Privacy & Forensics Finding Codes</strong></summary>

| Code | Severity | Meaning |
| :--- | :--- | :--- |
| `EMBEDDED_JAVASCRIPT` | high | `/JavaScript` action/script list or media action `/JS` (including compressed object streams & `#`-escapes) |
| `LAUNCH_ACTION` | high | `/Launch` action attempting to open an external file or program |
| `IMAGE_GPS_LOCATION` | high | Embedded JPEG or JPEG 2000 photo contains EXIF GPS coordinates |
| `XMP_GPS_LOCATION` | high | XMP metadata packet contains a GPS latitude/longitude value |
| `SUBMIT_FORM` | medium | `/SubmitForm` action capable of posting form data to a URL |
| `OPEN_ACTION` | medium | Action executed automatically on open (page-destination-only `/OpenAction` is ignored) |
| `AUTOMATIC_ACTIONS` | medium | `/AA` triggers tied to page or form-field events |
| `XFA_FORM` | medium | XFA form present (fields and scripts not parsed; triggers `INCOMPLETE_SCAN`) |
| `METADATA_PRESENT` | medium | Descriptive Info dictionary or non-technical XMP fields (Title, Author, Company, etc.) |
| `LEFTOVER_METADATA` | medium | Descriptive Info dictionary remaining from an earlier save or merged source PDF |
| `COMMENT_AUTHORS` | medium | Reviewer/author names on comments, highlights, or markups |
| `COMMENTS` | medium | Comments/markups carrying note text (count only — text is never copied into reports) |
| `DIGITAL_SIGNATURE` | medium / low | Digital signature (`medium` if dictionary names signer/location/reason/contact, else `low`) |
| `FORM_VALUES` | medium | Filled form fields (count and field names only — typed values are never copied into reports) |
| `EMBEDDED_ATTACHMENTS` | medium | Embedded files attached inside the PDF |
| `SOFTWARE_METADATA` | low | Only software names, dates, or file standards (e.g. PDF/A) present |
| `IMAGE_EXIF` | low | Camera EXIF present without GPS coordinates |
| `PAGE_THUMBNAILS` | low | Stored page thumbnails that may reflect pre-edit page content |
| `APP_PRIVATE_DATA` | low | `/PieceInfo` private application data |
| `INCREMENTAL_UPDATES` | low | Incremental save revisions (`%%EOF`) that may retain earlier edits |
| `EXTERNAL_URIS` | low | External web links inside the PDF (JSON lists the first 25) |
| `INCOMPLETE_SCAN` | low | Encrypted PDF, XFA form, unsupported filter, or stream over bomb cap — **not an all-clear** |

</details>

<details>
<summary><strong>Honest Limits: What Headers and This Tool Cannot Prove</strong></summary>

**What HTTP headers cannot prove** (also printed in every CLI report):
- `'self'` permits requests to the site's **own origin**. Headers cannot prove whether a backend server stores uploaded data (a static host with no server code cannot receive uploads).
- CSP does not block top-level navigation (`window.location` / `window.open`), WebRTC, or DNS prefetching.
- `verify-site` inspects one URL's HTTP response headers as sent to this CLI (`<meta http-equiv>` CSP inside HTML is not read, and other routes may send different headers). For single-session runtime verification, pair this with Chrome DevTools -> **Network** tab.

**What `inspect-pdf` is not:**
- It is a **privacy & hidden-content inspector**, not an antivirus or malware scanner.
- It cannot decrypt password-protected PDFs without the password, decode non-Flate/ASCII85/ASCIIHex filters (such as LZW or RunLength), or parse XFA forms — all such cases report `INCOMPLETE_SCAN`.
- It does not OCR or inspect rendered page pixels (it cannot verify whether a visual black-box redaction removed underlying text, nor detect invisible text layers or remote-file GoToR links).
- It uses a fast, hardened pattern + cross-reference parser rather than a full PDF renderer; a specially crafted adversarial file targeting reader quirks could still slip past. If you find one, please report it via [`SECURITY.md`](./SECURITY.md).

</details>

---

## Tests & Verification

```bash
npm test
```

**78 automated tests** run across **Node.js 20, 22, 24, and 26** in GitHub Actions CI — covering browser-spec CSP parsing, Cloudflare Pages `_headers` rules, report-endpoint exfiltration, terminal/Markdown injection defense, compressed object streams, `#`-escaped names, cross-reference streams with predictors, Flate/ASCII85/ASCIIHex decoding, JPEG/JPEG 2000 EXIF GPS detection, zip-bomb caps, ReDoS/slow-input resistance, and end-to-end CLI verification of the bundled examples.

## Privacy, Security & Contributing

- **Zero telemetry:** `inspect-pdf` makes zero network calls; `verify-site` fetches only the URL you pass; nothing is ever sent to PDFTrusted.
- **Security disclosures:** Found a bypass, false `YES`, or missed hidden PDF element? Report it privately via [`SECURITY.md`](./SECURITY.md). Never attach private PDFs to public issues.
- **Architecture & contributing:** See [`ARCHITECTURE.md`](./ARCHITECTURE.md), [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md), and [`CHANGELOG.md`](./CHANGELOG.md). Please keep this package **0-dependency**.

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
Maintained by [PDFTrusted](https://www.pdftrusted.com).
