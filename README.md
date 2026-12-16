# PDFTrusted Zero-Upload Verifier

Check two things yourself instead of trusting a privacy page:

1. **Does a website tell your browser to block sending data to other sites?** `verify-site` reads a page's
   Content-Security-Policy and security headers; `verify-headers` checks a `_headers` file before you deploy.
2. **What is hidden inside a PDF?** `inspect-pdf` reads PDFs on your own computer and lists their metadata,
   JavaScript, automatic actions, form submission targets, attachments, links, earlier saved versions,
   comments and their authors, signatures, filled-in form values, thumbnails, and GPS or camera data in
   photos. Run it on a file after any "remove metadata" tool to see whether the file is really clean.

No dependencies (Node.js built-ins only), no install step, Apache-2.0.
Made by [PDFTrusted](https://www.pdftrusted.com), whose PDF tools run in the browser.

---

## The problem

Many online PDF tools say "your files stay private". A visitor cannot see what happens after a file is
dropped on the page. Two things *can* be checked from the outside:

- **The browser's own rules.** A site can send a `Content-Security-Policy` header that makes the browser refuse
  connections, form posts, scripts and image or frame loads to other sites. Those are the usual ways a page
  sends a file somewhere else. This tool reads the rules and says plainly what they block and what they
  cannot block.
- **The file itself.** PDFs often carry the author's name, the software used, earlier versions of the text,
  names of people who left comments, values typed into form fields, the GPS position of photos, scripts
  that run when the file is opened, or forms that post their contents to a web address. `inspect-pdf`
  shows these without sending the file anywhere.

## What it does not prove

Headers are rules the site gives your browser. They cannot show everything, and this tool says so in every
report ("What headers cannot prove"):

- `'self'` lets a page send data to **its own address**. Headers cannot show whether that server keeps it.
  (A static host with no server code cannot receive it.)
- CSP does not control page navigation or `window.open` (a script could open another site's address with
  data in it), WebRTC connections or DNS prefetching. A YES is therefore not a proof that nothing can leave.
- `verify-site` reads the response headers of one page, as sent to this tool. A policy set with
  `<meta http-equiv>` inside the HTML is not read, other pages of the site can send different headers, and
  a server can answer a browser differently from a command-line request.

To watch a real upload, open your browser's developer tools, Network tab, use the site, and look at the
requests. That shows what one visit did; headers show what the browser would allow on every visit.

`inspect-pdf` is a privacy check, **not a malware scanner**: it reports that a script or action exists, not
what it does, and it does not look for exploits. Its limits:

- It cannot read encrypted PDFs without the password, streams in filters other than FlateDecode (with its
  PNG and TIFF predictors), ASCII85Decode and ASCIIHexDecode (LZW or run-length, for example), or XFA
  forms. When something could not be read, the report says `INCOMPLETE_SCAN` ("This is not an
  all-clear") instead of passing the file.
- It does not read the text or pictures on the pages. It cannot tell whether a redaction removed the text
  under a black box, and it does not look for hidden layers or invisible text.
- It reads the signer details written in a signature's dictionary, not the certificate inside the signature.
- A link that opens another file or a network folder (a "go to remote" action) is not reported.
- It finds objects by their headers, and by the positions the file's cross-reference sections give (see
  "How it works"). Two false alarms follow from reading on the careful side: an empty script list or
  attachment list is reported as if it held something, and text that spells out a whole PDF object with
  a script action (in a title, or in page text that is not compressed) is reported as a script.
- It reads PDF syntax with patterns, not with a full PDF reader. The tests cover the tricks we know of
  (see "Tests"), but a file built to slip past it, with syntax that some PDF reader accepts, may still
  find a way. Please report one if you find it (see "Contributing and security").
- Time grows in step with the file's size. Ordinary files take milliseconds; a file built to be slow, with
  millions of empty objects, takes a few seconds.
- Files larger than 512 MB are refused with a clear error.

---

## Requirements

Node.js 20 or newer. Nothing to install: the code uses only Node.js built-in modules.
CI runs the tests on Node.js 20, 22, 24 and 26.

## Quick start

```bash
git clone https://github.com/pdftrusted/pdftrusted-zero-upload-verifier.git
cd pdftrusted-zero-upload-verifier

node ./bin/cli.mjs verify-site https://your-site.example
node ./bin/cli.mjs verify-headers ./test/fixtures/_headers
node ./bin/cli.mjs inspect-pdf ./some-file.pdf

# Two made-up example PDFs to try it on:
node ./examples/make-examples.mjs
node ./bin/cli.mjs inspect-pdf ./examples
```

To use it from another Node.js project without npm publishing:

```bash
npm install github:pdftrusted/pdftrusted-zero-upload-verifier
npx pdftrusted-verify --help
```

---

## Commands

### `verify-site <url>`

Requests one page with GET, follows redirects (each redirect is one more request), reads the response
headers of the final answer and checks:

| Check | Weight | Passes when |
| :--- | ---: | :--- |
| Content-Security-Policy is enforced | 10 | An enforced `Content-Security-Policy` header with at least one usable directive exists (`-Report-Only` does not count) |
| Scripts cannot connect to other sites | 30 | `connect-src` (or `default-src`) names no other site |
| Forms cannot post to other sites | 10 | `form-action` is `'self'` or `'none'` (it has no fallback to `default-src`) |
| Images, styles, fonts, frames and workers load only from this site | 10 | `default-src` names no other site, and neither does any of `img-src`, `media-src`, `font-src`, `style-src`, `style-src-elem`, `frame-src`, `child-src`, `worker-src`, `manifest-src`, `object-src` (the address of a load can carry data out; `default-src` covers the load types not listed, such as prefetch) |
| Scripts come only from this site | 10 | `script-src` and `script-src-elem` name no other site and do not use `'strict-dynamic'` |
| Plugins are disabled | 5 | `object-src 'none'` |
| Other sites cannot frame the page | 10 | `frame-ancestors` is `'self'` or `'none'`; when it is not set, `X-Frame-Options: DENY` or `SAMEORIGIN` |
| No MIME sniffing | 5 | `X-Content-Type-Options: nosniff` |
| Full page addresses are not sent to other sites | 5 | `Referrer-Policy` is `no-referrer`, `same-origin`, `strict-origin` or `strict-origin-when-cross-origin` (of a list, the last value a browser knows counts) |
| Device features are limited | 5 | A `Permissions-Policy` header that gives no feature to every site (`*`) |
| Browser reports are not sent to another site | 0 | No `report-uri`, `Reporting-Endpoints` or `Report-To` address is on another site (a report holds the page address and the blocked address, and a script can put data into both) |
| The address answered with a page | 0 | Listed only when it fails: the final answer was an error status, so the headers are those of an error page |

The first five checks pass or fail. The next five pass or warn; a warning earns 40% of the weight.
Grades: A+ 95 or more, A 85, B 70, C 50, else F.

The headline answer, **"Browser told to block sending to other sites"**, is YES only when the first five
checks pass, no report goes to another site, and the address answered with a page. It does not depend on
the score.

How the policy is read:

- A policy is split into directives the way browsers do it: at `;`, with ASCII white space between the
  words. A directive that holds a non-ASCII character (a no-break space pasted from a document, for
  example) is skipped by browsers, so it is skipped here and named in the report. When a directive appears
  twice, the first one counts.
- Each directive follows CSP's fallback chain (`worker-src` to `child-src` to `script-src` to `default-src`,
  and so on). A directive with no sources means `'none'`.
- `'self'`, `'none'`, `blob:`, `data:`, nonces, hashes, `'unsafe-inline'` and `'wasm-unsafe-eval'` name no
  other site. A host, a scheme such as `https:`, or `*` does.
- The page's own host written out in full (`https://www.your-site.example`) counts as `'self'`. Other
  subdomains and other ports do not.
- When several policies are sent, the browser enforces every one, so a load is limited when any one
  policy limits it.

A `Link` header, which can ask the browser to preload from or connect to an address, is printed for you to
read; it is not scored.

Use it only on sites you own or may inspect. It sends ordinary requests with the user agent
`pdftrusted-zero-upload-verifier/1.0` and gives up after 15 seconds.

### `verify-headers <path-to-_headers> [--route <pattern>] [--host <name>]`

The same checks on a `_headers` file (the format static hosts such as Cloudflare Pages and Netlify read), before
you deploy.

- The file is read the way Cloudflare Pages' published parser reads it: indentation does not matter, a line
  that starts with `/` or `https://` opens a rule, a `! Header-Name` line removes that header, a line longer
  than 2,000 characters is ignored, and so is everything after the 100th rule. Other hosts may differ in
  such details.
- It audits the `/*` rule unless `--route` names another one. Headers from other rules are not merged in.
- `--host www.your-site.example` names the site the file is for. Without it, a policy that lists the site's
  own address instead of `'self'` is read as naming another site.

Three more checks cover the whole file:

| Check | Result |
| :--- | :--- |
| No rule removes the policy for some pages | Fails, and the headline is NO, when any rule holds `! Content-Security-Policy` |
| Browser reports are not sent to another site | Also fails when a rule for other pages sends reports to another site |
| Every line of the file is used | A warning that lists the lines the host would ignore (too long, no value, before any path, past the rule limit) |

```text
$ node ./bin/cli.mjs verify-headers ./test/fixtures/_headers

Header audit: ./test/fixtures/_headers (/*)
Score: 100/100 (grade A+)
Browser told to block sending to other sites: YES

  [PASS] Content-Security-Policy is enforced
         An enforced Content-Security-Policy header is present.
  [PASS] Scripts cannot connect to other sites (connect-src)
         connect-src allows only: 'self' blob: data:
  [PASS] Forms cannot post to other sites (form-action)
         form-action allows only: 'self'
  ...
  [PASS] Browser reports are not sent to another site
         No report-uri, Reporting-Endpoints or Report-To address points to another site.
  [PASS] No rule removes the policy for some pages
         No rule in the file removes Content-Security-Policy.

  What headers cannot prove:
    - Requests to the site's own address ('self') are allowed by CSP. ...
```

### `inspect-pdf <file.pdf | folder>...`

Reads the PDFs you name, and every `.pdf` file in a folder you name (not recursive), from your disk.
No network access.

| Code | Severity | Meaning |
| :--- | :--- | :--- |
| `EMBEDDED_JAVASCRIPT` | high | A script: the `/JavaScript` name (a script action or the document's script list), or a media action with a `/JS` entry. Also found inside compressed object streams and behind names written with `#` escapes |
| `LAUNCH_ACTION` | high | `/Launch`: asks the reader to open a file or program |
| `IMAGE_GPS_LOCATION` | high | A JPEG or JPEG 2000 photo inside holds a GPS position in its EXIF data: where it was taken |
| `XMP_GPS_LOCATION` | high | XMP metadata holds a GPS position |
| `SUBMIT_FORM` | medium | `/SubmitForm`: can send form contents to a web address |
| `OPEN_ACTION` | medium | An action that runs when the file is opened (not reported when it only names the page to show first) |
| `AUTOMATIC_ACTIONS` | medium | `/AA`: actions tied to page or field events |
| `XFA_FORM` | medium | An XFA form, whose fields and scripts this tool does not read |
| `METADATA_PRESENT` | medium | A text entry in the Info dictionary that is not a software name or a date (Title, Author, Company and so on), or an XMP text field that is not on a list of technical fields (software, dates, identifiers, file standards) |
| `LEFTOVER_METADATA` | medium | Such entries in an Info dictionary that is no longer the current one: an earlier saved version, or a source file of a combined PDF |
| `COMMENT_AUTHORS` | medium | Names of the people who wrote comments, highlights or other markups |
| `COMMENTS` | medium | Comments or markups that carry note text (the report gives the count, never the text) |
| `DIGITAL_SIGNATURE` | medium or low | A digital signature. Medium when its dictionary names the signer, a place, a reason or a contact (these are shown); low otherwise |
| `FORM_VALUES` | medium | Form fields that hold typed-in values (the report gives the count and field names, never the values) |
| `EMBEDDED_ATTACHMENTS` | medium | Files embedded in the PDF |
| `SOFTWARE_METADATA` | low | Only software names, dates or a file standard (such as PDF/A) are recorded |
| `IMAGE_EXIF` | low | Photos with camera data (EXIF) but no GPS position |
| `PAGE_THUMBNAILS` | low | Stored page thumbnails, which can still show a page as it was before an edit |
| `APP_PRIVATE_DATA` | low | `/PieceInfo`: private data of the program that made the file |
| `INCREMENTAL_UPDATES` | low | Saved on top of itself; earlier versions can still be inside |
| `EXTERNAL_URIS` | low | Web links inside the document (the JSON report lists the first 25) |
| `INCOMPLETE_SCAN` | low | Something could not be read (the message says what). Not an all-clear |

The risk level is HIGH, MEDIUM or LOW, after the most severe finding. Names are matched only outside text
strings, comments and stream data, so a web address or a title that contains `/JavaScript` is not reported
as a script. Values from the file are shown without control characters and text-direction marks.

The two examples below are built by `node ./examples/make-examples.mjs`. Every name, number and place in
them is made up, and the script only shows a message box.

Example 1: a script and an author name stored in a compressed object stream, where a text search of the
file does not find them.

```text
$ node ./bin/cli.mjs inspect-pdf ./examples/hidden-script.pdf

PDF: hidden-script.pdf
PDF 1.7 | 0.8 KB | 1 page(s) | Encrypted: no | Risk: HIGH

  Info dictionary:
    - Title: Secret salary list
    - Author: Jane Doe
    - Producer: make-examples.mjs

  Findings:
    [HIGH] EMBEDDED_JAVASCRIPT: PDF contains JavaScript (a /JavaScript action or script list).
           Fix: Do not open it in a reader that runs scripts; flatten or rebuild the PDF before sharing.
    [MEDIUM] OPEN_ACTION: PDF runs an action automatically when it is opened (/OpenAction).
           Fix: Check what the action does, or remove it by rebuilding the PDF.
    [MEDIUM] METADATA_PRESENT: Document carries descriptive metadata (Title, Author).
           Fix: Remove the Info dictionary and XMP metadata before publishing.
```

Example 2: a rental agreement with a phone photo, a filled-in form field and a reviewer's comment.

```text
$ node ./bin/cli.mjs inspect-pdf ./examples/agreement.pdf

PDF: agreement.pdf
PDF 1.7 | 1.4 KB | 1 page(s) | Encrypted: no | Risk: HIGH

  Info dictionary:
    - Title: Rental agreement
    - Author: Ramesh Gupta
    - Producer: make-examples.mjs

  Findings:
    [HIGH] IMAGE_GPS_LOCATION: 1 photo(s) inside the PDF carry a GPS position (EXIF): where the photo was taken. Camera: Canon EOS 200D.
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

**Checking a cleaned file.** Run `inspect-pdf --strict` on the file a metadata remover gave you. Exit code 0
means no HIGH finding and a complete scan: none of the checks above found a script, a launch action or a
GPS position. Read the MEDIUM and LOW lines for the rest. A clean result only covers what this tool checks
(see "What it does not prove").

### Options

| Option | Commands | Effect |
| :--- | :--- | :--- |
| `--json` | all | Machine-readable output |
| `--markdown` | verify-site, verify-headers | Markdown report for pull requests and issues. Values from the site are put in code spans, so they cannot act as Markdown |
| `--route <pattern>` | verify-headers | `_headers` rule to read (default `/*`) |
| `--host <name>` | verify-headers | The site the file is for, so its own address is read as `'self'` |
| `--strict` | all | Exit code 1 when sending to other sites is not blocked, when a PDF is HIGH risk or was not read completely, or when no PDF was found |
| `--` | all | Everything after it is a path, even if it starts with `-` |

Exit codes: 0 done; 1 a `--strict` check failed, a target could not be read, or another error; 2 wrong usage
(an unknown command or option, a missing target). A mistyped option stops the run instead of being skipped.

With `--json`, `inspect-pdf` prints one object for a single file, and a list for a folder or for several
paths. In a list, a file that could not be read is `{ "fileName": ..., "error": ... }`, and the exit code
is 1.

---

## GitHub Action

Fail a pull request when a change loosens the headers:

```yaml
- uses: actions/checkout@v7
- uses: pdftrusted/pdftrusted-zero-upload-verifier@v1
  with:
    mode: headers                  # or "site" with a URL in target
    target: ./out/_headers
    route: /*                      # optional
    host: www.your-site.example    # optional, mode: headers
    strict: "true"                 # default; only "false" switches it off
```

The step prints the Markdown report to the job log. The Action needs Node.js 20 or newer on the runner
(GitHub's hosted runners have it). Inputs reach the script through environment variables, so a value cannot
inject shell commands. This repository's own CI runs the Action on the example file, and checks that a rule
without a CSP fails it.

## Library

```js
import { auditHeadersFile, auditSiteHeaders, formatAuditMarkdown, inspectPdfPath } from "pdftrusted-zero-upload-verifier";

const audit = await auditHeadersFile("./out/_headers", { host: "www.your-site.example" });
console.log(audit.outsideSendingBlocked, audit.score, audit.grade);
console.log(formatAuditMarkdown(audit));

for (const report of await inspectPdfPath("./contracts/")) {
  if (report.error) console.log(report.fileName, "could not be read:", report.error);
  else console.log(report.fileName, report.riskLevel, report.scan.complete, report.findings.map((f) => f.code));
}
```

Also exported: `evaluateHeaders(headers, { url, status, host })`, `parseCsp`, `parseCspList`,
`parseHeadersFile`, `readHeadersFile` (rules, removed headers and ignored lines), `inspectPdfBuffer(bytes)`,
`inspectPdfFile(path)`, `decodeNameEscapes(text)`, `readJpegExif(bytes)` and `NOT_PROVABLE`.

A PDF report holds `riskLevel`, `findings`, `metadata` (the current Info dictionary), `xmpMetadata`,
`leftoverMetadata`, `externalUris`, `hiddenData` (signature count and signer details, comment count and
comment authors, filled field count and names, photo and thumbnail counts) and `scan` (`complete`, and
`unread` with the reasons when it is not).

---

## How it works

- **Headers.** One `fetch` with redirects followed (or a `_headers` file read from disk). Each policy is split
  into directives, CSP's fallback chains are applied (and none for `form-action`), and every source is
  compared with a short list of sources that stay on the page's own site or inside the browser.
- **PDFs.** Every byte of the file is searched for object headers (`12 0 obj`), also inside stream data, so
  a wrong `/Length` cannot hide an object, and every saved version of an object is kept. The file's
  cross-reference sections (tables and streams, through `/Prev` and `/XRefStm`, and the ones readers use
  to rebuild a damaged file) are read too, and the header at each position they give is read with a PDF
  reader's own number rules, so a header written `4 .0 obj`, `4+0 obj` or `4 0 %note` + `obj` is found.
  Numbers in references are read by the same rules (`4 .0 R`, `1-7 0 R` for object 17, `4 0R`). Every
  `trailer` is read, wherever it sits. Text strings and comments are taken out before names are matched,
  and names are normalised (`/J#61vaScript` is `/JavaScript`).
- **Compressed parts.** FlateDecode is undone with Node's built-in `zlib`, with its PNG and TIFF
  predictors; ASCII85Decode and ASCIIHexDecode are undone by the tool itself, and data that breaks their
  rules is reported as not read. Filters are taken from `/F` before `/Filter`, as readers take them, and
  a filter in a list may be named through a reference.
  An object stream is found by `/Type /ObjStm` or by its `/N` and `/First` entries, also when they are
  references. Against compression bombs, one object stream may unpack to 32 MB, one metadata packet to
  16 MB, any other stream to 64 MB, and a whole file to 256 MB, and at most 1,000,000 objects are taken
  out of a file's object streams; what goes over a limit is reported as not read.
- **Metadata.** The current Info dictionary is found through the last `/Info` entry; every other Info
  dictionary in the file is read as left over. Strings are decoded (literal, hex, UTF-16, indirect). XMP
  packets are read for every text field that is not on a list of technical fields, and for a GPS position
  (a latitude or longitude that holds a value; a schema that only names the fields is not one).
- **Hidden data.** Markup annotations are read for their author (`/T`) and note text, form fields for a
  value (`/V`), signature dictionaries for signer details, JPEG and JPEG 2000 image streams for an EXIF
  block and its GPS section, plus `/Thumb` and `/PieceInfo`.

Measured on one Windows laptop (Node.js 26, middle of five runs): a 201-page, 0.2 MB PDF in about 12 ms; a
26 MB PDF in about 165 ms; a 40 MB PDF in about 100 ms; a 105 MB PDF in about 480 ms. Run on 236 files named `.pdf` (121 from the veraPDF test suite, 27 from qpdf's
test files and 88 from our own test folders), it read 211 in full. Of the rest, 22 encrypted and 2 cut-short
files were reported as not fully read, and one file that is not a PDF was refused. Each script, comment,
form-value and GPS finding came from a file built to hold one, and the GPS and comment findings we checked
by hand are real.

## Privacy

- `inspect-pdf` reads files from your disk and makes no network request.
- `verify-site` requests the address you give (and the addresses it is redirected to) and reads only the
  response headers.
- Nothing is collected or sent to PDFTrusted.

## Tests

```bash
npm test
```

78 tests. Headers: parsing, every check, report-only policies, several policies, a missing `form-action`,
a missing `default-src`, image and frame loads to other sites, `script-src-elem`, `'strict-dynamic'`,
fallback chains, directives with non-ASCII characters, reports sent to another site, open framing,
referrer and feature values, `_headers` files read the Cloudflare Pages way (removed policies, over-long
lines, lines without indentation), a local server that redirects and one that answers with an error page,
and header values that must not act as Markdown or move the terminal cursor. PDFs, all built inside the
tests: a script in a compressed object stream, `#`-escaped names, white space and comments that readers
accept, names inside strings and stream data that must not raise an alarm, an object hidden behind a wrong
`/Length`, metadata in an earlier saved version, in the trailer and in UTF-16, XMP fields, comments and
their authors, signatures, attachments, form values that must not appear in the report, photos with and
without a GPS position (JPEG and JPEG 2000), ASCII85 and ASCIIHex data, encrypted, cut-short and
unreadable files, and inputs built to be slow. Tricks that were tried against the tool and now fail: a
comment inside an object header, numbers written `+4` or `4.0`, the names `/stream` and `/endobj`, a
trailer hidden after a stream, an object stream whose `/N` or `/Type` is a reference, an XMP packet with no
`/Type`, objects written inside a string, headers and references written with numbers that only readers
accept (`4 .0 obj`, `4 0- obj`, `1-7 0 R`, an 11-digit generation), a cross-reference position inside a
number or counted from a `%PDF-` that is not at the start, a cross-reference stream with a predictor, an
object stream filtered through `/F` or a predictor, a photo whose filter list names its filter through a
reference, an object stream that claims millions of objects, and an XMP schema that names GPS fields
without a position. The
command line: exit codes, mistyped options, several paths, JSON output and odd file names. The two example
PDFs are built and checked against the findings shown above.

## Contributing and security

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [ARCHITECTURE.md](./ARCHITECTURE.md). Please keep the package
free of dependencies. A wrong YES, or a hidden item that `inspect-pdf` misses, is a security problem:
report it privately, as described in [SECURITY.md](./SECURITY.md).
Never attach a private PDF to a public issue; use a blank or made-up file.

## License

Apache License 2.0, see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
Made by [PDFTrusted](https://www.pdftrusted.com).
