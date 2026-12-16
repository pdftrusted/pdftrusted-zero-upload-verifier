# How the verifier works

This file is for people who want to read or change the code. For usage, see the [README](./README.md).

## Layout

| File | What it does |
| :--- | :--- |
| `src/csp-auditor.mjs` | Parses `Content-Security-Policy` and `_headers` files, runs the header checks, formats reports |
| `src/pdf-inspector.mjs` | Reads PDF bytes and reports what is inside them |
| `src/index.mjs` | Public exports |
| `bin/cli.mjs` | Command-line interface (`pdftrusted-verify`) |
| `action.yml` | GitHub Action wrapper around the CLI |
| `examples/make-examples.mjs` | Builds the two example PDFs that the README inspects |
| `test/verifier.test.mjs` | All tests (`node --test`); PDF test files are built inside the tests |

The package uses only Node.js built-in modules (`fs`, `path`, `zlib`, `url`, `fetch`; the tests also use
`node:test`, `assert`, `http`, `os` and `child_process`).

## Header checks

1. **Getting the headers.** `verify-site` sends a GET and follows redirects; the headers and the status of
   the final answer are audited. `verify-headers` reads one rule of a `_headers` file (`/*` by default). A
   header that appears several times is joined with `, `, which is also how browsers combine repeated
   headers.
2. **Parsing.** A header value can hold several policies separated by commas. Each policy is split into
   directives as CSP Level 3 describes: at `;`, with ASCII white space (tab, line feed, form feed, carriage
   return, space) between the words. A directive that holds a non-ASCII character is skipped, as browsers
   skip it; the report names it. When a directive appears twice, the first one counts. A directive with no
   sources means `'none'`.
3. **Fallbacks.** Each directive follows its CSP Level 3 chain: `script-src-elem` to `script-src` to
   `default-src`; `style-src-elem` to `style-src` to `default-src`; `worker-src` to `child-src` to
   `script-src` to `default-src`; `frame-src` to `child-src` to `default-src`; the others to `default-src`.
   `form-action` has no fallback, so a policy without it lets forms post anywhere.
4. **Several policies.** Browsers enforce every policy, so a directive is limited to this site when any one
   policy limits it.
5. **What "stays here" means.** `'self'`, `'none'`, `blob:`, `data:`, `filesystem:`, `mediastream:` and
   quoted keywords such as `'unsafe-inline'`, a nonce or `'wasm-unsafe-eval'` do not name another site.
   `'strict-dynamic'` does not stay here: it lets a trusted script load others from anywhere. A host, a
   scheme such as `https:`, or `*` names another site, except the audited page's own host written out in
   full. For a `_headers` file the own host is known only when `--host` gives it.
6. **The headline answer** (`outsideSendingBlocked`) needs all of these:
   - an enforced policy with at least one usable directive;
   - `connect-src` limited to this site;
   - `form-action` limited to this site;
   - `default-src` and the other loads (images, media, styles, fonts, frames, workers, manifests, objects)
     limited to this site. `default-src` itself must be local because it is what limits every load type
     that has no directive of its own in the list, such as prefetch;
   - scripts (`script-src` and `script-src-elem`) limited to this site;
   - no `report-uri` (of an enforced or a report-only policy), `Reporting-Endpoints` or `Report-To` address
     on another site. A report holds the page address and the blocked address, and a script can put data
     into both;
   - a status that is not an error (`verify-site` only): the headers of an error page need not match the
     site's real pages.

   The address of any load can carry data, so one open directive is enough for NO.
7. **Scoring.** Each check has a weight. The first five pass or fail; the next five (plugins, framing, MIME
   sniffing, referrer, device features) pass or warn, and a warning earns 40% of the weight. The report and
   status checks have no weight. The score does not change the headline answer.
   - Framing: when `frame-ancestors` is present it replaces `X-Frame-Options`, as in browsers, and must be
     `'self'`, `'none'` or the page's own host.
   - `Referrer-Policy` is a fallback list: the last value a browser knows counts.
   - `Permissions-Policy`: a `*` outside quotes gives a feature to every site and is a warning.
8. **`_headers` files.** `readHeadersFile` follows the parser that Cloudflare publishes for Pages: lines are
   trimmed (indentation does not matter), a line that starts with `/` or `scheme://` opens a rule, a line
   without a colon that starts with `! ` removes that header, a line over 2,000 characters is ignored, a
   name with a space or an empty value is ignored, and reading stops after 100 rules. Three results cover
   the whole file: a `! Content-Security-Policy` line under any rule fails the file; a rule for other pages
   that sends reports to another site fails it; ignored lines are listed in a warning.
9. **Output.** Every value that comes from the audited site passes through `printable`, which replaces
   control characters and text-direction marks with a space. In Markdown reports such values go into code
   spans, with backticks and pipes made harmless, so they cannot act as Markdown, HTML, links or mentions.

What headers cannot show (requests to the site's own address, navigation and `window.open`, WebRTC, DNS
prefetching, `<meta>` policies) is listed in `NOT_PROVABLE` and printed with every report.

## PDF checks

The reader finds objects by their headers and reads every one, in every saved version. That is the
careful direction for a privacy check: an object that a later save dropped from the table is still in the
file, and still reported. It also reads the file's cross-reference sections, because they can point a
reader at a header that a search for headers does not see.

1. **Objects.** The whole file is searched for object headers (`N G obj`), also inside stream data. A
   header may have comments between its words, and its numbers may be written `+4` or `4.0`, as readers
   accept. An object ends at `endobj`, at the `stream` keyword after its dictionary, or at the next header;
   the names `/endobj` and `/stream` are not keywords. Strings and comments are stepped over, so `endobj`
   inside a title does not end an object. Nothing is skipped on the word of a `/Length` entry, so a wrong
   length cannot hide an object header. The text after a stream starts at the `endstream` right after its
   `/Length`, else at the first `endstream`, never at a later one. Every version of an object is kept, with
   the text between objects (the trailers). Every `trailer` keyword is read wherever it sits, also inside
   what looks like stream data, because a reader reaches a trailer through `startxref`. An entry whose
   header lies inside a string or comment of another object is read like any other: a cross-reference
   table can point a reader at it. When a reference is followed, a real object of the same number wins.
   Cross-reference sections are read as readers read them: every `startxref` (offsets counted from
   `%PDF-` when junk comes before it), the place a linearized file's first table sits, `/Prev` and
   `/XRefStm`, and every object a reader rebuilding a damaged file would take for a cross-reference stream
   (`/XRef` with no name character after it). Tables are read leniently, and streams through their `/W`
   and `/Index`, both checked before any data is decoded. At each position given, the header is read with
   a reader's own number rules (a sign of `-`, `--` or `+`, a leading `.`, a `-` inside the number
   ignored, a sign or dot alone read as 0), and the object counts only when the numbers and `obj` match.
   A section that cannot be read in full (another filter, a limit) makes the scan incomplete.
2. **Bare text.** Before any name is matched, text strings and comments are taken out of an object, and
   `#xx` escapes in names are decoded (`/J#61vaScript` is `/JavaScript`). Each string leaves a mark, so a
   value can still be read where a check needs it. A name inside a string is therefore never taken for a
   real name. PDF white space is NUL, tab, line feed, form feed, carriage return and space; nothing else
   separates words. Numbers are rewritten in plain form by the same rules a reader uses (`+4`, `4.0`,
   `.0`, `1-7` and `--4` become `4`, `4`, `0`, `17` and `-4`), so `/Info 4 .0 R` is a reference. A
   string that never closes is left in place and makes the scan incomplete.
3. **Compressed parts.** FlateDecode is undone with `zlib`, then its PNG predictors (10 to 15, each row by
   its own type) or TIFF predictor 2 at 8 bits, read from `/DP` before `/DecodeParms`; other predictor
   settings leave the stream unread. The filter is taken from `/F` before `/Filter`; an entry of a filter
   list may be a reference to a name, and one that does not lead to a name leaves the stream (and, for a
   photo, the photo) unread. ASCII85Decode and ASCIIHexDecode are undone by the tool's own short decoders,
   which follow ISO 32000-1 (7.4.2, 7.4.3) and return nothing for data that breaks the rules (a digit
   outside the alphabet, a `z` inside a group, a group over 32 bits, a byte that is not hex), so such a
   stream is reported as not read, never guessed at. A lone last ASCII85 digit stands for no byte, as
   readers take it. Filters are looked up in a `Map`, so a filter name from the file cannot reach an
   object's own keys. Any other filter (LZW, run-length) leaves the stream unread. An object stream is any
   stream with `/Type /ObjStm`, or with both `/N` and `/First` (readers do not check the type); `/Type`,
   `/N` and `/First` may be written in place or as references to objects outside object streams. When bytes
   other than a line end follow the `stream` keyword, both places where readers start the data are tried.
   Limits: 32 MB per object stream, 16 MB per metadata packet, 64 MB for any other stream and 256 MB per
   file; a stream that goes over its limit is charged in full, so a file full of them stops early. At most
   1,000,000 objects are taken out of a file's object streams in all: a reader opens an object stream only
   when it needs an object in it, while this tool opens every one, so a stream claiming millions of tiny
   objects is left unread instead of making the scan slow. The objects inside are split out using `/N` and
   `/First`. An object stream that is found but could not be unpacked (another filter, an entry whose
   reference cannot be followed, a limit) makes the scan incomplete.
4. **Strings.** Literal strings (with escapes and nested brackets), hex strings, UTF-16 (both byte orders)
   and UTF-8 with a byte-order mark, and references to objects holding a string are read, up to 4,096 bytes
   each. Control characters and text-direction marks are dropped from every value that is shown.
5. **Metadata.** The last `/Info` entry in the file (a reference, or a dictionary written in the trailer)
   names the current Info dictionary; every text entry in it is read, not only the standard ones. Any other
   Info dictionary (an older version after an incremental save, or a source file's Info kept in a combined
   PDF) is reported as left over. XMP packets are read for every text property that is not on a list of
   technical ones (software, dates, identifiers, file standards), and for a GPS position: a latitude or
   longitude that holds a value with a digit, not a schema that only names the fields. A technical
   prefix counts only when the packet binds it to the namespace it is known by. A metadata stream is one
   whose `/Type` is `/Metadata` (in place or through a reference), or one that a `/Metadata` entry
   points to.
6. **Scripts and actions.** A script is the `/JavaScript` name (a script action, or the document's script
   name tree), or a rendition action together with a `/JS` entry. A `/JS` key anywhere else names a font or
   another resource. `/OpenAction` is reported for an action, not for an array or a plain "go to page"
   action with nothing chained after it. `/AA` is reported when its dictionary names an event with an
   action. What cannot be followed (a missing object, a dictionary that does not close) counts as found.
7. **Hidden data.**
   - Comments: markup annotations (text notes, highlights, ink and so on) are read for their author (`/T`)
     and counted when they carry note text (`/Contents` or `/RC`). The text itself is not reported.
     Annotations written in place, side by side in one array, are read one by one.
   - Form values: fields with a `/V` value, also when the field takes its type from a parent. Only the
     number of fields and their names are reported, never the values.
   - Signatures: signature dictionaries are counted and read for `/Name`, `/Location`, `/Reason` and
     `/ContactInfo`. The certificate inside the signature is not read.
   - Attachments: an embedded-files name tree, an embedded file stream, a file specification with an `/EF`
     entry, or a file-attachment annotation.
   - Photos: JPEG streams (`/DCTDecode`, also wrapped in the filters above) are searched for an EXIF block, and
     JPEG 2000 streams (`/JPXDecode`) in the JP2 format for their EXIF box. A GPS position counts when the
     GPS section holds a latitude or longitude entry.
   - Thumbnails (`/Thumb`) and application data (`/PieceInfo`).
8. **Honest gaps.** `scan.unread` lists what could not be read: an encrypted file, an object stream or
   metadata stream in another filter or over its limit, a photo in another filter, an XFA form, a string
   that never closes, a file with no objects or no `%%EOF`. Any of these gives `INCOMPLETE_SCAN` and
   `scan.complete: false`, and `--strict` treats it as a failure.
9. **Time.** The work is kept in proportion to the file's size by budgets, not by trust in the input:
   following strings and comments past the next object header, following dictionaries for the action
   checks, and reading XMP each draw on a budget set from the file's length, and a dictionary is followed
   for at most 65,536 characters. Comments inside object headers and `trailer` keywords are found with
   one pass over the file each: a comment is walked once, and line ends are found by a binary search in a
   list built once. An object written so that more than 64 object numbers can claim it through comments
   in its header keeps the first 64 and makes the scan incomplete. The tests run inputs built to be slow
   (long runs of open strings, brackets, numbers, references, and headers without `endobj`). Measured
   outside the tests: 20 MB of `1%`, `%` or `trailer%` takes under a second, a 21 MB header broken by
   comments about three seconds, and two million empty objects or two million trailers about six seconds.
   Cross-reference sections share one work budget set from the file's length, at most 10,000 sections and
   4,000,000 positions are followed, and a header found at a position is read once.

Known limits of this design are listed in the README under "What it does not prove".

## Command line

Options are checked strictly: an unknown option ends the run with exit code 2, so a mistyped `--strict`
cannot pass quietly. `--` ends the options. File names and error messages pass through the same
control-character filter as report values, and JSON output writes such characters as `\u` escapes.

## Adding a check

Add it to the right file, add a test that builds the case in `test/verifier.test.mjs`, document the new
code in the README table, and keep the package free of dependencies.
