# Changelog

## 1.0.0 (2026-12-16)

First public release.

- `verify-site <url>`: requests one page (redirects followed), then checks `Content-Security-Policy`
  (enforced, `connect-src`, `form-action`, `default-src` and the other loads, `script-src` and
  `script-src-elem`, `object-src`, `frame-ancestors`), `X-Frame-Options`, `X-Content-Type-Options`,
  `Referrer-Policy` and `Permissions-Policy`. The answer "Browser told to block sending to other sites" is
  YES only when connections, form posts, scripts and every other load are limited to the page's own site,
  no browser report (`report-uri`, `Reporting-Endpoints`, `Report-To`) goes to another site, and the
  address answered with a page and not an error. Each report lists what headers cannot prove.
- Policies are read as browsers read them: ASCII white space only, a directive with a non-ASCII character
  is skipped, the first of two equal directives counts, every policy sent is enforced.
- `verify-headers <_headers>` with `--route` and `--host`, for checking before a deploy. The file is read
  the way Cloudflare Pages reads it. Fails when a rule removes the policy for some pages or sends reports
  to another site, and warns about lines the host would ignore.
- `inspect-pdf <file|folder>...`: JavaScript, launch and form-submit actions, automatic actions, Info and
  XMP metadata (also in earlier saved versions and combined source files), attachments, links, incremental
  saves, comments and their authors, digital signatures and their signer details, filled-in form values,
  page thumbnails, application data, and EXIF/GPS in JPEG and JPEG 2000 photos. Undoes FlateDecode,
  ASCII85Decode and ASCIIHexDecode, reads compressed object streams, ignores names inside strings and
  stream data, and reports `INCOMPLETE_SCAN` when it cannot read everything (encrypted, other filters, XFA
  forms, damaged files, parts over the size limits). FlateDecode predictors (PNG and TIFF) are undone, and
  filters are taken from `/F` before `/Filter`, as readers take them.
- Objects are found by their headers anywhere in the file, and also at the positions the file's
  cross-reference tables and streams give, read with a reader's own number rules; numbers in references
  are read by the same rules.
- Before release, the PDF reader was challenged with files built to hide data from it. Each trick now
  fails and has a test: a comment inside an object header, numbers written `+4` or `4.0`, the names
  `/stream` and `/endobj`, a trailer after a stream, an object stream whose `/N` or `/Type` is a reference,
  an XMP packet with no `/Type`, objects written inside a string, EXIF in a JPEG 2000 photo, headers and
  references written with numbers only readers accept (`4 .0 obj`, `4 0- obj`, `1-7 0 R`), a
  cross-reference position inside a number or counted from a late `%PDF-`, a cross-reference stream with
  a predictor, an object stream under `/F` or a predictor, a photo whose filter list names its filter
  through a reference, and an object stream that claims millions of objects (at most 1,000,000 objects
  are taken out of object streams; beyond that the scan is reported as incomplete). An XMP schema that
  only names GPS fields is no longer reported as a position.
- `--json`, `--markdown` and `--strict` options; `--` ends the options. An unknown option is an error
  (exit code 2). Values taken from a site or a file are printed without control characters and
  text-direction marks.
- `examples/make-examples.mjs` builds the two example PDFs shown in the README.
- GitHub Action (`mode`, `target`, `route`, `host`, `strict` inputs passed through environment variables).
- 78 tests; CI on Node.js 20, 22, 24 and 26.
