/**
 * Local PDF privacy inspector. No dependencies, no network: reads the bytes of a PDF and
 * reports metadata, scripts, automatic actions, form submission targets, attachments,
 * links, earlier saved versions and data that metadata cleaners often miss.
 *
 * How it reads a file:
 * - every indirect object, in every saved version (an incremental save keeps the old ones);
 * - compressed object streams, where most modern PDFs keep their dictionaries (FlateDecode
 *   with its PNG and TIFF predictors, ASCII85Decode and ASCIIHexDecode are undone, for these
 *   and for every other stream);
 * - names only outside strings and comments, with #-escapes decoded (/J#61vaScript is
 *   /JavaScript), so a web address that contains "/JS" is not read as a script;
 * - the Info dictionary (every text entry) and XMP metadata packets;
 * - comments and their authors, filled-in form values, page thumbnails, application data
 *   (/PieceInfo) and EXIF/GPS inside embedded JPEG and JPEG 2000 photos.
 *
 * What it cannot read: encrypted files (without the password), streams compressed with
 * other filters, and XFA forms. The report says so (`scan.complete === false`) instead of
 * passing the file.
 *
 * It finds objects by their "N G obj" headers and reads every "trailer", wherever they sit, so
 * text that looks like an object is read as one (the careful direction). It also reads the
 * file's cross-reference sections and reads the header at each position they give with a
 * reader's own number rules, so a header written in a form only readers accept ("4 .0 obj")
 * is found too. Numbers in references are read by the same rules. It reads PDF syntax with
 * patterns, not with a full PDF reader: a file built to steer past it with syntax that some
 * reader accepts can still do so.
 *
 * It is a privacy check, not a malware scanner: it reports that a script exists, not what
 * the script does.
 */

import { readdir, readFile, stat } from "node:fs/promises";
import { basename, join } from "node:path";
import { inflateSync } from "node:zlib";

const INFO_KEYS = ["Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate"];
/** Info entries that record software, dates or a file standard. Any other text entry can name a person or describe the content. */
const SOFTWARE_INFO_KEY = /^(?:Creator|Producer|CreationDate|ModDate|Trapped|PTEX\.Fullbanner|GTS_PDFX\w*)$/;
const MAX_INFO_KEYS = 40;

/** Largest output of one decompressed stream, and of all of them together (zip-bomb guard). */
const MAX_STREAM_BYTES = 64 * 1024 * 1024;
const MAX_OBJECT_STREAM_BYTES = 32 * 1024 * 1024;
const MAX_XMP_BYTES = 16 * 1024 * 1024;
const MAX_TOTAL_DECODED_BYTES = 256 * 1024 * 1024;
/** Node.js cannot hold a longer file as one string. */
const MAX_FILE_BYTES = 0x1fffffe8;
/** Longest dictionary that is followed from its "<<" to its ">>" when a check needs one. */
const MAX_DICTIONARY_CHARS = 65536;

/**
 * PDF white space (ISO 32000-1, 7.2.2): NUL, tab, line feed, form feed, carriage return, space.
 * Raw file text is matched with this class. In "bare" text (see bareText) NUL is turned into
 * a space and the two characters that JavaScript's \s adds (vertical tab, no-break space) into
 * a regular character, so \s there means exactly PDF white space.
 */
const WS = "[\\0\\t\\n\\f\\r ]";
const isSpace = (c) => c === 32 || c === 10 || c === 13 || c === 9 || c === 0 || c === 12;
/** A regular character: not white space, not a delimiter, and not past the end of the text (NaN). */
const isRegular = (c) => c === c && !isSpace(c) && !"()<>[]{}/%".includes(String.fromCharCode(c));

/** Kind of each byte in PDF syntax: 1 white space, 2 delimiter, 0 regular. */
const CHAR_CLASS = new Uint8Array(256);
for (const c of [0, 9, 10, 12, 13, 32]) CHAR_CLASS[c] = 1;
for (const c of "()<>[]{}/%") CHAR_CLASS[c.charCodeAt(0)] = 2;

/**
 * The number that starts at `i`, read the way a widely used open-source PDF reader reads it: a
 * sign ("+", "-" or "--"), any line breaks after it, a leading ".", then digits in which a "-"
 * is skipped and a second "." ends the number. A sign or "." with no digit after it reads as 0
 * when a space, tab, line break, "(", "<" or the end follows, and is an error otherwise. The
 * arithmetic is the reader's own, so a value it rounds to a whole number is one here too.
 * @returns {[number, number] | null} [value, end], or null where readers stop with an error
 */
function readNumber(s, i) {
  let c = s.charCodeAt(i);
  let sign = 1;
  if (c === 45) {
    sign = -1;
    c = s.charCodeAt(++i);
    if (c === 45) c = s.charCodeAt(++i);
  } else if (c === 43) c = s.charCodeAt(++i);
  while (c === 10 || c === 13) c = s.charCodeAt(++i);
  let divideBy = 0;
  if (c === 46) {
    divideBy = 10;
    c = s.charCodeAt(++i);
  }
  if (!(c >= 48 && c <= 57)) {
    return c !== c || c === 32 || c === 9 || c === 10 || c === 13 || c === 40 || c === 60 ? [0, i] : null;
  }
  let value = c - 48;
  for (c = s.charCodeAt(++i); c === c; c = s.charCodeAt(++i)) {
    if (c >= 48 && c <= 57) {
      if (divideBy !== 0) divideBy *= 10;
      value = value * 10 + (c - 48);
    } else if (c === 46) {
      if (divideBy !== 0) break;
      divideBy = 1;
    } else if (c !== 45) break;
  }
  if (divideBy !== 0) value /= divideBy;
  return [sign * value, i];
}

/** A number written in a form other than plain digits, or touching the word after it. */
const ODD_NUMBER = /[+\-.]|\d{11}|\d[^\d\0\t\n\f\r ()<>[\]{}/%]/;

/**
 * `text` with every number in its plain form, as readers read it (see readNumber): "+4", "4.0",
 * "04", "--0", "+\n4", "4-2" and an 11-digit "00000000000" become 4, 4, 4, 0, 4, 42 and 0. A
 * number that touches the next word ("0R", "4+0", "4.0.0") gets a space after it, so
 * "4 0R" is the reference it is to a reader. Names and other words stay as written. `next` is
 * the character after `text`, which decides how a lone "+" at its end reads.
 */
function canonicalNumbers(text, next = "") {
  if (!ODD_NUMBER.test(text)) return text;
  const s = next ? text + next : text;
  const n = text.length;
  const parts = [];
  let from = 0;
  let i = 0;
  while (i < n) {
    const c = s.charCodeAt(i);
    const kind = CHAR_CLASS[c];
    if (kind === 1) {
      i++;
    } else if (kind === 2) {
      i++;
      // A name runs to the next white space or delimiter.
      if (c === 47) while (i < n && !CHAR_CLASS[s.charCodeAt(i)]) i++;
    } else if ((c >= 48 && c <= 57) || c === 43 || c === 45 || c === 46) {
      const read = readNumber(s, i);
      if (!read) {
        i++;
        continue;
      }
      const [value, end] = read;
      const plain = value === 0 ? "0" : String(value);
      const touches = end < n && !CHAR_CLASS[s.charCodeAt(end)];
      if (touches || plain !== text.slice(i, end)) {
        parts.push(text.slice(from, i), plain, touches ? " " : "");
        from = end;
      }
      i = Math.max(end, i + 1);
    } else {
      // A word. Readers end one that starts with a control or non-ASCII byte right there when a
      // printable character follows, so a number after it is a number of its own.
      const d = s.charCodeAt(i + 1);
      if ((c < 0x20 || c > 0x7f) && d >= 0x21 && d <= 0x7f && i + 1 < n) {
        if (!CHAR_CLASS[d]) {
          parts.push(text.slice(from, i + 1), " ");
          from = i + 1;
        }
        i++;
        continue;
      }
      i++;
      while (i < n && !CHAR_CLASS[s.charCodeAt(i)]) i++;
    }
  }
  if (!parts.length) return text;
  parts.push(text.slice(from));
  return parts.join("");
}

/**
 * The token at or after `i`, past white space and comments (`skip`), as readers split text:
 * { kind, value, start, end }. kind is "number", "word" (obj, xref, trailer, R, f, n ...),
 * "<<", ">>", "other" (a name, string or other delimiter, which nothing here needs to read),
 * "error" or "end".
 */
function tokenAt(s, i, skip) {
  const start = skip(i);
  if (start >= s.length) return { kind: "end", value: null, start, end: start };
  const c = s.charCodeAt(start);
  if ((c >= 48 && c <= 57) || c === 43 || c === 45 || c === 46) {
    const read = readNumber(s, start);
    return read
      ? { kind: "number", value: read[0], start, end: read[1] }
      : { kind: "error", value: null, start, end: start + 1 };
  }
  if (CHAR_CLASS[c] === 2) {
    if ((c === 60 || c === 62) && s.charCodeAt(start + 1) === c) {
      const pair = c === 60 ? "<<" : ">>";
      return { kind: pair, value: pair, start, end: start + 2 };
    }
    return { kind: "other", value: s[start], start, end: start + 1 };
  }
  const d = s.charCodeAt(start + 1);
  if ((c < 0x20 || c > 0x7f) && d >= 0x20 && d <= 0x7f) return { kind: "word", value: s[start], start, end: start + 1 };
  let end = start + 1;
  while (end < s.length && !CHAR_CLASS[s.charCodeAt(end)]) end++;
  // Readers reject a word longer than 128 characters.
  if (end - start > 128) return { kind: "error", value: null, start, end };
  return { kind: "word", value: s.slice(start, end), start, end };
}

/** What ends a PDF name: white space, a delimiter, or the end of the text. */
const NAME_END = "(?=[\\s()<>\\[\\]{}/%]|$)";
/** An indirect reference in bare text, where numbers are plain (see canonicalNumbers); the object number is the first capture. */
const REF = "(\\d{1,20})\\s+\\d{1,20}\\s+R\\b";
const named = (name, tail = "", flags = "") => new RegExp(`/${name}${NAME_END}${tail}`, flags);
/** Events that an additional-actions dictionary can name (ISO 32000-1, tables 194 to 197). */
const AA_EVENTS = "E|X|D|U|Fo|Bl|PO|PC|PV|PI|O|C|K|F|V|WC|WS|DS|WP|DP";

const RE = {
  encrypt: named("Encrypt", `\\s*(?:${REF}|<<)`),
  objectStream: named("Type", `\\s*/ObjStm${NAME_END}`, "g"),
  /** A key that gives a dictionary an annotation or field type. */
  annotationKey: /\/(?:Subtype|FT)(?=[\s()<>[\]{}/%]|$)/,
  countKey: named("N"),
  firstKey: named("First"),
  metadataStream: named("Type", "\\s*/Metadata\\b"),
  /** A reference to a metadata stream, from a catalog, page, image or any other object. */
  metadataRef: named("Metadata", `\\s*${REF}`, "g"),
  javaScriptName: named("JavaScript"),
  jsValue: named("JS", `\\s*(?:\\(\\)|<>|${REF})`),
  rendition: named("Rendition"),
  openAction: named("OpenAction", `\\s*(?:${REF}|(<<))`, "g"),
  actionType: named("S", "", "g"),
  goToType: named("S", `\\s*/GoTo${NAME_END}`),
  nextAction: named("Next"),
  additionalActions: named("AA", `\\s*(?:${REF}|(<<))`, "g"),
  actionEvent: new RegExp(`/(?:${AA_EVENTS})${NAME_END}\\s*(?:<<|${REF})`),
  launch: named("Launch"),
  submitForm: named("SubmitForm"),
  acroForm: named("AcroForm"),
  xfa: named("XFA"),
  embeddedFilesTree: named("EmbeddedFiles"),
  embeddedFileStream: named("Type", `\\s*/EmbeddedFile${NAME_END}`),
  /** A file specification's /EF entry: a dictionary that starts with a file key, or a reference. */
  fileDictionary: new RegExp(`/EF${NAME_END}\\s*<<\\s*/(?:F|UF|DOS|Mac|Unix)${NAME_END}`),
  fileReference: new RegExp(`/EF${NAME_END}\\s*${REF}`),
  fileSpecification: new RegExp(`/Type${NAME_END}\\s*/Filespec${NAME_END}|/U?F${NAME_END}\\s*(?:\\(\\)|<>)`),
  thumbnail: named("Thumb", `\\s*${REF}`, "g"),
  pieceInfo: named("PieceInfo"),
  linearized: named("Linearized", "\\s*\\d"),
  info: named("Info", `\\s*(?:${REF}|(<<))`, "g"),
  pages: named("Type", "\\s*/Pages\\b"),
  page: named("Type", "\\s*/Page\\b", "g"),
  field: /\/FT\s*\/\w+|\/Subtype\s*\/Widget\b/,
  fieldValue: /\/V\s*\[|\/V\s*\/(?!Off\b)\w+/,
  /** Markup annotations, whose /T entry is the name of the person who wrote them (ISO 32000-1 12.5.6.2). */
  markup:
    /\/Subtype\s*\/(?:Text|FreeText|Line|Square|Circle|Polygon|PolyLine|Highlight|Underline|Squiggly|StrikeOut|Stamp|Caret|Ink|FileAttachment|Sound|Redact|Projection)\b/,
  fileAttachment: /\/Subtype\s*\/FileAttachment\b/,
  signature: /\/Type\s*\/(?:Sig|DocTimeStamp)\b|\/SubFilter\s*\/(?:adbe|ETSI)\.[\w.]+/,
};

const NAME_BREAKERS = "\0\t\n\f\r ()<>[]{}/%";
const NAME_WITH_ESCAPE = /\/[^\0\t\n\f\r ()<>[\]{}/%]*#[0-9A-Fa-f]{2}[^\0\t\n\f\r ()<>[\]{}/%]*/g;

/**
 * /J#61vaScript -> /JavaScript (PDF name syntax, ISO 32000-1 7.3.5). An escape that stands for
 * white space or a delimiter stays as written (/Document#20Owner), so a name is still one word.
 */
export function decodeNameEscapes(text) {
  return text.replace(NAME_WITH_ESCAPE, (name) =>
    name.replace(/#([0-9A-Fa-f]{2})/g, (whole, hex) => {
      const c = String.fromCharCode(parseInt(hex, 16));
      return NAME_BREAKERS.includes(c) ? whole : c;
    }),
  );
}

/** A name as a person reads it: every #-escape decoded, control characters dropped. */
const nameForDisplay = (name) =>
  cleanValue(name.replace(/#([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))).slice(0, 60);

/**
 * End of the literal string that opens at `i` (after its closing bracket), or -1 when it does
 * not close before `limit`.
 */
function skipLiteral(s, i, limit = s.length) {
  let depth = 0;
  for (let j = i; j < limit; j++) {
    const c = s.charCodeAt(j);
    if (c === 92) j++;
    else if (c === 40) depth++;
    else if (c === 41 && --depth === 0) return j + 1;
  }
  return -1;
}

/** Index of the first `code` in s[from, limit), or -1. */
function findByte(s, code, from, limit) {
  for (let j = from; j < limit; j++) if (s.charCodeAt(j) === code) return j;
  return -1;
}

/**
 * The text of one object with its strings and comments taken out, so a name inside a string
 * is never read as a real name. Each string leaves a "()" or "<>" mark, and `at` maps the
 * mark's position to where the string starts in `src`. #-escapes in names are decoded,
 * numbers are made plain (see canonicalNumbers) and white space is made uniform (see WS). A
 * hex string runs to the first ">", whatever it holds, as PDF readers read it. A literal
 * string that never closes is left as it is, so nothing after it is hidden from the checks.
 * @param {string} src latin1 text
 */
function bareText(src) {
  const out = [];
  /** @type {Map<number, number>} */
  const at = new Map();
  let length = 0;
  /** `next` is the source character after the chunk: it decides how a lone sign at its end reads. */
  const push = (chunk, next = "") => {
    if (!chunk) return;
    let text = chunk.includes("#") ? decodeNameEscapes(chunk) : chunk;
    // Numbers in their plain form: readers take "4 .0 R", "+\n4 0 R" and "4 0R" as references to 4.
    text = canonicalNumbers(text, next);
    if (/[\0\v\xa0]/.test(text)) text = text.replace(/[\0\v\xa0]/g, (c) => (c === "\0" ? " " : "\x01"));
    out.push(text);
    length += text.length;
  };
  const mark = (placeholder, srcIndex) => {
    at.set(length, srcIndex);
    out.push(placeholder);
    length += 2;
  };
  const special = /[(<%]/g;
  const toLineEnd = /[^\r\n]*/y;
  let noHexEnd = false;
  let i = 0;
  while (i < src.length) {
    special.lastIndex = i;
    const m = special.exec(src);
    if (!m) {
      push(src.slice(i));
      break;
    }
    const j = m.index;
    push(src.slice(i, j), src[j]);
    if (m[0] === "%") {
      toLineEnd.lastIndex = j;
      toLineEnd.exec(src);
      i = toLineEnd.lastIndex;
    } else if (m[0] === "(") {
      const end = skipLiteral(src, j);
      if (end === -1) {
        push(src.slice(j));
        return { bare: out.join(""), at, openString: true };
      }
      mark("()", j);
      i = end;
    } else if (src[j + 1] === "<") {
      push("<<");
      i = j + 2;
    } else {
      const end = noHexEnd ? -1 : src.indexOf(">", j + 1);
      if (end === -1) {
        noHexEnd = true;
        push("<");
        i = j + 1;
      } else {
        mark("<>", j);
        i = end + 1;
      }
    }
  }
  return { bare: out.join(""), at, openString: false };
}

/**
 * Bytes of the PDF string that starts at `i` ("(" literal or "<" hex), at most `max` of them.
 * @param {string} s latin1 text
 * @param {number} i
 * @param {number} [max]
 * @returns {number[] | null}
 */
function readPdfString(s, i, max = 4096) {
  if (s[i] === "(") {
    const bytes = [];
    let depth = 0;
    for (let j = i; j < s.length && bytes.length < max; j++) {
      const c = s[j];
      if (c === "\\") {
        const n = s[j + 1];
        const simple = { n: 10, r: 13, t: 9, b: 8, f: 12, "(": 40, ")": 41, "\\": 92 };
        if (n in simple) {
          bytes.push(simple[n]);
          j++;
        } else if (n >= "0" && n <= "7") {
          let oct = "";
          let k = j + 1;
          while (k < s.length && oct.length < 3 && s[k] >= "0" && s[k] <= "7") oct += s[k++];
          bytes.push(parseInt(oct, 8) & 0xff);
          j = k - 1;
        } else if (n === "\r" || n === "\n") {
          j += n === "\r" && s[j + 2] === "\n" ? 2 : 1;
        } else {
          j++;
          if (n !== undefined) bytes.push(n.charCodeAt(0));
        }
        continue;
      }
      if (c === "(") {
        depth++;
        if (depth > 1) bytes.push(40);
        continue;
      }
      if (c === ")") {
        depth--;
        if (depth === 0) return bytes;
        bytes.push(41);
        continue;
      }
      bytes.push(c.charCodeAt(0) & 0xff);
    }
    return bytes.length >= max ? bytes : null;
  }
  if (s[i] === "<" && s[i + 1] !== "<") {
    const end = s.indexOf(">", i);
    if (end === -1) return null;
    let hex = s.slice(i + 1, Math.min(end, i + 1 + max * 4)).replace(/[^0-9A-Fa-f]/g, "");
    if (hex.length % 2) hex += "0";
    const bytes = [];
    for (let k = 0; k < hex.length && bytes.length < max; k += 2) bytes.push(parseInt(hex.slice(k, k + 2), 16));
    return bytes;
  }
  return null;
}

/** PDF text string bytes -> JS string (UTF-16 with a byte-order mark, UTF-8 with one, else Latin-1). */
function decodeTextBytes(bytes) {
  if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = "";
    for (let k = 2; k + 1 < bytes.length; k += 2) out += String.fromCharCode((bytes[k] << 8) | bytes[k + 1]);
    return out;
  }
  if (bytes[0] === 0xff && bytes[1] === 0xfe) {
    // Not in the standard, but some writers produce it and readers show it.
    let out = "";
    for (let k = 2; k + 1 < bytes.length; k += 2) out += String.fromCharCode(bytes[k] | (bytes[k + 1] << 8));
    return out;
  }
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return Buffer.from(bytes.slice(3)).toString("utf8");
  }
  return Buffer.from(bytes).toString("latin1");
}

function cleanValue(text) {
  // Control characters are dropped, so a value cannot move the cursor or recolour a terminal.
  // So are invisible direction marks, which can make "safe\u202Efdp.exe" read as "safeexe.pdf".
  return text
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 240);
}

/**
 * An object header with white space between its words ("12 0 obj"). Readers take +12 and 12.0
 * as 12. Headers with comments between the words are found by findHeaders.
 */
const OBJECT_HEADER = new RegExp(
  `(?<![0-9.])\\+?([0-9]{1,20})(?:\\.0*)?${WS}+[+-]?[0-9]{1,10}(?:\\.0*)?${WS}+obj(?![^\\0\\t\\n\\f\\r ()<>\\[\\]{}/%])`,
  "g",
);
const OBJECT_TOKEN = /[(%<>]|endobj|stream/g;
/** An object number at the end of a word ("4", "+4", "4.0"; "x4" too, since a reader can start at the 4). */
const NUMBER_TAIL = /(?:^|[^0-9.+])(\+?(\d{1,20})(?:\.0*)?)$/;
const GENERATION_WORD = /^[+-]?\d{1,10}(?:\.0*)?$/;

/**
 * Stepping over white space and comments, for words that readers allow comments between. A
 * comment runs to the end of its line; the line ends are listed once, on first need, and found
 * by binary search.
 */
function gapTools(s) {
  /** @type {number[] | null} */
  let ends = null;
  /** The first line end at or after `q`, or the end of the text. */
  const lineEnd = (q) => {
    if (!ends) {
      ends = [];
      for (let i = s.indexOf("\n"); i !== -1; i = s.indexOf("\n", i + 1)) ends.push(i);
      const lf = ends.length;
      for (let i = s.indexOf("\r"); i !== -1; i = s.indexOf("\r", i + 1)) ends.push(i);
      if (lf && ends.length > lf) ends.sort((a, b) => a - b);
    }
    let lo = 0;
    let hi = ends.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (ends[mid] < q) lo = mid + 1;
      else hi = mid;
    }
    return lo < ends.length ? ends[lo] : s.length;
  };
  /**
   * A function that gives the position after the white space and comments starting at a
   * position. It remembers its last walk: a comment that starts inside it ends on the same line,
   * so it is answered at once, and many comments on one long line cost one walk.
   */
  const skipper = () => {
    let lastFrom = -1;
    let lastTo = -1;
    return (from) => {
      if (s.charCodeAt(from) === 37 && from >= lastFrom && from < lastTo) return lastTo;
      let p = from;
      for (;;) {
        const c = s.charCodeAt(p);
        if (isSpace(c)) p++;
        else if (c === 37) p = lineEnd(p);
        else break;
      }
      lastFrom = from;
      lastTo = p;
      return p;
    };
  };
  return { lineEnd, skipper };
}

/** The word of digits, "." and signs that ends just before `end`, read backwards: [start, word]. */
function wordBefore(s, end) {
  let k = end;
  while (k > 0 && k > end - 40) {
    const c = s.charCodeAt(k - 1);
    if ((c >= 48 && c <= 57) || c === 46 || c === 43 || c === 45) k--;
    else break;
  }
  return [k, s.slice(k, end)];
}

/** A digit or "." followed (after white space) by a comment: where a header with a comment in it can be. */
const COMMENT_AFTER_NUMBER = /[0-9.][\0\t\n\f\r ]*%/g;
/** At most this many object numbers may claim one object body; more makes the scan incomplete. */
const MAX_NUMBERS_PER_BODY = 64;

/**
 * Every object header, in file order: `starts` (where it begins), `bodies` (where the object's
 * body begins) and `nums` (the object number). Readers skip comments between the words of a
 * header ("4 0 %note\nobj"), so headers are found with and without them. Linear in the length
 * of the text. `crowded` is true when some body could be claimed by too many numbers, and
 * `xrefUnread` when a cross-reference section could not be read in full (see xrefHeaders).
 */
function findHeaders(s, tools) {
  const starts = [];
  const bodies = [];
  const nums = [];
  OBJECT_HEADER.lastIndex = 0;
  for (let m = OBJECT_HEADER.exec(s); m; m = OBJECT_HEADER.exec(s)) {
    starts.push(m.index);
    bodies.push(m.index + m[0].length);
    nums.push(Number(m[1]));
  }
  const skipComment = tools.skipper();
  const skipGap = tools.skipper();
  const objAt = (p) => (s.startsWith("obj", p) && !isRegular(s.charCodeAt(p + 3)) ? p + 3 : -1);
  /** The object number that ends at `end`: [start, number], or null. */
  const numberBefore = (end) => {
    const [wordStart, word] = wordBefore(s, end);
    const m = NUMBER_TAIL.exec(word);
    return m ? [wordStart + word.length - m[1].length, Number(m[2])] : null;
  };
  /** Where the body starts when a generation, a gap and "obj" begin at `p`; -1 when they do not. */
  const continuation = new Map();
  const genThenObj = (p) => {
    let body = continuation.get(p);
    if (body === undefined) {
      const [genStart, gen] = wordAt(s, p);
      body = -1;
      if (genStart !== -1 && GENERATION_WORD.test(gen)) {
        const gap = skipGap(genStart + gen.length);
        if (gap > genStart + gen.length) body = objAt(gap);
      }
      continuation.set(p, body);
    }
    return body;
  };
  const extra = [];
  const perBody = new Map();
  let crowded = false;
  const add = (start, body, num) => {
    const n = (perBody.get(body) || 0) + 1;
    if (n > MAX_NUMBERS_PER_BODY) {
      crowded = true;
      return;
    }
    perBody.set(body, n);
    extra.push([start, body, num]);
  };
  // Headers that the cross-reference sections point to, read the way readers read them there.
  const xref = xrefHeaders(s, starts);
  for (const [start, body, num] of xref.found) add(start, body, num);
  COMMENT_AFTER_NUMBER.lastIndex = 0;
  for (let m = COMMENT_AFTER_NUMBER.exec(s); m; m = COMMENT_AFTER_NUMBER.exec(s)) {
    const pct = m.index + m[0].length - 1;
    const wordEnd = m.index + 1;
    const after = skipComment(pct);
    // 1. The comment follows the number: "4 %c\n0 obj".
    const viaNumber = genThenObj(after);
    // 2. The comment follows the generation, which follows the number after white space: "4 0 %c\nobj".
    const viaGeneration = objAt(after);
    if (viaNumber === -1 && viaGeneration === -1) {
      // Every comment that starts later on this line ends at the same place: none of them can do better.
      COMMENT_AFTER_NUMBER.lastIndex = Math.max(COMMENT_AFTER_NUMBER.lastIndex, tools.lineEnd(pct));
      continue;
    }
    if (viaNumber !== -1) {
      const num = numberBefore(wordEnd);
      if (num) add(num[0], viaNumber, num[1]);
    }
    if (viaGeneration !== -1) {
      const [genStart, gen] = wordBefore(s, wordEnd);
      if (GENERATION_WORD.test(gen) && genStart > 0 && isSpace(s.charCodeAt(genStart - 1))) {
        let j = genStart;
        while (j > 0 && isSpace(s.charCodeAt(j - 1))) j--;
        const num = numberBefore(j);
        if (num) add(num[0], viaGeneration, num[1]);
      }
    }
  }
  const xrefUnread = xref.unread;
  if (!extra.length) return { starts, bodies, nums, crowded, xrefUnread };
  const all = starts.map((start, k) => [start, bodies[k], nums[k]]).concat(extra);
  all.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = { starts: [], bodies: [], nums: [], crowded, xrefUnread };
  for (const [start, body, num] of all) {
    const last = out.starts.length - 1;
    if (last >= 0 && out.starts[last] === start && out.bodies[last] === body) continue;
    out.starts.push(start);
    out.bodies.push(body);
    out.nums.push(num);
  }
  return out;
}

/** The word of digits, "." and signs that starts at `p`: [p, word], or [-1, ""] when there is none. */
function wordAt(s, p) {
  let e = p;
  while (e < s.length && e < p + 40) {
    const c = s.charCodeAt(e);
    if ((c >= 48 && c <= 57) || c === 46 || c === 43 || c === 45) e++;
    else break;
  }
  return e > p ? [p, s.slice(p, e)] : [-1, ""];
}

/**
 * At most this many objects are taken out of the file's object streams, all streams together.
 * A reader opens an object stream only when it needs an object in it; this tool opens every
 * one, so a stream claiming millions of tiny objects would otherwise make it slow.
 */
const MAX_OBJECT_STREAM_OBJECTS = 1_000_000;

/** At most this many cross-reference sections, and object positions in them, are read. */
const MAX_XREF_SECTIONS = 10000;
const MAX_XREF_POSITIONS = 4_000_000;
/** Filters that readers undo but this tool does not; a section behind one is not read. */
const FILTERS_NOT_READ = new Set([
  "LZWDecode", "LZW", "RunLengthDecode", "RL", "DCTDecode", "DCT", "JPXDecode", "JPX",
  "CCITTFaxDecode", "CCF", "JBIG2Decode", "BrotliDecode",
]);

/**
 * Object headers that the file's cross-reference sections point to. A reader reads the header
 * at such a position with its full number rules (see readNumber), so "4 .0 obj", "+4 0- obj"
 * and "4 0 %c\nobj" are headers to it; each in-use entry is read at its position the same way
 * and kept when it gives the entry's own number and generation. Sections are taken from where
 * readers look: every "startxref", the end of the first object (a linearized file's first
 * section), /Prev and /XRefStm, and every object that names /XRef (readers read those when they
 * rebuild a damaged file). `unread` is true when a section could not be read in full: a filter
 * or predictor this tool does not undo, or the work limit.
 * @param {string} s latin1 text
 * @param {number[]} objectStarts where the headers found by pattern start, in file order
 * @returns {{ found: Array<[number, number, number]>, unread: boolean }} found: [start, body, num]
 */
function xrefHeaders(s, objectStarts) {
  /** @type {Array<[number, number, number]>} */
  const found = [];
  let unread = false;
  const work = { left: s.length * 4 + 1048576, decoded: 0 };
  // White space and comments, walked directly: few positions start in a comment, and every
  // walk is charged to `work`.
  const skip = (p) => {
    for (;;) {
      const c = s.charCodeAt(p);
      if (CHAR_CLASS[c] === 1) p++;
      else if (c === 37) {
        let d = s.charCodeAt(++p);
        while (d === d && d !== 10 && d !== 13) d = s.charCodeAt(++p);
      } else return p;
    }
  };
  const next = (i) => {
    const t = tokenAt(s, i, skip);
    work.left -= Math.max(1, t.end - i);
    return t;
  };
  const isInt = (t) => t.kind === "number" && Number.isInteger(t.value);
  // Positions count from "%PDF-" when it is in the first 1024 bytes, as readers count them.
  const signature = s.indexOf("%PDF-");
  const base = signature !== -1 && signature + 5 <= 1024 ? signature : 0;
  const isLineSpace = (c) => c === 32 || c === 9 || c === 13 || c === 10;

  /** @type {number[]} section positions, counted from `base` */
  const queue = [];
  for (let at = s.indexOf("startxref"); at !== -1; at = s.indexOf("startxref", at + 9)) {
    let p = at + 9;
    while (isLineSpace(s.charCodeAt(p))) p++;
    const from = p;
    for (let c = s.charCodeAt(p); c >= 0x20 && c <= 0x39; c = s.charCodeAt(++p));
    const value = parseInt(s.slice(from, p), 10);
    queue.push(Number.isNaN(value) ? 0 : value);
  }
  const firstEnd = s.indexOf("endobj", base);
  if (firstEnd !== -1 && firstEnd + 6 <= base + 1024) {
    let p = firstEnd + 6;
    while (isLineSpace(s.charCodeAt(p))) p++;
    queue.push(p - base);
  }
  for (let at = s.indexOf("/XRef"); at !== -1; at = s.indexOf("/XRef", at + 5)) {
    if (!(s.charCodeAt(at + 5) < 64)) continue;
    let lo = 0;
    let hi = objectStarts.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (objectStarts[mid] <= at) lo = mid + 1;
      else hi = mid;
    }
    if (lo > 0) queue.push(objectStarts[lo - 1] - base);
  }

  /** Header found at each position already read: [number, generation, start, body] or null. */
  const lexed = new Map();
  const consider = (num, gen, offset) => {
    // Readers never fetch an entry whose position is 0.
    if (offset <= 0 || base + offset >= s.length) return;
    const at = base + offset;
    let header = lexed.get(at);
    if (header === undefined) {
      if (lexed.size >= MAX_XREF_POSITIONS) {
        unread = true;
        return;
      }
      header = null;
      const a = next(at);
      if (a.kind === "number") {
        const b = next(a.end);
        if (b.kind === "number") {
          const word = next(b.end);
          if (word.kind === "word" && word.value === "obj") header = [a.value, b.value, a.start, word.end];
        }
      }
      lexed.set(at, header);
    }
    if (header && header[0] === num && header[1] === gen) found.push([header[2], header[3], num]);
  };

  /** /Prev (a number, or the object number of a reference) and /XRefStm of a section's dictionary. */
  const follow = (bare) => {
    for (const m of bare.matchAll(/\/(?:Prev|XRefStm)(?=[\s()<>[\]{}/%]|$)\s*(\d{1,20})(?![\d.])/g)) queue.push(Number(m[1]));
  };

  const readTable = (from) => {
    let t = next(from);
    while (!(t.kind === "word" && t.value === "trailer")) {
      if (!isInt(t)) return;
      let first = t.value;
      const count = next(t.end);
      if (!isInt(count)) return;
      let p = count.end;
      for (let i = 0; i < count.value; i++) {
        if (work.left <= 0) {
          unread = true;
          return;
        }
        const offset = next(p);
        const gen = next(offset.end);
        const type = next(gen.end);
        if (!isInt(offset) || !isInt(gen) || type.kind !== "word" || (type.value !== "f" && type.value !== "n")) return;
        if (i === 0 && type.value === "f" && first === 1) first = 0;
        if (type.value === "n") consider(first + i, gen.value, offset.value);
        p = type.end;
      }
      t = next(p);
    }
    const open = next(t.end);
    if (open.kind !== "<<") return;
    const end = dictionaryEnd(s, open.start, s.length);
    work.left -= end - open.start;
    follow(bareText(s.slice(open.start, end)).bare);
  };

  const readStreamSection = (from) => {
    const gen = next(from);
    if (!isInt(gen)) return;
    const word = next(gen.end);
    if (word.kind !== "word" || word.value !== "obj") return;
    const open = next(word.end);
    if (open.kind !== "<<") return;
    // Readers take a section here only when the object is a stream.
    const end = dictionaryEnd(s, open.start, s.length);
    work.left -= end - open.start;
    const keyword = next(end);
    if (keyword.kind !== "word" || keyword.value !== "stream") return;
    const bare = bareText(s.slice(open.start, end)).bare;
    follow(bare);
    // A key written twice counts with its last value, as readers take it.
    const lastNumbers = (key) => {
      let list = null;
      for (const m of bare.matchAll(new RegExp(`/${key}${NAME_END}\\s*\\[([^\\]]*)\\]`, "g"))) list = m[1];
      return list === null ? null : list.trim().split(/\s+/).filter(Boolean).map(Number);
    };
    // Readers check /W and the first range before they read any data.
    const widths = lastNumbers("W");
    if (!widths || widths.length < 3 || !widths.slice(0, 3).every(Number.isInteger)) return;
    const [typeWidth, offsetWidth, genWidth] = widths;
    let ranges = lastNumbers("Index");
    if (!ranges) {
      const size = [...bare.matchAll(/\/Size(?=[\s()<>[\]{}/%]|$)\s*(\d{1,20})(?![\d.])/g)].pop();
      ranges = [0, size ? Number(size[1]) : NaN];
    }
    if (!Number.isInteger(ranges[0]) || !Number.isInteger(ranges[1])) return;
    // Entries that hold nothing all say "position 0", which readers never fetch.
    if (offsetWidth <= 0) return;
    // The data starts after the line end that follows "stream".
    let dataStart = keyword.end;
    for (;;) {
      const c = s.charCodeAt(dataStart);
      if (c !== c) break;
      dataStart++;
      if (c === 10) break;
      if (c === 13) {
        if (s.charCodeAt(dataStart) === 10) dataStart++;
        break;
      }
    }
    const dict = { bare };
    // The data ends at its /Length when "endstream" follows there, else at the first "endstream".
    const length = ownEntries(dict).match(/\/Length\s+(\d{1,12})(?![\d.]|\s+\d{1,20}\s+R\b)/);
    let dataEnd = -1;
    if (length) {
      const guess = dataStart + Number(length[1]);
      if (s.slice(guess, guess + 32).includes("endstream")) dataEnd = guess;
    }
    if (dataEnd === -1) {
      const k = s.indexOf("endstream", dataStart);
      dataEnd = k === -1 ? s.length : k;
      if (s[dataEnd - 1] === "\n") dataEnd--;
      if (s[dataEnd - 1] === "\r") dataEnd--;
      dataEnd = Math.max(dataEnd, dataStart);
    }
    if (dataEnd - dataStart > work.left) {
      unread = true;
      return;
    }
    work.left -= dataEnd - dataStart;
    let data = Buffer.from(s.slice(dataStart, dataEnd), "latin1");
    const filters = filterOf(dict, new Map());
    const params = paramsOf(dict, new Map(), filters.length);
    for (let k = 0; k < filters.length; k++) {
      const decode = DECODERS.get(filters[k]);
      if (!decode) {
        // Readers pass data through a filter they do not know.
        if (!FILTERS_NOT_READ.has(filters[k]) && filters[k] !== "?") continue;
        unread = true;
        return;
      }
      if (work.decoded >= MAX_TOTAL_DECODED_BYTES) {
        unread = true;
        return;
      }
      try {
        data = decode(data, MAX_OBJECT_STREAM_BYTES);
        if (data && PREDICTED_FILTERS.has(filters[k]) && params[k]) data = unpredict(data, params[k], MAX_OBJECT_STREAM_BYTES);
      } catch {
        data = null;
      }
      if (!data) {
        unread = true;
        return;
      }
      work.decoded += data.byteLength;
    }
    let p = 0;
    const field = (width) => {
      let value = 0;
      for (let j = 0; j < width; j++) {
        if (p >= data.length) return null;
        value = (value << 8) | data[p++];
      }
      return value;
    };
    for (let r = 0; r < ranges.length; r += 2) {
      const first = ranges[r];
      const n = ranges[r + 1];
      if (!Number.isInteger(first) || !Number.isInteger(n)) return;
      for (let i = 0; i < n; i++) {
        if (--work.left <= 0) {
          unread = true;
          return;
        }
        let type = field(typeWidth);
        const offset = field(offsetWidth);
        const generation = field(genWidth);
        if (type === null || offset === null || generation === null) return;
        if (typeWidth === 0) type = 1;
        if (type === 1) consider(first + i, generation, offset);
        else if (type !== 0 && type !== 2) return;
      }
    }
  };

  const seen = new Set();
  for (let q = 0; q < queue.length; q++) {
    const position = queue[q];
    if (!Number.isInteger(position) || position < 0 || base + position >= s.length || seen.has(position)) continue;
    if (seen.size >= MAX_XREF_SECTIONS || work.left <= 0) {
      unread = true;
      break;
    }
    seen.add(position);
    const first = next(base + position);
    if (first.kind === "word" && first.value === "xref") readTable(first.end);
    else if (isInt(first)) readStreamSection(first.end);
  }
  if (work.left <= 0) unread = true;
  return { found, unread };
}

/** Every "trailer" keyword followed (after white space and comments) by "<<": [keyword, "<<"]. */
function findTrailers(s, skip) {
  const out = [];
  for (let at = s.indexOf("trailer"); at !== -1; at = s.indexOf("trailer", at + 7)) {
    if (at > 0 && isRegular(s.charCodeAt(at - 1))) continue;
    const open = skip(at + 7);
    if (s.charCodeAt(open) === 60 && s.charCodeAt(open + 1) === 60) out.push([at, open]);
  }
  return out;
}

/**
 * Where the object whose body starts at `from` stops: at its "endobj", at the "stream" keyword
 * after its dictionary, or at the next object header. Strings and comments are stepped over,
 * so "endobj" or "12 0 obj" inside a title does not end the object. A string or comment that
 * runs past the next header is followed to its end while `budget.left` lasts, and the headers
 * inside it are reported through `onInside`.
 * @returns {{ end: number, tail: number | null, stream: { dataStart: number, altStart: number } | null }}
 */
function objectEnd(s, from, nextHeader, budget, onInside) {
  let base = from;
  let soft = nextHeader(from);
  let seg = s.slice(base, soft);
  let rel = 0;
  let depth = 0;
  let sawDictionary = false;
  const cut = () => ({ end: soft, tail: null, stream: null });
  /** A search that ran to `limit` and found no end: charge what it read past the next header, so it is not repeated. */
  const gaveUp = (limit) => {
    budget.left -= Math.min(budget.left, Math.max(0, limit - soft));
    return cut();
  };
  /** Continue after a string or comment that started at `j` and ends at `e`. False when it may not be followed. */
  const jump = (j, e) => {
    if (e <= soft) {
      rel = e - base;
      return true;
    }
    if (e - soft > budget.left) return false;
    budget.left -= e - soft;
    onInside(j, e);
    base = e;
    soft = nextHeader(e);
    seg = s.slice(base, soft);
    rel = 0;
    return true;
  };
  for (;;) {
    OBJECT_TOKEN.lastIndex = rel;
    const m = OBJECT_TOKEN.exec(seg);
    if (!m) return cut();
    const j = base + m.index;
    const token = m[0];
    const limit = Math.min(s.length, soft + budget.left);
    if (token === "%") {
      let e = j;
      while (e < limit && s.charCodeAt(e) !== 10 && s.charCodeAt(e) !== 13) e++;
      if (e === limit && limit < s.length) return gaveUp(limit);
      if (!jump(j, e)) return cut();
    } else if (token === "(") {
      const e = skipLiteral(s, j, limit);
      if (e === -1) return gaveUp(limit);
      if (!jump(j, e)) return cut();
    } else if (token === "<") {
      if (s.charCodeAt(j + 1) === 60) {
        depth++;
        sawDictionary = true;
        rel = j + 2 - base;
        continue;
      }
      // A hex string runs to the first ">". With none left in the file, "<" is plain text.
      const e = j >= budget.noHexEndFrom ? -1 : findByte(s, 62, j + 1, limit);
      if (e === -1) {
        if (limit === s.length) budget.noHexEndFrom = Math.min(budget.noHexEndFrom, j);
        else if (j < budget.noHexEndFrom) return gaveUp(limit);
        rel = j + 1 - base;
      } else if (!jump(j, e + 1)) return cut();
    } else if (token === ">") {
      const pair = s.charCodeAt(j + 1) === 62;
      if (pair && depth > 0) depth--;
      rel = j + (pair ? 2 : 1) - base;
    } else {
      // "endobj" or "stream": a keyword only when it stands alone. "endstream", /Mystream and the
      // names /stream and /endobj do not count.
      const before = j > from ? s.charCodeAt(j - 1) : 32;
      const alone = before !== 47 && !isRegular(before) && !isRegular(s.charCodeAt(j + 6));
      if (alone && token === "endobj") return { end: j, tail: j + 6, stream: null };
      if (alone && sawDictionary && depth === 0) {
        // Data starts after the line end that follows "stream". Readers disagree when other
        // bytes come first: some skip to the next line, some start at once. Both are kept.
        const direct = j + 6;
        let d = direct;
        if (s.charCodeAt(d) === 13 && s.charCodeAt(d + 1) === 10) d += 2;
        else if (s.charCodeAt(d) === 10 || s.charCodeAt(d) === 13) d += 1;
        else {
          let e = d;
          const stop = Math.min(s.length, d + 256);
          while (e < stop && s.charCodeAt(e) !== 10 && s.charCodeAt(e) !== 13) e++;
          if (e < stop) d = e + (s.charCodeAt(e) === 13 && s.charCodeAt(e + 1) === 10 ? 2 : 1);
        }
        return { end: j, tail: null, stream: { dataStart: d, altStart: direct } };
      }
      rel = j + 6 - base;
    }
  }
}

/**
 * Every indirect object of the file, in file order, with the text between objects (trailers).
 * All bytes are searched for object headers, also inside stream data and strings, so neither
 * a wrong /Length nor a string can hide an object. An object ends at "endobj", at its stream,
 * or at the next object header. An entry found inside a string or comment of another object
 * is marked `inside`: it is searched like any other, but its values are not reported as data.
 * @param {string} latin1
 */
function scanObjects(latin1) {
  /** @type {Array<{ num: number, src: string, gap?: boolean, inside?: boolean, stream?: { dataStart: number, altStart: number, limit: number } }>} */
  const entries = [];
  const tools = gapTools(latin1);
  const { starts, bodies, nums, crowded, xrefUnread } = findHeaders(latin1, tools);
  /** Index into `starts` of the first header at or after `pos`. */
  const headerIndex = (pos) => {
    let lo = 0;
    let hi = starts.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (starts[mid] < pos) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  };
  const nextHeader = (pos) => {
    const k = headerIndex(pos);
    return k < starts.length ? starts[k] : latin1.length;
  };
  const inside = new Uint8Array(starts.length);
  const onInside = (from, to) => {
    for (let k = headerIndex(from); k < starts.length && starts[k] < to; k++) inside[k] = 1;
  };
  // How far strings and comments may be followed past the next header, in total: keeps the scan linear.
  const budget = { left: latin1.length * 2 + 65536, noHexEndFrom: Infinity };
  // An entry found inside another object's string can end at the same "endobj": the text after it is kept once.
  const gapStarts = new Set();
  /** [from, to) of every text between objects, to tell which trailers are already in one. */
  const gaps = [];
  const addGap = (from, to) => {
    if (gapStarts.has(from)) return;
    gapStarts.add(from);
    gaps.push([from, to]);
    entries.push({ num: -1, gap: true, src: latin1.slice(from, to), pos: from });
  };
  for (let k = 0; k < starts.length; k++) {
    const from = bodies[k];
    const found = objectEnd(latin1, from, nextHeader, budget, onInside);
    const entry = { num: nums[k], src: latin1.slice(from, found.end), pos: from };
    if (inside[k]) entry.inside = true;
    entries.push(entry);
    if (found.stream) {
      const limit = nextHeader(found.stream.dataStart);
      entry.stream = { ...found.stream, limit };
      // The text after a stream starts where its data really ends, never at a later "endstream"
      // (a comment or string can spell one out).
      const close = streamClose(latin1, entry.src, found.stream.dataStart, limit);
      if (close !== -1) addGap(close, limit);
    } else if (found.tail !== null) {
      addGap(found.tail, nextHeader(found.tail));
    }
  }
  // Readers reach a trailer through "startxref", wherever it sits, also inside what looks like
  // stream data or a string. Every trailer that is not already in the text between objects is
  // kept as such text too, so its /Info and /Encrypt are read.
  gaps.sort((a, b) => a[0] - b[0]);
  const covered = [];
  for (const [from, to] of gaps) {
    const last = covered[covered.length - 1];
    if (last && from <= last[1]) last[1] = Math.max(last[1], to);
    else covered.push([from, to]);
  }
  const inGap = (pos) => {
    let lo = 0;
    let hi = covered.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (covered[mid][0] <= pos) lo = mid + 1;
      else hi = mid;
    }
    return lo > 0 && pos < covered[lo - 1][1];
  };
  const trailers = findTrailers(latin1, tools.skipper());
  for (let t = 0; t < trailers.length; t++) {
    const [at, open] = trailers[t];
    if (inGap(at)) continue;
    // Each walk stops at the next trailer or object header, so all of them together stay linear.
    const stop = Math.min(t + 1 < trailers.length ? trailers[t + 1][0] : latin1.length, nextHeader(open), open + 65536);
    entries.push({ num: -1, gap: true, src: latin1.slice(at, dictionaryEnd(latin1, open, stop)), pos: at });
  }
  // File order: the last Info dictionary in the file is the current one.
  entries.sort((a, b) => a.pos - b.pos);
  return { entries, crowded, xrefUnread };
}

/**
 * End of the "endstream" keyword that closes a stream whose data starts at `dataStart`: the one
 * right after its /Length when that is where one stands, else the first one. -1 when there is
 * none before `limit`. `dict` is the stream's dictionary as written.
 */
function streamClose(s, dict, dataStart, limit) {
  const direct = canonicalNumbers(dict).match(/\/Length\s+(\d{1,12})(?![\d.]|\s+\d{1,20}\s+R\b)/);
  if (direct) {
    const guess = dataStart + Number(direct[1]);
    if (guess < limit) {
      const k = s.slice(guess, Math.min(guess + 32, limit)).indexOf("endstream");
      if (k !== -1) return guess + k + 9;
    }
  }
  const k = s.slice(dataStart, limit).indexOf("endstream");
  return k === -1 ? -1 : dataStart + k + 9;
}

/** Position just after the ">>" that closes the dictionary opening at `i` (raw text), or `limit`. */
function dictionaryEnd(s, i, limit) {
  let depth = 0;
  for (let j = i; j < limit; j++) {
    const c = s.charCodeAt(j);
    if (c === 40) {
      const e = skipLiteral(s, j, limit);
      if (e === -1) return limit;
      j = e - 1;
    } else if (c === 37) {
      while (j < limit && s.charCodeAt(j) !== 10 && s.charCodeAt(j) !== 13) j++;
    } else if (c === 60) {
      if (s.charCodeAt(j + 1) === 60) {
        depth++;
        j++;
      } else {
        const e = findByte(s, 62, j + 1, limit);
        if (e === -1) return limit;
        j = e;
      }
    } else if (c === 62 && s.charCodeAt(j + 1) === 62) {
      j++;
      if (--depth === 0) return j + 1;
    }
  }
  return limit;
}

/** The whole number an object holds (a stream's /Length is often written as its own object), or null. */
function numberIn(obj) {
  if (obj.number === undefined) {
    const m = /^\s*\+?(\d{1,12})\s*$/.exec(obj.bare.length > 64 ? "" : obj.bare);
    obj.number = m ? Number(m[1]) : null;
  }
  return obj.number;
}

const entryValuePatterns = new Map();
/** `/key` followed by a reference (capture 1) or by a value written in place (capture 2). */
function entryValue(key, value) {
  const id = `${key} ${value}`;
  let re = entryValuePatterns.get(id);
  if (!re) entryValuePatterns.set(id, (re = new RegExp(`/${key}${NAME_END}\\s*(?:${REF}|${value})`)));
  return re;
}

/**
 * A whole number under `key` in a dictionary's own entries: written in place (readers accept a
 * "+" sign) or held by the object a reference points to. Null when there is none or it cannot be found.
 */
function intEntry(own, key, map) {
  const m = own.match(entryValue(key, "\\+?(\\d{1,12})\\b"));
  if (!m) return null;
  if (m[2] !== undefined) return Number(m[2]);
  const target = map.get(Number(m[1]));
  return target ? numberIn(target) : null;
}

/** The name under `key` ("ObjStm" for /Type /ObjStm), written in place or held by the object a reference points to, or null. */
function nameEntry(own, key, map) {
  const m = own.match(entryValue(key, "/([^\\s()<>\\[\\]{}/%]{1,127})"));
  if (!m) return null;
  if (m[2] !== undefined) return m[2];
  const target = map.get(Number(m[1]));
  const held = target && /^\s*\/([^\s()<>[\]{}/%]{1,127})\s*$/.exec(target.bare.length > 256 ? "" : target.bare);
  return held ? held[1] : null;
}

/** Where a stream's data ends: at its /Length when "endstream" really follows, else at the first "endstream". */
function streamEnd(latin1, obj, latest, dataStart = obj.stream.dataStart) {
  const { limit } = obj.stream;
  let length = null;
  const own = ownEntries(obj);
  const direct = own.match(/\/Length\s+(\d{1,12})(?![\d.]|\s+\d{1,20}\s+R\b)/);
  const viaRef = own.match(new RegExp(`/Length\\s+${REF}`));
  if (direct) {
    length = Number(direct[1]);
  } else if (viaRef) {
    const target = latest.get(Number(viaRef[1]));
    if (target) length = numberIn(target);
  }
  if (length !== null) {
    const guess = dataStart + length;
    if (latin1.slice(guess, guess + 32).includes("endstream")) return guess;
  }
  const found = latin1.slice(dataStart, limit).indexOf("endstream");
  let end = found === -1 ? limit : dataStart + found;
  if (latin1[end - 1] === "\n") end--;
  if (latin1[end - 1] === "\r") end--;
  return Math.max(end, dataStart);
}

/**
 * A dictionary's own entries: its text with every nested dictionary taken out, so /Filter or
 * /Length inside /DecodeParms is not read as the stream's own.
 */
function ownEntries(obj) {
  if (obj.own === undefined) {
    const s = obj.bare;
    const parts = [];
    let depth = 0;
    let from = 0;
    for (let j = 0; j + 1 < s.length; j++) {
      const c = s.charCodeAt(j);
      if (c === 60 && s.charCodeAt(j + 1) === 60) {
        if (depth === 1) parts.push(s.slice(from, j), " ");
        depth++;
        j++;
        if (depth === 1) from = j + 1;
      } else if (c === 62 && s.charCodeAt(j + 1) === 62 && depth > 0) {
        depth--;
        j++;
        if (depth === 1) from = j + 1;
        else if (depth === 0) {
          parts.push(s.slice(from, j - 1));
          from = s.length;
          break;
        }
      }
    }
    if (depth === 1) parts.push(s.slice(from));
    obj.own = parts.join("");
  }
  return obj.own;
}

/** The error a decoder throws when its output would pass the limit, as zlib does. */
function tooLarge() {
  return Object.assign(new Error("decoded data is over the limit"), { code: "ERR_BUFFER_TOO_LARGE" });
}

const isPdfWhiteSpace = (c) => c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32;

/**
 * ASCII85Decode (ISO 32000-1, 7.4.3). Null when the data is not valid ASCII85, so the stream
 * is reported as not read and never guessed at. A "z" stands for four zero bytes.
 */
function decodeAscii85(data, max) {
  const out = Buffer.allocUnsafe(Math.min(max, data.length * 4) + 4);
  let n = 0;
  let group = 0;
  let count = 0;
  for (let i = 0; i <= data.length; i++) {
    const c = i < data.length ? data[i] : 0x7e;
    if (c === 0x7e) {
      // "~>" ends the data (the end of the stream is read as the same thing). A lone last
      // digit stands for no byte; readers drop it.
      if (count > 1) {
        for (let k = count; k < 5; k++) group = group * 85 + 84;
        if (group > 0xffffffff) return null;
        if (n + count - 1 > max) throw tooLarge();
        for (let k = 0; k < count - 1; k++) out[n++] = (group >>> (24 - 8 * k)) & 255;
      }
      return out.subarray(0, n);
    }
    if (isPdfWhiteSpace(c)) continue;
    if (c === 0x7a && count === 0) {
      if (n + 4 > max) throw tooLarge();
      out.fill(0, n, n + 4);
      n += 4;
      continue;
    }
    if (c < 0x21 || c > 0x75) return null;
    group = group * 85 + (c - 0x21);
    if (++count === 5) {
      if (group > 0xffffffff) return null;
      if (n + 4 > max) throw tooLarge();
      out.writeUInt32BE(group, n);
      n += 4;
      group = 0;
      count = 0;
    }
  }
  return null;
}

/** ASCIIHexDecode (ISO 32000-1, 7.4.2). Null when a byte is neither a hex digit, white space nor the ">" that ends the data. */
function decodeAsciiHex(data, max) {
  const out = Buffer.allocUnsafe(Math.min(max, (data.length >> 1) + 1));
  let n = 0;
  let high = -1;
  for (let i = 0; i < data.length; i++) {
    const c = data[i];
    if (c === 0x3e) break;
    if (isPdfWhiteSpace(c)) continue;
    const lower = c | 32;
    const v = c >= 48 && c <= 57 ? c - 48 : lower >= 97 && lower <= 102 ? lower - 87 : -1;
    if (v < 0) return null;
    if (high < 0) {
      high = v;
      continue;
    }
    if (n >= max) throw tooLarge();
    out[n++] = high * 16 + v;
    high = -1;
  }
  if (high >= 0) {
    if (n >= max) throw tooLarge();
    out[n++] = high * 16;
  }
  return out.subarray(0, n);
}

/** The filters this tool can undo, by their full and short names. A Map, so a name from the file never reaches an object's own keys. */
const DECODERS = new Map([
  ["FlateDecode", (data, max) => inflateSync(data, { maxOutputLength: max })],
  ["Fl", (data, max) => inflateSync(data, { maxOutputLength: max })],
  ["ASCII85Decode", decodeAscii85],
  ["A85", decodeAscii85],
  ["ASCIIHexDecode", decodeAsciiHex],
  ["AHx", decodeAsciiHex],
]);

/** Filters whose data readers run through a predictor when /DecodeParms asks for one. */
const PREDICTED_FILTERS = new Set(["FlateDecode", "Fl"]);

/**
 * Undoes a PNG (10 to 15) or TIFF (2) predictor (ISO 32000-1, 7.4.4.4) the way readers do: a
 * short last row is filled up with zeros, and an unknown PNG row type ends the data there.
 * Null for settings that this tool does not read (TIFF other than 8 bits, or no row size).
 * @param {Buffer} data
 * @param {{ predictor: number, colors: number, bits: number, columns: number }} p
 */
function unpredict(data, p, max) {
  if (!(p.predictor > 1)) return data;
  const pixBytes = (p.colors * p.bits + 7) >> 3;
  const rowBytes = (p.columns * p.colors * p.bits + 7) >> 3;
  if (!(rowBytes > 0 && pixBytes > 0) || rowBytes > max) return null;
  if (p.predictor === 2) {
    if (p.bits !== 8) return null;
    const rows = Math.ceil(data.length / rowBytes);
    if (rows * rowBytes > max) throw tooLarge();
    const out = Buffer.alloc(rows * rowBytes);
    data.copy(out);
    for (let row = 0; row < out.length; row += rowBytes) {
      for (let i = row + p.colors; i < row + rowBytes; i++) out[i] = (out[i] + out[i - p.colors]) & 255;
    }
    return out;
  }
  if (p.predictor < 10 || p.predictor > 15) return null;
  const rows = Math.ceil(data.length / (rowBytes + 1));
  if (rows * rowBytes > max) throw tooLarge();
  const out = Buffer.alloc(rows * rowBytes);
  let src = 0;
  for (let r = 0; r < rows; r++) {
    const type = data[src++];
    const at = r * rowBytes;
    const take = Math.min(rowBytes, data.length - src);
    if (take <= 0 || type > 4) return out.subarray(0, at);
    for (let i = 0; i < take; i++) {
      const raw = data[src + i];
      const left = i >= pixBytes ? out[at + i - pixBytes] : 0;
      const up = r > 0 ? out[at - rowBytes + i] : 0;
      let v = raw;
      if (type === 1) v = left + raw;
      else if (type === 2) v = up + raw;
      else if (type === 3) v = ((up + left) >> 1) + raw;
      else if (type === 4) {
        const upLeft = r > 0 && i >= pixBytes ? out[at - rowBytes + i - pixBytes] : 0;
        const guess = left + up - upLeft;
        const pa = Math.abs(guess - left);
        const pb = Math.abs(guess - up);
        const pc = Math.abs(guess - upLeft);
        v = (pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft) + raw;
      }
      out[at + i] = v & 255;
    }
    src += rowBytes;
  }
  return out;
}

/**
 * The predictor settings for each of a stream's `count` filters, or null where there are none.
 * Readers take /DP before /DecodeParms; a dictionary goes with a single filter, a list with a
 * list of filters. Each may be written in place or as a reference.
 */
function paramsOf(obj, latest, count) {
  const out = new Array(count).fill(null);
  if (!count) return out;
  const own = ownEntries(obj);
  const key = new RegExp(`/DP${NAME_END}`).test(own) ? "DP" : "DecodeParms";
  if (!own.includes(`/${key}`)) return out;
  const budget = { left: MAX_DICTIONARY_CHARS * 4 };
  /** The text of a value: a dictionary written in place, or the object a reference points to. */
  const resolve = (text, i) => {
    const ref = new RegExp(`^\\s*${REF}`).exec(text.slice(i, i + 64));
    if (ref) return latest.get(Number(ref[1]))?.bare.trim() ?? "";
    const open = text.indexOf("<<", i);
    if (open === -1 || text.slice(i, open).trim()) return "";
    return dictionaryAt(text, open, budget) ?? "";
  };
  const read = (dict) => {
    const int = (name) => {
      const m = dict.match(new RegExp(`/${name}${NAME_END}\\s*(-?[\\d.]{1,20})(?![\\d.]|\\s+\\d{1,20}\\s+R\\b)`));
      return m ? Number(m[1]) : 0;
    };
    const predictor = int("Predictor") || 1;
    if (predictor <= 1) return null;
    return { predictor, colors: int("Colors") || 1, bits: int("BPC") || int("BitsPerComponent") || 8, columns: int("Columns") || 1 };
  };
  const at = obj.bare.search(new RegExp(`/${key}${NAME_END}`));
  if (at === -1) return out;
  let value = obj.bare.slice(at + key.length + 1);
  const viaRef = new RegExp(`^\\s*${REF}`).exec(value.slice(0, 64));
  if (viaRef) value = latest.get(Number(viaRef[1]))?.bare ?? "";
  const start = value.search(/\S/);
  if (start === -1) return out;
  if (value.startsWith("<<", start)) {
    if (count === 1) out[0] = read(dictionaryAt(value, start, budget) ?? "");
    return out;
  }
  if (value[start] !== "[") return out;
  // A list: one dictionary, reference or null for each filter.
  let i = start + 1;
  for (let k = 0; k < count; k++) {
    while (/\s/.test(value[i] ?? "")) i++;
    if (value[i] === "]" || i >= value.length) break;
    if (value.startsWith("<<", i)) {
      const dict = dictionaryAt(value, i, budget);
      if (!dict) break;
      out[k] = read(dict);
      i += dict.length;
    } else {
      const ref = new RegExp(`^${REF}`).exec(value.slice(i, i + 64));
      if (ref) {
        out[k] = read(resolve(value, i));
        i += ref[0].length;
      } else {
        const word = /^[^\s[\]<>/]*|^\/[^\s[\]<>/]*/.exec(value.slice(i))[0];
        i += Math.max(1, word.length);
      }
    }
  }
  return out;
}

/**
 * A stream's filters, in order. Readers take /F before /Filter: a name, a list, or a reference
 * to an object that holds one; any other value under /F means no filter at all. An entry of a
 * list may itself be a reference to a name; one that does not lead to a name is given as "?",
 * a filter this tool cannot undo, so the stream is reported as not read.
 */
function filterOf(obj, latest) {
  let text = ownEntries(obj);
  const key = new RegExp(`/F${NAME_END}`).test(text) ? "F" : "Filter";
  const viaRef = text.match(new RegExp(`/${key}${NAME_END}\\s*${REF}`));
  if (viaRef) {
    const target = latest.get(Number(viaRef[1]));
    text = target ? `/${key} ${target.bare.slice(0, 300)}` : "";
  }
  const single = text.match(new RegExp(`/${key}${NAME_END}\\s*/(\\w+)`));
  if (single) return [single[1]];
  const list = text.match(new RegExp(`/${key}${NAME_END}\\s*\\[([^\\]]{0,200})\\]`));
  if (list) {
    return [...list[1].matchAll(new RegExp(`/(\\w+)|${REF}`, "g"))].map((x) => {
      if (x[1]) return x[1];
      return /^\/(\w+)$/.exec(latest.get(Number(x[2]))?.bare.trim() ?? "")?.[1] ?? "?";
    });
  }
  return [];
}

/**
 * The dictionary that opens with "<<" at `i` in a bare text, up to its matching ">>". Null
 * when it does not close within MAX_DICTIONARY_CHARS or `budget.left` is used up; each call
 * is charged to the budget, so a file cannot make these walks add up.
 */
function dictionaryAt(bare, i, budget) {
  const stop = Math.min(bare.length - 1, i + MAX_DICTIONARY_CHARS, i + budget.left);
  let depth = 0;
  for (let j = i; j < stop; j++) {
    const c = bare.charCodeAt(j);
    if (c === 60 && bare.charCodeAt(j + 1) === 60) {
      depth++;
      j++;
    } else if (c === 62 && bare.charCodeAt(j + 1) === 62) {
      j++;
      if (--depth === 0) {
        budget.left -= j - i;
        return bare.slice(i, j + 1);
      }
    }
  }
  budget.left -= Math.max(0, stop - i);
  return null;
}

/**
 * The parts of an object to read as annotations or fields: the object itself, or, when it holds
 * several dictionaries that each have a /Subtype or /FT of their own (annotations written in
 * place in an /Annots array), each of those dictionaries. Falls back to the whole object when
 * `budget.left` runs out.
 */
function annotationUnits(obj, budget) {
  const first = obj.bare.search(RE.annotationKey);
  if (first === -1 || obj.bare.slice(first + 3).search(RE.annotationKey) === -1) return [obj];
  const units = [];
  for (let i = obj.bare.indexOf("<<"); i !== -1; i = obj.bare.indexOf("<<", i + 2)) {
    const text = dictionaryAt(obj.bare, i, budget);
    if (text === null) return [obj];
    if (!RE.annotationKey.test(ownEntries({ bare: text }))) continue;
    const open = i;
    units.push({ num: obj.num, bare: text, src: obj.src, at: { get: (k) => obj.at.get(k + open) } });
  }
  return units.length > 1 ? units : [obj];
}

/** Position of the "()" or "<>" mark of an object that holds only a string, or -1. */
function soleString(obj) {
  if (obj.sole === undefined) {
    const only = obj.bare.length > 4096 ? "" : obj.bare.trim();
    obj.sole = only === "()" || only === "<>" ? obj.bare.indexOf(only) : -1;
  }
  return obj.sole;
}

const entryPatterns = new Map();
/**
 * Text strings stored under `key` in an object: a literal, a hex string, or a reference to
 * an object that holds one. Only keys outside strings count.
 */
function* stringEntries(obj, key, latest) {
  let re = entryPatterns.get(key);
  if (!re) {
    const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    re = new RegExp(`/${escaped}${NAME_END}\\s*(?:${REF}|\\(\\)|<>)`, "g");
    if (entryPatterns.size < 500) entryPatterns.set(key, re);
  }
  re.lastIndex = 0;
  for (const m of obj.bare.matchAll(re)) {
    let source = obj;
    let markAt = m.index + m[0].length - 2;
    if (m[1]) {
      source = latest.get(Number(m[1]));
      if (!source) continue;
      markAt = soleString(source);
      if (markAt === -1) continue;
    }
    const srcIndex = source.at.get(markAt);
    if (srcIndex === undefined) continue;
    const bytes = readPdfString(source.src, srcIndex);
    const value = bytes ? cleanValue(decodeTextBytes(bytes)) : "";
    if (value) yield value;
  }
}

function stringEntry(obj, key, latest) {
  for (const value of stringEntries(obj, key, latest)) return value;
  return null;
}

/**
 * Every text entry of an Info dictionary: the standard keys first, then any others. Key names
 * are shown as a person reads them (/Document#20Owner is "Document Owner").
 */
function readInfo(obj, latest) {
  const keys = [...INFO_KEYS];
  for (const m of obj.bare.matchAll(/\/([^\s()<>[\]{}/%]{1,120})\s*(?:\d{1,20}\s+\d{1,10}\s+R\b|\(\)|<>)/g)) {
    if (keys.length >= MAX_INFO_KEYS) break;
    if (!keys.includes(m[1])) keys.push(m[1]);
  }
  /** @type {Record<string, string>} */
  const out = {};
  for (const key of keys) {
    const value = stringEntry(obj, key, latest);
    const shown = nameForDisplay(key);
    if (value && shown && shown !== "__proto__" && !(shown in out)) out[shown] = value;
  }
  return out;
}

/** True for an Info entry that can name a person or describe the content. */
const isIdentifying = (key, value) => !SOFTWARE_INFO_KEY.test(key) && !/^D:\d{4}/.test(value);

/**
 * XMP properties that record software, dates, identifiers or the file's structure. Every other
 * property that holds text is reported: a list of "personal" fields would miss the custom ones
 * (pdfx:Company, a file path in stRef:filePath, a camera owner in aux:OwnerName).
 */
const XMP_TECHNICAL = new RegExp(
  "^(?:(?:rdf|x|xml|xmlns|pdfaid|pdfuaid|pdfxid|pdfe|pdfvtid|pdfaExtension|pdfaSchema|pdfaProperty|pdfaType|pdfaField|" +
    "xmpMM|xapMM|stEvt|stVer|stDim|stFnt|xmpTPg|xmpG|xmpGImg|xmpidq|crs|illustrator|exifEX):.*|" +
    "stRef:(?!filePath$).*|(?:xmp|xap):(?:CreateDate|ModifyDate|MetadataDate|CreatorTool|Thumbnails|Identifier|Rating)|" +
    "pdf:(?:Producer|PDFVersion|Trapped)|pdfx:(?:GTS_PDFX\\w*|PTEX\\.Fullbanner|SourceModified)|" +
    "dc:(?:format|date|language|type|identifier)|xmpRights:Marked|" +
    "photoshop:(?:ColorMode|ICCProfile|DateCreated|History|DocumentAncestors|LegacyIPTCDigest)|" +
    "tiff:(?!Artist$|Copyright$|ImageDescription$).*|exif:(?!UserComment$).*|aux:(?!OwnerName$|SerialNumber$).*|" +
    "[\\w.-]+:GPS\\w*)$",
);
/** Part of the namespace address that each technical prefix must be declared with, when the packet declares it. */
const XMP_NAMESPACE = {
  rdf: "22-rdf-syntax-ns", x: "adobe:ns:meta", pdfaid: "/pdfa/ns/id", pdfuaid: "/pdfua/ns/id", pdfxid: "/pdfx/ns/id",
  pdfe: "/pdfe/ns/id", pdfvtid: "/pdfvt/ns/id", pdfaExtension: "/pdfa/ns/extension", pdfaSchema: "/pdfa/ns/schema",
  pdfaProperty: "/pdfa/ns/property", pdfaType: "/pdfa/ns/type", pdfaField: "/pdfa/ns/field", xmpMM: "/xap/1.0/mm",
  xapMM: "/xap/1.0/mm", stEvt: "ResourceEvent", stRef: "ResourceRef", stVer: "sType/Version", stDim: "sType/Dimensions",
  stFnt: "sType/Font", xmpTPg: "/xap/1.0/t/pg", xmpG: "/xap/1.0/g", xmpGImg: "/xap/1.0/g/img", xmpidq: "/xmp/Identifier/qual",
  crs: "camera-raw-settings", illustrator: "/illustrator/", exifEX: "cipa.jp/exif", xmp: "/xap/1.0/", xap: "/xap/1.0/",
  pdf: "/pdf/1.3", pdfx: "/pdfx/1.3", dc: "purl.org/dc/elements", xmpRights: "/xap/1.0/rights", photoshop: "/photoshop/1.0",
  tiff: "/tiff/1.0", exif: "/exif/1.0", aux: "/exif/1.0/aux",
};
const MAX_XMP_FIELDS = 60;
const XML_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

function xmlText(raw) {
  let out = "";
  let inTag = false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c === "<") inTag = true;
    else if (c === ">") {
      inTag = false;
      out += " ";
    } else if (!inTag) out += c;
  }
  return out.replace(/&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|[a-z]{2,4});/g, (whole, name) => {
    if (name[0] !== "#") return XML_ENTITIES[name] ?? whole;
    const code = name[1] === "x" ? parseInt(name.slice(2), 16) : Number(name.slice(1));
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
  });
}

/**
 * Text properties of an XMP packet that are not on the technical list, and whether it holds a
 * GPS position. `budget.left` is the work one file may spend on XMP; null when it ran out.
 * @param {Buffer} data
 * @param {{ left: number }} budget
 */
function readXmp(data, budget) {
  const spent = () => {
    budget.done = true;
    return null;
  };
  if (data.byteLength > budget.left) return spent();
  budget.left -= data.byteLength;
  const text = data.toString("utf8");
  // A prefix counts as technical only when the packet binds it to the namespace it is known by.
  const misused = new Set();
  for (const m of text.matchAll(/\sxmlns:([A-Za-z_][\w.-]{0,40})\s*=\s*(["'])([^"']{0,200})\2/g)) {
    const expected = XMP_NAMESPACE[m[1]];
    if (expected && !m[3].includes(expected)) misused.add(m[1]);
  }
  const technical = (name) => XMP_TECHNICAL.test(name) && !misused.has(name.slice(0, name.indexOf(":")));
  /** @type {Record<string, string>} */
  const fields = {};
  let count = 0;
  const keep = (name, raw) => {
    const value = cleanValue(xmlText(raw));
    const shown = cleanValue(name).slice(0, 60);
    if (value && shown !== "__proto__" && !(shown in fields) && count < MAX_XMP_FIELDS) {
      fields[shown] = value;
      count++;
    }
  };
  // Elements: <dc:creator> ... </dc:creator>. What lies inside a reported element is part of its value.
  let covered = 0;
  for (const m of text.matchAll(/<([A-Za-z_][\w.-]{0,40}:[\w.-]{1,80})(?=[\s>/])[^<>]{0,2000}>/g)) {
    if (m.index < covered || technical(m[1]) || m[0].endsWith("/>")) continue;
    if (count >= MAX_XMP_FIELDS) break;
    if (budget.left < 20000) return spent();
    const from = m.index + m[0].length;
    const close = text.slice(from, from + 20000).indexOf(`</${m[1]}`);
    budget.left -= close === -1 ? 20000 : close + 1;
    if (close === -1) continue;
    keep(m[1], text.slice(from, from + close));
    covered = from + close;
  }
  // Attributes: <rdf:Description pdf:Keywords="..." ...>.
  for (const m of text.matchAll(/\s([A-Za-z_][\w.-]{0,40}:[\w.-]{1,80})\s*=\s*(["'])/g)) {
    if (technical(m[1])) continue;
    if (count >= MAX_XMP_FIELDS) break;
    if (budget.left < 2000) return spent();
    budget.left -= 2000;
    const from = m.index + m[0].length;
    const close = text.slice(from, from + 2000).indexOf(m[2]);
    if (close > 0) keep(m[1], text.slice(from, from + close));
  }
  // A position is stored when a GPS latitude or longitude property holds a value with a digit
  // in it. The names alone also appear in schema descriptions (PDF/A extension schemas), which
  // hold no position.
  let gps = false;
  for (const m of text.matchAll(/<([\w.-]{1,40}:GPS(?:Latitude|Longitude))(?=[\s>/])([^<>]{0,2000})>/g)) {
    if (budget.left < 2000) return spent();
    budget.left -= 2000;
    const from = m.index + m[0].length;
    const close = text.slice(from, from + 2000).indexOf(`</${m[1]}`);
    const inner = m[2].endsWith("/") ? "" : text.slice(from, close === -1 ? from : from + close);
    if (/\d/.test(xmlText(inner)) || /=\s*(["'])[^"']*\d[^"']*\1/.test(m[2])) {
      gps = true;
      break;
    }
  }
  if (!gps) {
    for (const m of text.matchAll(/[\s"'][\w.-]{1,40}:GPS(?:Latitude|Longitude)\s*=\s*(["'])/g)) {
      if (budget.left < 2000) return spent();
      budget.left -= 2000;
      const from = m.index + m[0].length;
      const close = text.slice(from, from + 2000).indexOf(m[1]);
      if (close > 0 && /\d/.test(xmlText(text.slice(from, from + close)))) {
        gps = true;
        break;
      }
    }
  }
  return { fields, gps };
}

/**
 * EXIF data of a JPEG image: whether it holds a GPS position, and the camera named in it.
 * Returns null when the image has no EXIF block.
 * @param {Buffer} data JPEG bytes
 */
export function readJpegExif(data) {
  if (data.length < 4 || data[0] !== 0xff || data[1] !== 0xd8) return null;
  let pos = 2;
  while (pos + 4 <= data.length) {
    if (data[pos] !== 0xff) return null;
    const marker = data[pos + 1];
    if (marker === 0xff) {
      pos++;
      continue;
    }
    if (marker === 0xda || marker === 0xd9) return null; // image data starts: no EXIF before it
    const len = data.readUInt16BE(pos + 2);
    if (len < 2) return null;
    if (marker === 0xe1 && data.toString("latin1", pos + 4, pos + 10) === "Exif\0\0") {
      return readTiff(data.subarray(pos + 10, Math.min(data.length, pos + 2 + len)));
    }
    pos += 2 + len;
  }
  return null;
}

/** The UUID of the box that holds EXIF data in a JPEG 2000 file ("JpgTiffExif->JP2"). */
const JP2_EXIF_UUID = "4a706754696666457869662d3e4a5032";

/**
 * EXIF data of a JPEG 2000 image (a JP2 file, whose EXIF block sits in a "uuid" box). Returns
 * null when it has none, also for a bare codestream, which has no place for EXIF.
 * @param {Buffer} data JPEG 2000 bytes
 */
export function readJp2Exif(data) {
  if (data.length < 12 || data.readUInt32BE(0) !== 12 || data.toString("latin1", 4, 8) !== "jP  ") return null;
  let pos = 0;
  for (let n = 0; n < 4096 && pos + 8 <= data.length; n++) {
    let length = data.readUInt32BE(pos);
    let head = 8;
    if (length === 1) {
      if (pos + 16 > data.length) return null;
      length = Number(data.readBigUInt64BE(pos + 8));
      head = 16;
    } else if (length === 0) length = data.length - pos;
    if (length < head) return null;
    if (data.toString("latin1", pos + 4, pos + 8) === "uuid" && data.toString("hex", pos + head, pos + head + 16) === JP2_EXIF_UUID) {
      let tiff = data.subarray(pos + head + 16, Math.min(data.length, pos + length));
      if (tiff.toString("latin1", 0, 6) === "Exif\0\0") tiff = tiff.subarray(6);
      return readTiff(tiff);
    }
    pos += length;
  }
  return null;
}

/** GPS position and camera name from the TIFF structure inside an EXIF block. */
function readTiff(t) {
  const none = { gps: false, camera: null };
  if (t.length < 8) return none;
  const le = t[0] === 0x49 && t[1] === 0x49;
  if (!le && !(t[0] === 0x4d && t[1] === 0x4d)) return none;
  const u16 = (o) => (o >= 0 && o + 2 <= t.length ? (le ? t.readUInt16LE(o) : t.readUInt16BE(o)) : 0);
  const u32 = (o) => (o >= 0 && o + 4 <= t.length ? (le ? t.readUInt32LE(o) : t.readUInt32BE(o)) : 0);
  const entries = (ifd) => {
    const out = [];
    const n = Math.min(u16(ifd), 512);
    for (let k = 0; k < n; k++) {
      const e = ifd + 2 + k * 12;
      if (e + 12 > t.length) break;
      out.push(e);
    }
    return out;
  };
  const ascii = (e) => {
    const count = u32(e + 4);
    const off = count <= 4 ? e + 8 : u32(e + 8);
    return t.toString("latin1", off, Math.min(t.length, off + count)).replace(/\0[\s\S]*$/, "").trim();
  };
  let gps = false;
  let make = "";
  let model = "";
  for (const e of entries(u32(4))) {
    const tag = u16(e);
    if (tag === 0x8825) {
      // GPS IFD: a latitude (2) or longitude (4) entry means a position is stored.
      gps = entries(u32(e + 8)).some((g) => u16(g) === 0x0002 || u16(g) === 0x0004);
    } else if (tag === 0x010f) make = ascii(e);
    else if (tag === 0x0110) model = ascii(e);
  }
  const camera = cleanValue([make, model].filter(Boolean).join(" ")).slice(0, 80);
  return { gps, camera: camera || null };
}

/**
 * Inspect raw PDF bytes locally for privacy and security indicators.
 * @param {Uint8Array | Buffer} inputBytes
 * @param {{ fileName?: string }} [options]
 */
export function inspectPdfBuffer(inputBytes, options = {}) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  if (bytes.byteLength === 0) {
    throw new Error("PDF buffer is empty (0 bytes).");
  }
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const headerMatch = buf.subarray(0, 1024).toString("latin1").match(/%PDF-(\d\.\d)/);
  if (!headerMatch) {
    throw new Error("Invalid PDF file: missing %PDF- header signature.");
  }

  if (bytes.byteLength > MAX_FILE_BYTES) {
    throw new Error("PDF is larger than 512 MB. This tool reads a file into memory as a whole and cannot inspect it.");
  }

  const latin1 = buf.toString("latin1");
  const { entries: top, crowded: crowdedHeaders, xrefUnread } = scanObjects(latin1);
  for (const e of top) Object.assign(e, bareText(e.src));
  const isEncrypted = top.some((e) => RE.encrypt.test(e.bare));

  let decodedBytes = 0;
  /**
   * Stream data with its Flate (and predictor), ASCII85 and ASCIIHex layers removed, or null
   * when it cannot be read. When bytes other than a line end follow the "stream" keyword, both places where
   * readers start the data are tried.
   */
  const readStream = (obj, filters, latest, maxBytes = MAX_STREAM_BYTES) => {
    const starts = [obj.stream.dataStart];
    if (filters.length && obj.stream.altStart !== obj.stream.dataStart) starts.push(obj.stream.altStart);
    const params = paramsOf(obj, latest, filters.length);
    attempt: for (const start of starts) {
      let data = buf.subarray(start, streamEnd(latin1, obj, latest, start));
      for (let k = 0; k < filters.length; k++) {
        const decode = DECODERS.get(filters[k]);
        if (!decode || decodedBytes >= MAX_TOTAL_DECODED_BYTES) return null;
        try {
          data = decode(data, maxBytes);
          if (data !== null && PREDICTED_FILTERS.has(filters[k]) && params[k]) data = unpredict(data, params[k], maxBytes);
          if (data === null) continue attempt;
          decodedBytes += data.byteLength;
        } catch (err) {
          // A stream that blew the limit still cost the work: charge it, so a file full of them stops early.
          if (err && err.code === "ERR_BUFFER_TOO_LARGE") {
            decodedBytes += maxBytes;
            return null;
          }
          continue attempt;
        }
      }
      return data;
    }
    return null;
  };

  // Object streams: unpack the objects they hold. `all` keeps every version in file order.
  const topLatest = new Map(top.filter((e) => e.num >= 0 && !e.inside).map((e) => [e.num, e]));
  const all = [];
  let objectStreams = 0;
  let objectStreamsRead = 0;
  let objectStreamsNamed = 0;
  /** Objects taken out of object streams so far: at most MAX_OBJECT_STREAM_OBJECTS in a file. */
  let innerObjects = 0;
  for (const e of top) {
    all.push(e);
    const typed = (e.bare.match(RE.objectStream) || []).length;
    objectStreamsNamed += typed;
    if (e.gap) continue;
    const own = e.stream ? ownEntries(e) : "";
    // /Type /ObjStm is required by the standard, but readers take any stream with /N and /First
    // as an object stream. Each entry may be written in place or as a reference. One that is
    // found but cannot be unpacked is counted, so the scan reports it as not read.
    const keyed = e.stream && RE.countKey.test(own) && RE.firstKey.test(own);
    if (!typed && !keyed && !(e.stream && nameEntry(own, "Type", topLatest) === "ObjStm")) continue;
    objectStreams++;
    if (!e.stream || isEncrypted) continue;
    const first = intEntry(own, "First", topLatest);
    const count = intEntry(own, "N", topLatest);
    // A stream that would take the file past the limit is left unread, so the scan says so.
    if (first === null || count === null || innerObjects + count > MAX_OBJECT_STREAM_OBJECTS) continue;
    const data = readStream(e, filterOf(e, topLatest), topLatest, MAX_OBJECT_STREAM_BYTES);
    if (!data) continue;
    const text = data.toString("latin1");
    // "num offset num offset ..." then the objects from /First on. The pairs are read the way
    // readers read them, number rules and comments included (see readNumber).
    const head = [];
    const skipHead = gapTools(text).skipper();
    for (let p = 0; head.length < count * 2; ) {
      const t = tokenAt(text, p, skipHead);
      if (t.kind !== "number" || !Number.isInteger(t.value) || t.value < 0) break;
      head.push(t.value);
      p = t.end;
    }
    if (head.length < count * 2) continue;
    objectStreamsRead++;
    innerObjects += count;
    const pairs = [];
    for (let k = 0; k < count; k++) pairs.push([head[2 * k], head[2 * k + 1]]);
    pairs.sort((a, b) => a[1] - b[1]);
    for (let k = 0; k < pairs.length; k++) {
      const from = k === 0 ? first : first + pairs[k][1];
      const to = k + 1 < pairs.length ? first + pairs[k + 1][1] : text.length;
      const inner = { num: pairs[k][0], src: text.slice(from, to) };
      all.push(Object.assign(inner, bareText(inner.src)));
    }
  }
  // An object stream that is named somewhere but was not found as a stream (its header or
  // "stream" word is written in a way this tool does not follow) still counts as unread.
  objectStreams = Math.max(objectStreams, objectStreamsNamed);
  const objects = all.filter((e) => !e.gap);
  // Objects found inside another object's string or comment ("look-alikes") are read for values
  // like any other: a cross-reference table can point a reader at them. They only give way to a
  // real object of the same number when a reference is followed.
  const real = objects.filter((e) => !e.inside);
  /** The newest version of each object number. */
  const latest = new Map(real.map((e) => [e.num, e]));
  for (const e of objects) if (e.inside && !latest.has(e.num)) latest.set(e.num, e);
  // Everything searchable: every object and trailer, without strings and comments.
  const corpus = all.map((e) => e.bare).join("\n");
  /** Work that the checks may spend on following dictionaries: keeps them linear in the file's size. */
  const walk = { left: corpus.length * 4 + 1048576 };

  // XMP metadata packets.
  let metadataStreams = 0;
  let metadataStreamsRead = 0;
  /** @type {Record<string, string>} */
  const xmpMetadata = {};
  let xmpGps = false;
  const xmpBudget = { left: 64 * 1024 * 1024, done: false };
  // A metadata stream is one that says /Type /Metadata (in place or through a reference), or
  // one that a /Metadata entry points to.
  const metadataTargets = new Set();
  for (const m of corpus.matchAll(RE.metadataRef)) metadataTargets.add(Number(m[1]));
  for (const e of objects) {
    if (!e.stream) continue;
    const isMetadata =
      RE.metadataStream.test(e.bare) || metadataTargets.has(e.num) || nameEntry(ownEntries(e), "Type", latest) === "Metadata";
    if (!isMetadata) continue;
    metadataStreams++;
    if (isEncrypted || xmpBudget.done) continue;
    const data = readStream(e, filterOf(e, latest), latest, MAX_XMP_BYTES);
    if (!data || data.subarray(0, 256).includes(0)) continue; // UTF-16/32 packets are not read
    const xmp = readXmp(data, xmpBudget);
    if (!xmp) continue;
    metadataStreamsRead++;
    for (const [key, value] of Object.entries(xmp.fields)) {
      if (!(key in xmpMetadata) && Object.keys(xmpMetadata).length < MAX_XMP_FIELDS) xmpMetadata[key] = value;
    }
    if (xmp.gps) xmpGps = true;
  }

  // Info dictionaries: a reference (/Info 5 0 R) or a dictionary written in place. The last
  // one in the file is the current one. Others stay inside: older versions in a file that was
  // saved on top of itself, and the Info dictionaries of the source files in a PDF that was
  // made by combining several.
  /** @type {Record<string, string>} */
  let metadata = {};
  /** @type {Record<string, string[]>} */
  const leftoverMetadata = {};
  if (!isEncrypted) {
    /** @type {Array<{ num: number } | { bare: string, at: { get(k: number): number | undefined }, src: string }>} */
    const sources = [];
    for (const e of all) {
      if (e.inside || !e.bare.includes("/Info")) continue;
      for (const m of e.bare.matchAll(RE.info)) {
        if (m[1]) {
          sources.push({ num: Number(m[1]) });
          continue;
        }
        const open = m.index + m[0].length - 2;
        const text = dictionaryAt(e.bare, open, walk);
        if (text) sources.push({ bare: text, at: { get: (k) => e.at.get(k + open) }, src: e.src });
      }
    }
    const last = sources[sources.length - 1];
    const newest = last ? ("num" in last ? latest.get(last.num) : last) : null;
    if (newest) metadata = readInfo(newest, latest);
    const wanted = new Set(sources.filter((x) => "num" in x).map((x) => x.num));
    const others = [...objects.filter((e) => wanted.has(e.num)), ...sources.filter((x) => !("num" in x))];
    for (const e of others) {
      if (e === newest) continue;
      for (const [key, value] of Object.entries(readInfo(e, latest))) {
        if (!isIdentifying(key, value) || metadata[key] === value) continue;
        const list = (leftoverMetadata[key] ||= []);
        if (!list.includes(value) && list.length < 5) list.push(value);
      }
    }
  }

  // Data that "remove metadata" tools often leave behind: comments and their authors,
  // filled-in form values and links, in every version of every object.
  const commentAuthors = new Set();
  const commented = new Set();
  const filledFields = new Set();
  const filledFieldNames = [];
  const uris = new Set();
  if (!isEncrypted) {
    const unitWalk = { left: corpus.length * 2 + 1048576 };
    for (const e of objects) {
      if (e.bare.includes("/URI") && uris.size < 500) {
        for (const uri of stringEntries(e, "URI", latest)) {
          uris.add(uri);
          if (uris.size >= 500) break;
        }
      }
      // Annotations written in place, side by side in one array, are read one by one.
      const units = annotationUnits(e, unitWalk);
      for (let k = 0; k < units.length; k++) {
        const u = units[k];
        const key = units.length > 1 ? `${e.num}:${k}` : e.num;
        const isMarkup = u.bare.includes("/Subtype") && RE.markup.test(u.bare);
        if (isMarkup && (stringEntry(u, "Contents", latest) || stringEntry(u, "RC", latest))) commented.add(key);
        if (!u.bare.includes("/T")) continue;
        if (isMarkup) {
          const author = stringEntry(u, "T", latest);
          if (author) commentAuthors.add(author);
        } else if (RE.field.test(u.bare) || (u.bare.includes("/Parent") && u.bare.includes("/V"))) {
          // A field, or a child that takes its type from a parent field.
          if (filledFields.has(key)) continue;
          if (RE.fieldValue.test(u.bare) || stringEntry(u, "V", latest)) {
            filledFields.add(key);
            const name = stringEntry(u, "T", latest);
            if (name && filledFieldNames.length < 10 && !filledFieldNames.includes(name)) filledFieldNames.push(name);
          }
        }
      }
    }
  }
  const filledFormFields = filledFields.size;
  const comments = commented.size;

  // Digital signatures: the signature dictionary can name the signer, a place, a reason and a contact.
  let signatures = 0;
  const signerDetails = [];
  for (const e of objects) {
    if (!e.bare.includes("/ByteRange") && !RE.signature.test(e.bare)) continue;
    if (!RE.signature.test(e.bare) && !e.bare.includes("/Contents")) continue;
    signatures++;
    if (isEncrypted) continue;
    for (const key of ["Name", "Location", "Reason", "ContactInfo"]) {
      const value = stringEntry(e, key, latest);
      if (value && signerDetails.length < 12) signerDetails.push(`${key}: ${value}`);
    }
  }
  const uniqueUris = [...uris].slice(0, 25);

  // EXIF/GPS inside embedded JPEG photos.
  let imagesWithExif = 0;
  let imagesWithGps = 0;
  let imagesUnread = 0;
  const cameras = new Set();
  if (!isEncrypted) {
    for (const e of objects) {
      // Every JPEG and JPEG 2000 stream is read, whatever its dictionary calls it.
      if (!e.stream) continue;
      const filters = filterOf(e, latest);
      const last = filters[filters.length - 1];
      const jpeg = last === "DCTDecode" || last === "DCT";
      if (last === "?") {
        // A filter written as a reference that does not lead to a name: it may hide a photo.
        imagesUnread++;
        continue;
      }
      if (!jpeg && last !== "JPXDecode") continue;
      const data = readStream(e, filters.slice(0, -1), latest);
      if (!data) {
        imagesUnread++;
        continue;
      }
      const exif = jpeg ? readJpegExif(data) : readJp2Exif(data);
      if (!exif) continue;
      imagesWithExif++;
      if (exif.gps) imagesWithGps++;
      if (exif.camera) cameras.add(exif.camera);
    }
  }

  // A script is run from a JavaScript action (/S /JavaScript), from the /JavaScript name tree,
  // or from a rendition action's /JS. A /JS key anywhere else names a font or another resource.
  const hasJavaScript = RE.javaScriptName.test(corpus) || (RE.rendition.test(corpus) && RE.jsValue.test(corpus));

  /**
   * True when one of the `pattern` matches (a reference in capture 1, or a "<<" written in
   * place) leads to a dictionary that `isHarmless` does not clear. What cannot be followed
   * (a missing object, a dictionary that does not close) counts as not cleared.
   */
  const judged = new Map();
  const anyMatch = (key, pattern, isHarmless) => {
    // Every match starts with the key's own name, so text without that name is passed over.
    if (!corpus.includes(key)) return false;
    for (const e of all) {
      if (!e.bare.includes(key)) continue;
      for (const m of e.bare.matchAll(pattern)) {
        if (m[1]) {
          const target = latest.get(Number(m[1]));
          if (!target) return true;
          let verdicts = judged.get(target);
          if (!verdicts) judged.set(target, (verdicts = new Map()));
          if (!verdicts.has(pattern)) verdicts.set(pattern, isHarmless(target.bare));
          if (!verdicts.get(pattern)) return true;
        } else {
          const text = dictionaryAt(e.bare, m.index + m[0].length - 2, walk);
          if (text === null || !isHarmless(text)) return true;
        }
      }
    }
    return false;
  };
  // /OpenAction is reported when it is an action. An array, or a single "go to" action with
  // nothing chained after it, only names the page to show first.
  const hasOpenAction = anyMatch("/OpenAction", RE.openAction, (text) => {
    if (/^\s*\[/.test(text)) return true;
    const types = text.match(RE.actionType) || [];
    return types.length === 1 && RE.goToType.test(text) && !RE.nextAction.test(text);
  });
  // /AA is reported when its dictionary names an event with an action. A font or graphics
  // state that happens to be named /AA has no such entry.
  const hasAdditionalActions = anyMatch("/AA", RE.additionalActions, (text) => !RE.actionEvent.test(text));
  const hasLaunchAction = RE.launch.test(corpus);
  const hasSubmitForm = RE.submitForm.test(corpus);
  const hasAcroForm = RE.acroForm.test(corpus);
  const hasXfa = RE.xfa.test(corpus);
  const hasEmbeddedFiles =
    RE.embeddedFilesTree.test(corpus) ||
    RE.embeddedFileStream.test(corpus) ||
    RE.fileDictionary.test(corpus) ||
    all.some((e) => e.bare.includes("/EF") && RE.fileReference.test(e.bare) && RE.fileSpecification.test(e.bare)) ||
    RE.fileAttachment.test(corpus);
  const pageThumbnails = (corpus.match(RE.thumbnail) || []).length;
  const hasAppPrivateData = RE.pieceInfo.test(corpus);
  const hasXmpMetadata = metadataStreams > 0;

  // A linearized ("fast web view") file has two %%EOF markers after a single save.
  let eofCount = 0;
  for (const e of all) if (e.gap) eofCount += (e.src.match(/%%EOF/g) || []).length;
  if (eofCount > 1 && RE.linearized.test(corpus)) eofCount--;
  if (eofCount === 0 && latin1.slice(-2048).includes("%%EOF")) eofCount = 1;

  let pageCount = 0;
  for (const e of latest.values()) {
    if (RE.pages.test(e.bare)) {
      const c = Number((e.bare.match(/\/Count\s+(\d{1,9})\b/) || [])[1]);
      if (Number.isFinite(c) && c > pageCount) pageCount = c;
    }
  }
  if (!pageCount) {
    for (const e of latest.values()) pageCount += (e.bare.match(RE.page) || []).length;
  }

  /** Why the scan is not complete; empty when everything was read. */
  const unread = [];
  if (isEncrypted) {
    unread.push("the PDF is encrypted, so its compressed parts, metadata and text values could not be read");
  } else {
    if (objects.length === 0) unread.push("no PDF objects were found");
    if (eofCount === 0) unread.push("the file has no end marker (%%EOF), so it may be cut short or damaged");
    if (objectStreamsRead < objectStreams) {
      unread.push(`${objectStreams - objectStreamsRead} of ${objectStreams} compressed object stream(s) could not be read`);
    }
    if (metadataStreamsRead < metadataStreams) {
      unread.push(`${metadataStreams - metadataStreamsRead} of ${metadataStreams} metadata stream(s) could not be read`);
    }
    if (imagesUnread) unread.push(`${imagesUnread} photo(s) use a compression this tool does not read`);
    const openStrings = objects.filter((e) => e.openString).length;
    if (openStrings) unread.push(`${openStrings} object(s) hold a text string that never ends, so their values could not be read`);
    if (hasXfa) unread.push("it holds an XFA form, whose XML this tool does not read");
    if (crowdedHeaders) unread.push("an object is written so that many object numbers can claim it, so not all of them were followed");
    if (xrefUnread) unread.push("a cross-reference section could not be read in full, so an object that only it points to may have been missed");
  }
  const complete = unread.length === 0;

  /** @type {Array<{ severity: "high" | "medium" | "low", code: string, message: string, remediation: string }>} */
  const findings = [];
  if (hasJavaScript) {
    findings.push({
      severity: "high",
      code: "EMBEDDED_JAVASCRIPT",
      message: "PDF contains JavaScript (a /JavaScript action or script list).",
      remediation: "Do not open it in a reader that runs scripts; flatten or rebuild the PDF before sharing.",
    });
  }
  if (hasLaunchAction) {
    findings.push({
      severity: "high",
      code: "LAUNCH_ACTION",
      message: "PDF contains a /Launch action, which asks the reader to open a file or program.",
      remediation: "Treat the file as untrusted; rebuild it from page images.",
    });
  }
  if (imagesWithGps > 0) {
    findings.push({
      severity: "high",
      code: "IMAGE_GPS_LOCATION",
      message: `${imagesWithGps} photo(s) inside the PDF carry a GPS position (EXIF): where the photo was taken${cameras.size ? `. Camera: ${[...cameras].slice(0, 5).join(", ")}` : ""}.`,
      remediation: "Remove the photos' EXIF data, or rebuild the PDF from clean images, before sharing.",
    });
  }
  if (xmpGps) {
    findings.push({
      severity: "high",
      code: "XMP_GPS_LOCATION",
      message: "XMP metadata inside the PDF carries a GPS position.",
      remediation: "Remove the XMP metadata before sharing.",
    });
  }
  if (hasSubmitForm) {
    findings.push({
      severity: "medium",
      code: "SUBMIT_FORM",
      message: "PDF contains a /SubmitForm action, which can send form contents to a web address.",
      remediation: "Check where the form submits to, or flatten the form before filling it in.",
    });
  }
  if (hasOpenAction) {
    findings.push({
      severity: "medium",
      code: "OPEN_ACTION",
      message: "PDF runs an action automatically when it is opened (/OpenAction).",
      remediation: "Check what the action does, or remove it by rebuilding the PDF.",
    });
  }
  if (hasAdditionalActions) {
    findings.push({
      severity: "medium",
      code: "AUTOMATIC_ACTIONS",
      message: "PDF has actions tied to events such as opening a page or leaving a field (/AA).",
      remediation: "Check what the actions do, or remove them by rebuilding the PDF.",
    });
  }
  if (hasXfa) {
    findings.push({
      severity: "medium",
      code: "XFA_FORM",
      message: "PDF holds an XFA form. Its fields, values and scripts are stored as XML, which this tool does not read.",
      remediation: "Check the form in a PDF editor, or flatten it, before sharing.",
    });
  }
  const identifying = Object.keys(metadata).filter((k) => isIdentifying(k, metadata[k]));
  const xmpKeys = Object.keys(xmpMetadata);
  if (identifying.length > 0 || xmpKeys.length > 0) {
    const parts = [identifying.join(", "), xmpKeys.length ? `XMP: ${xmpKeys.join(", ")}` : ""].filter(Boolean);
    findings.push({
      severity: "medium",
      code: "METADATA_PRESENT",
      message: `Document carries descriptive metadata (${parts.join("; ")}).`,
      remediation: "Remove the Info dictionary and XMP metadata before publishing.",
    });
  } else if (Object.keys(metadata).length > 0 || hasXmpMetadata) {
    const parts = [...Object.keys(metadata), ...(hasXmpMetadata ? ["XMP packet"] : [])];
    findings.push({
      severity: "low",
      code: "SOFTWARE_METADATA",
      message: `Document records software or dates (${parts.join(", ")}).`,
      remediation: "Remove the Info dictionary and XMP metadata if the software name or dates should stay private.",
    });
  }
  const leftoverKeys = Object.keys(leftoverMetadata);
  if (leftoverKeys.length > 0) {
    findings.push({
      severity: "medium",
      code: "LEFTOVER_METADATA",
      message: `Metadata outside the current Info dictionary is still in the file, from an earlier saved version or a combined source file (${leftoverKeys.map((k) => `${k}: ${leftoverMetadata[k].join(" / ")}`).join("; ")}).`,
      remediation: "Rebuild the PDF (a fresh save, not an incremental one) so the old entries are dropped.",
    });
  }
  if (commentAuthors.size > 0) {
    const names = [...commentAuthors].slice(0, 10);
    findings.push({
      severity: "medium",
      code: "COMMENT_AUTHORS",
      message: `Comments or markups carry author names (${names.join(", ")}${commentAuthors.size > names.length ? ", ..." : ""}).`,
      remediation: "Delete or flatten the comments, or clear their author names, before sharing.",
    });
  }
  if (signatures > 0) {
    findings.push({
      severity: signerDetails.length ? "medium" : "low",
      code: "DIGITAL_SIGNATURE",
      message: signerDetails.length
        ? `PDF carries ${signatures} digital signature(s) with signer details (${signerDetails.join("; ")}). The certificate inside can name the signer too; this tool does not read it.`
        : `PDF carries ${signatures} digital signature(s). The certificate inside names the signer; this tool does not read it.`,
      remediation: "A signature is meant to identify its signer. To share the file without it, export an unsigned copy.",
    });
  }
  if (comments > 0) {
    findings.push({
      severity: "medium",
      code: "COMMENTS",
      message: `${comments} comment(s) or markup(s) carry note text.`,
      remediation: "Read the notes, then delete or flatten the comments before sharing.",
    });
  }
  if (filledFormFields > 0) {
    findings.push({
      severity: "medium",
      code: "FORM_VALUES",
      message: `${filledFormFields} form field(s) hold filled-in values${filledFieldNames.length ? ` (fields: ${filledFieldNames.join(", ")})` : ""}. The values stay in the file even where they are not shown.`,
      remediation: "Check the values, or clear or flatten the form, before sharing.",
    });
  }
  if (hasEmbeddedFiles) {
    findings.push({
      severity: "medium",
      code: "EMBEDDED_ATTACHMENTS",
      message: "PDF contains embedded files (attachments).",
      remediation: "Check or remove the attachments before sharing.",
    });
  }
  if (imagesWithExif > imagesWithGps) {
    const list = [...cameras].slice(0, 5);
    findings.push({
      severity: "low",
      code: "IMAGE_EXIF",
      message: `${imagesWithExif - imagesWithGps} photo(s) inside carry camera data (EXIF)${list.length ? `: ${list.join(", ")}` : ""}.`,
      remediation: "Remove the photos' EXIF data if the camera or date should stay private.",
    });
  }
  if (pageThumbnails > 0) {
    findings.push({
      severity: "low",
      code: "PAGE_THUMBNAILS",
      message: `${pageThumbnails} page thumbnail image(s) are stored. A thumbnail can still show a page as it was before an edit or redaction.`,
      remediation: "Save the PDF without thumbnails, or rebuild it.",
    });
  }
  if (hasAppPrivateData) {
    findings.push({
      severity: "low",
      code: "APP_PRIVATE_DATA",
      message: "PDF holds private data of the program that made it (/PieceInfo), which can include editing history.",
      remediation: "Rebuild the PDF, or remove /PieceInfo, before sharing.",
    });
  }
  if (eofCount > 1) {
    findings.push({
      severity: "low",
      code: "INCREMENTAL_UPDATES",
      message: `File was saved ${eofCount} times on top of itself (${eofCount} %%EOF markers); earlier versions can still be inside.`,
      remediation: "Save a fresh copy (not an incremental save) to drop earlier versions.",
    });
  }
  if (uniqueUris.length > 0) {
    findings.push({
      severity: "low",
      code: "EXTERNAL_URIS",
      message: `Found ${uris.size > uniqueUris.length ? "more than " : ""}${uniqueUris.length} web link(s) inside the document.`,
      remediation: "Check the links for tracking parameters before sharing.",
    });
  }
  if (!complete) {
    findings.push({
      severity: "low",
      code: "INCOMPLETE_SCAN",
      message: `Not everything could be read: ${unread.join("; ")}. This is not an all-clear.`,
      remediation: isEncrypted ? "Inspect a decrypted copy." : "Inspect the file with a full PDF parser as well.",
    });
  }

  const rank = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);

  const riskLevel = findings.some((f) => f.severity === "high")
    ? "HIGH"
    : findings.some((f) => f.severity === "medium")
      ? "MEDIUM"
      : "LOW";

  return {
    fileName: options.fileName || null,
    fileSizeBytes: bytes.byteLength,
    pdfVersion: headerMatch[1],
    pageCountEstimate: pageCount,
    isEncrypted,
    hasXmpMetadata,
    hasAcroForm,
    incrementalRevisions: eofCount,
    metadata,
    xmpMetadata,
    leftoverMetadata,
    externalUris: uniqueUris,
    hiddenData: {
      signatures,
      signerDetails,
      comments,
      commentAuthors: [...commentAuthors].slice(0, 25),
      filledFormFields,
      filledFieldNames,
      imagesWithExif,
      imagesWithGps,
      cameras: [...cameras].slice(0, 10),
      xmpGps,
      pageThumbnails,
      appPrivateData: hasAppPrivateData,
    },
    scan: {
      complete,
      unread,
      objects: objects.length,
      objectStreams,
      objectStreamsRead,
      metadataStreams,
      metadataStreamsRead,
    },
    riskLevel,
    findings,
  };
}

/**
 * Read a local PDF file from disk and inspect it offline.
 * @param {string} filePath
 */
export async function inspectPdfFile(filePath) {
  const bytes = await readFile(filePath);
  return inspectPdfBuffer(bytes, { fileName: basename(filePath) });
}

/**
 * Inspect either a single PDF file or all `.pdf` files inside a directory (not recursive).
 * In a directory, a file that cannot be read gives `{ fileName, error }` instead of a report.
 * @param {string} targetPath
 */
export async function inspectPdfPath(targetPath) {
  const info = await stat(targetPath);
  if (info.isFile()) {
    return [await inspectPdfFile(targetPath)];
  }
  if (info.isDirectory()) {
    const entries = await readdir(targetPath, { withFileTypes: true });
    const pdfs = entries
      .filter((entry) => entry.isFile() && entry.name.toLowerCase().endsWith(".pdf"))
      .map((entry) => entry.name)
      .sort();
    const reports = [];
    for (const name of pdfs) {
      try {
        reports.push(await inspectPdfFile(join(targetPath, name)));
      } catch (err) {
        // One file that cannot be read must not hide the reports of the others.
        reports.push({ fileName: name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    return reports;
  }
  throw new Error(`Target path is neither a file nor a directory: ${targetPath}`);
}
