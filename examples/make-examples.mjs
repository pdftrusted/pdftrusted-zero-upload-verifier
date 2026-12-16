#!/usr/bin/env node
/**
 * Builds the two example PDFs that the README inspects, with Node.js built-ins only:
 *
 *   node examples/make-examples.mjs        writes hidden-script.pdf and agreement.pdf here
 *
 * Every name, number and place in them is made up. The script in the first file only shows
 * a message box.
 */
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

const bytes = (x) => (Buffer.isBuffer(x) ? x : Buffer.from(x, "latin1"));
const stream = (dict, data) => Buffer.concat([bytes(`<< ${dict} /Length ${bytes(data).length} >>\nstream\n`), bytes(data), bytes("\nendstream")]);

/**
 * Write a PDF 1.7 file. `top` objects are written one after another; `packed` objects go
 * into one compressed object stream, which is where most programs keep a file's
 * dictionaries today. A cross-reference stream indexes both.
 * @param {{ top: Record<number, string | Buffer>, packed?: Record<number, string>, root: number, info: number }} parts
 */
function writePdf({ top, packed = {}, root, info }) {
  const numbers = [...Object.keys(top), ...Object.keys(packed)].map(Number);
  const packedNumbers = Object.keys(packed).map(Number);
  const streamNumber = Math.max(...numbers) + 1;
  const xrefNumber = streamNumber + (packedNumbers.length ? 1 : 0);
  const chunks = [bytes("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")];
  let position = chunks[0].length;
  /** Object number -> [type, field 2, field 3] of its cross-reference entry. */
  const entries = new Map([[0, [0, 0, 65535]]]);
  const add = (number, body) => {
    entries.set(number, [1, position, 0]);
    const chunk = Buffer.concat([bytes(`${number} 0 obj\n`), bytes(body), bytes("\nendobj\n")]);
    chunks.push(chunk);
    position += chunk.length;
  };
  for (const [number, body] of Object.entries(top)) add(Number(number), body);
  if (packedNumbers.length) {
    let index = "";
    let bodies = "";
    packedNumbers.forEach((number, i) => {
      index += `${number} ${bodies.length} `;
      bodies += `${packed[number]}\n`;
      entries.set(number, [2, streamNumber, i]);
    });
    add(streamNumber, stream(`/Type /ObjStm /N ${packedNumbers.length} /First ${index.length} /Filter /FlateDecode`, deflateSync(bytes(index + bodies))));
  }
  entries.set(xrefNumber, [1, position, 0]);
  const rows = Buffer.alloc((xrefNumber + 1) * 7);
  for (const [number, [type, second, third]] of entries) {
    rows.writeUInt8(type, number * 7);
    rows.writeUInt32BE(second, number * 7 + 1);
    rows.writeUInt16BE(third, number * 7 + 5);
  }
  const xref = stream(`/Type /XRef /Size ${xrefNumber + 1} /W [1 4 2] /Root ${root} 0 R /Info ${info} 0 R`, rows);
  chunks.push(bytes(`${xrefNumber} 0 obj\n`), xref, bytes(`\nendobj\nstartxref\n${position}\n%%EOF\n`));
  return Buffer.concat(chunks);
}

const pageText = (text) => stream("", `BT /F1 14 Tf 60 760 Td (${text}) Tj ET`);
const FONT = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";

/** A page that looks ordinary. The catalog, a script that runs on opening and the author's name sit in a compressed object stream. */
export function buildHiddenScriptPdf() {
  return writePdf({
    root: 1,
    info: 5,
    top: {
      2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
      3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 7 0 R >> >> /Contents 6 0 R >>",
      6: pageText("Quarterly report"),
    },
    packed: {
      1: "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
      4: "<< /Type /Action /S /JavaScript /JS (app.alert\\('Hello from a script'\\);) >>",
      5: "<< /Title (Secret salary list) /Author (Jane Doe) /Producer (make-examples.mjs) >>",
      7: FONT,
    },
  });
}

/** A JPEG that holds only an EXIF block: camera make and model, and a GPS position. Not a picture a viewer can show. */
function photoWithExif({ make, model, latitude, longitude }) {
  const ascii = (text) => bytes(`${text}\0`);
  const degrees = ([d, m, s]) => {
    const b = Buffer.alloc(24);
    [d, 1, m, 1, s, 1].forEach((v, i) => b.writeUInt32BE(v, i * 4));
    return b;
  };
  /** Lay out one TIFF directory at `start`; values longer than 4 bytes go after it. */
  const directory = (start, fields) => {
    const head = Buffer.alloc(2 + fields.length * 12 + 4);
    head.writeUInt16BE(fields.length, 0);
    const extra = [];
    let extraAt = start + head.length;
    fields.forEach(({ tag, type, count, value }, i) => {
      const at = 2 + i * 12;
      head.writeUInt16BE(tag, at);
      head.writeUInt16BE(type, at + 2);
      head.writeUInt32BE(count, at + 4);
      if (typeof value === "number") head.writeUInt32BE(value, at + 8);
      else if (value.length <= 4) value.copy(head, at + 8);
      else {
        head.writeUInt32BE(extraAt, at + 8);
        extra.push(value);
        extraAt += value.length;
      }
    });
    return Buffer.concat([head, ...extra]);
  };
  const first = (gpsAt) =>
    directory(8, [
      { tag: 0x010f, type: 2, count: make.length + 1, value: ascii(make) },
      { tag: 0x0110, type: 2, count: model.length + 1, value: ascii(model) },
      { tag: 0x8825, type: 4, count: 1, value: gpsAt },
    ]);
  const gpsAt = 8 + first(0).length;
  const gps = directory(gpsAt, [
    { tag: 1, type: 2, count: 2, value: ascii("N") },
    { tag: 2, type: 5, count: 3, value: degrees(latitude) },
    { tag: 3, type: 2, count: 2, value: ascii("E") },
    { tag: 4, type: 5, count: 3, value: degrees(longitude) },
  ]);
  const tiff = Buffer.concat([bytes("MM\0\x2a\0\0\0\x08"), first(gpsAt), gps]);
  const exif = Buffer.concat([bytes("Exif\0\0"), tiff]);
  const marker = Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0, 0]);
  marker.writeUInt16BE(exif.length + 2, 4);
  return Buffer.concat([marker, exif, Buffer.from([0xff, 0xda, 0, 2, 0xff, 0xd9])]);
}

/** A one-page agreement: a phone photo with its GPS position, a filled-in form field and a reviewer's comment. */
export function buildAgreementPdf() {
  const photo = photoWithExif({ make: "Canon", model: "EOS 200D", latitude: [12, 30, 0], longitude: [77, 30, 0] });
  return writePdf({
    root: 1,
    info: 4,
    top: {
      1: "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] >> >>",
      2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
      3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 9 0 R >> /XObject << /Photo 7 0 R >> >> /Contents 8 0 R /Annots [5 0 R 6 0 R] >>",
      4: "<< /Title (Rental agreement) /Author (Ramesh Gupta) /Producer (make-examples.mjs) >>",
      5: "<< /Type /Annot /Subtype /Text /Rect [500 780 520 800] /T (Sunita Sharma) /Contents (Please check clause 4 again.) >>",
      6: "<< /Type /Annot /Subtype /Widget /Rect [60 700 300 720] /FT /Tx /T (pan_number) /V (ABCDE1234F) /P 3 0 R >>",
      7: stream("/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode", photo),
      8: pageText("Rental agreement"),
      9: FONT,
    },
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const [name, build] of [["hidden-script.pdf", buildHiddenScriptPdf], ["agreement.pdf", buildAgreementPdf]]) {
    const path = fileURLToPath(new URL(`./${name}`, import.meta.url));
    writeFileSync(path, build());
    console.log(`Wrote ${path}`);
  }
}
