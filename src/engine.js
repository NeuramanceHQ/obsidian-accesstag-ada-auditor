const METHOD_GRADE_PDF_UA = 0;
const METHOD_GRADE_DELTA = 1;
const MAX_PDF_BYTES = 50 * 1024 * 1024;
const MAX_PARSE_DEPTH = 64;
const MAX_SINGLE_STREAM_BYTES = 2 * 1024 * 1024;

const ALLOWED_CTA_URLS = Object.freeze({
  pricing: 'https://accesstag.neuramance.com/#pricing',
  singleDoc: 'https://accesstag.neuramance.com/go/single_doc',
  agencyPack: 'https://accesstag.neuramance.com/go/agency_pack',
  agencyMonthly: 'https://accesstag.neuramance.com/go/agency_monthly',
});

const ISO_14289_CLAUSES = Object.freeze([
  Object.freeze({ id: 'iso_14289_marked', bit: 1, weight: 14, critical: true, title: 'Tagged PDF (/MarkInfo /Marked true)', remediation: 'Set /MarkInfo << /Marked true >> in the PDF catalog and tag document content.' }),
  Object.freeze({ id: 'iso_14289_struct_tree', bit: 2, weight: 15, critical: true, title: 'Structure tree (/StructTreeRoot)', remediation: 'Add a logical /StructTreeRoot tree covering headings, paragraphs, lists, and tables.' }),
  Object.freeze({ id: 'iso_14289_lang', bit: 4, weight: 10, critical: true, title: 'Document language (/Lang)', remediation: 'Declare a BCP 47 primary language (e.g. /Lang (en-US)) on the PDF catalog.' }),
  Object.freeze({ id: 'iso_14289_title_display', bit: 8, weight: 10, critical: true, title: 'Document title & DisplayDocTitle', remediation: 'Populate /Title metadata and set /ViewerPreferences << /DisplayDocTitle true >>.' }),
  Object.freeze({ id: 'iso_14289_xmp_pdfua', bit: 16, weight: 10, critical: false, title: 'PDF/UA XMP identifier (pdfuaid:part)', remediation: 'Embed XMP metadata declaring pdfuaid:part=1 (or 2).' }),
  Object.freeze({ id: 'iso_14289_bookmarks', bit: 32, weight: 7, critical: false, title: 'Navigation bookmarks (/Outlines)', remediation: 'Add /Outlines bookmarks for multi-page documents.' }),
  Object.freeze({ id: 'iso_14289_alt_text', bit: 64, weight: 12, critical: false, title: 'Figure alternative text (/Alt)', remediation: 'Attach /Alt descriptions to every /Figure element in the structure tree.' }),
  Object.freeze({ id: 'iso_14289_text_layer', bit: 128, weight: 10, critical: true, title: 'Searchable text layer (OCR / text ops)', remediation: 'Ensure pages contain real text operators (BT...Tj/TJ) or /ActualText instead of image-only scans.' }),
  Object.freeze({ id: 'iso_14289_fonts', bit: 256, weight: 6, critical: false, title: 'Embedded fonts', remediation: 'Embed all non-standard fonts (/FontFile, /FontFile2, /FontFile3).' }),
  Object.freeze({ id: 'iso_14289_tab_order', bit: 512, weight: 6, critical: false, title: 'Structure tab order (/Tabs /S)', remediation: 'Set /Tabs /S on page dictionaries so keyboard focus follows logical structure.' }),
]);

const STANDARD_14_FONTS = new Set([
  'Courier', 'Courier-Bold', 'Courier-Oblique', 'Courier-BoldOblique',
  'Helvetica', 'Helvetica-Bold', 'Helvetica-Oblique', 'Helvetica-BoldOblique',
  'Times-Roman', 'Times-Bold', 'Times-Italic', 'Times-BoldItalic',
  'Symbol', 'ZapfDingbats',
]);

const FONT_SUBTYPES = new Set([
  'Type1', 'TrueType', 'Type0', 'MMType1', 'CIDFontType0', 'CIDFontType2',
]);

const VAGUE_LINK_RE = /^(?:click\s+here|here|read\s+more|more|link|this\s+link|details|info)$/i;
const UTF8_DECODER = new TextDecoder('utf-8');

function decodeBase64Bytes(base64Str) {
  if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
    const buf = Buffer.from(base64Str, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const bin = atob(base64Str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function sha256Hex(bytes) {
  const viewBytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await crypto.subtle.digest('SHA-256', viewBytes);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function loadAccessTagKernel(wasmBytes) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const compiled = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(compiled);
  if (imports.length !== 0) {
    throw new Error(`Expected 0 Wasm imports, found ${imports.length}`);
  }
  const instance = await WebAssembly.instantiate(compiled, {});
  const exportsObj = instance.exports;
  const kernelSha256 = await sha256Hex(bytes);

  function callRaw(methodId, payloadBytes) {
    const handle = exportsObj.begin(methodId, BigInt(payloadBytes.length));
    if (handle < 0) {
      throw new Error(`Wasm kernel begin(${methodId}) failed with handle ${handle}`);
    }
    try {
      const inputPtr = Number(exportsObj.input(handle));
      new Uint8Array(exportsObj.memory.buffer, inputPtr, payloadBytes.length).set(payloadBytes);
      const status = exportsObj.run(handle);
      if (status !== 0) {
        throw new Error(`Wasm kernel run(${methodId}) failed with status ${status}`);
      }
      const outputPtr = Number(exportsObj.output(handle));
      const outputLen = Number(exportsObj.length(handle));
      if (outputLen < 4) {
        throw new Error(`Wasm kernel output length ${outputLen} is smaller than 4-byte header`);
      }
      const view = new DataView(exportsObj.memory.buffer, outputPtr, outputLen);
      const jsonLen = view.getUint32(0, true);
      if (jsonLen + 4 > outputLen) {
        throw new Error(`Wasm kernel JSON length ${jsonLen} exceeds output buffer ${outputLen}`);
      }
      const rawJson = new Uint8Array(exportsObj.memory.buffer, outputPtr + 4, jsonLen);
      return JSON.parse(UTF8_DECODER.decode(rawJson));
    } finally {
      exportsObj.end(handle);
    }
  }

  function gradePdfUa(mask) {
    if (!Number.isInteger(mask) || mask < 0 || mask > 0xffffffff) {
      throw new RangeError(`Clause mask must be a uint32 integer, got ${mask}`);
    }
    const payload = new Uint8Array(4);
    new DataView(payload.buffer).setUint32(0, mask >>> 0, true);
    return callRaw(METHOD_GRADE_PDF_UA, payload);
  }

  function gradeRemediationDelta(beforeMask, afterMask) {
    if (!Number.isInteger(beforeMask) || beforeMask < 0 || beforeMask > 0xffffffff || !Number.isInteger(afterMask) || afterMask < 0 || afterMask > 0xffffffff) {
      throw new RangeError('Remediation masks must be uint32 integers');
    }
    const payload = new Uint8Array(8);
    const dv = new DataView(payload.buffer);
    dv.setUint32(0, beforeMask >>> 0, true);
    dv.setUint32(4, afterMask >>> 0, true);
    return callRaw(METHOD_GRADE_DELTA, payload);
  }

  function memoryPages() {
    return exportsObj.memory.buffer.byteLength / 65536;
  }

  return Object.freeze({
    importCount: imports.length,
    sizeBytes: bytes.length,
    sha256: kernelSha256,
    gradePdfUa,
    gradeRemediationDelta,
    memoryPages,
  });
}

function bytesToLatin1(bytes) {
  const chunkSize = 0x8000;
  let out = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    out += String.fromCharCode(...slice);
  }
  return out;
}

async function inflateZlibChunk(compressedBytes) {
  if (typeof DecompressionStream !== 'function') {
    return null;
  }
  try {
    const ds = new DecompressionStream('deflate');
    const writer = ds.writable.getWriter();
    writer.write(compressedBytes);
    writer.close();
    const reader = ds.readable.getReader();
    const parts = [];
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        total += value.byteLength;
        if (total > MAX_SINGLE_STREAM_BYTES) {
          await reader.cancel();
          return null;
        }
        parts.push(value);
      }
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      merged.set(part, offset);
      offset += part.byteLength;
    }
    return merged;
  } catch {
    return null;
  }
}

function isPdfWhitespace(code) {
  return code === 0x00 || code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d || code === 0x20;
}

function isPdfDelimiter(code) {
  return code === 0x28 || code === 0x29 || code === 0x3c || code === 0x3e || code === 0x5b || code === 0x5d || code === 0x7b || code === 0x7d || code === 0x2f || code === 0x25;
}

function skipWsAndComments(src, start, end) {
  let pos = start;
  while (pos < end) {
    const c = src.charCodeAt(pos);
    if (isPdfWhitespace(c)) {
      pos += 1;
      continue;
    }
    if (c === 0x25) {
      pos += 1;
      while (pos < end) {
        const ch = src.charCodeAt(pos);
        if (ch === 0x0a || ch === 0x0d) {
          break;
        }
        pos += 1;
      }
      continue;
    }
    break;
  }
  return pos;
}

function readToken(src, start, end) {
  const pos = skipWsAndComments(src, start, end);
  if (pos >= end) {
    return null;
  }
  let cur = pos;
  while (cur < end) {
    const c = src.charCodeAt(cur);
    if (isPdfWhitespace(c) || isPdfDelimiter(c)) {
      break;
    }
    cur += 1;
  }
  if (cur === pos) {
    return null;
  }
  return { text: src.slice(pos, cur), start: pos, end: cur };
}

function parsePdfName(src, start, end) {
  let cur = start + 1;
  let out = '';
  while (cur < end) {
    const c = src.charCodeAt(cur);
    if (isPdfWhitespace(c) || isPdfDelimiter(c)) {
      break;
    }
    if (c === 0x23 && cur + 2 < end) {
      const hex = src.slice(cur + 1, cur + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        out += String.fromCharCode(Number.parseInt(hex, 16));
        cur += 3;
        continue;
      }
    }
    out += src[cur];
    cur += 1;
  }
  return { value: { kind: 'name', value: out }, pos: cur };
}

function parsePdfLiteralString(src, start, end) {
  let cur = start + 1;
  let depth = 1;
  let out = '';
  while (cur < end && depth > 0) {
    const ch = src[cur];
    if (ch === '\\') {
      cur += 1;
      if (cur >= end) {
        throw new Error('Malformed PDF: unterminated escape in literal string.');
      }
      const esc = src[cur];
      if (esc === '\r') {
        cur += src[cur + 1] === '\n' ? 2 : 1;
      } else if (esc === '\n') {
        cur += 1;
      } else if (esc === 'n') {
        out += '\n';
        cur += 1;
      } else if (esc === 'r') {
        out += '\r';
        cur += 1;
      } else if (esc === 't') {
        out += '\t';
        cur += 1;
      } else if (esc === 'b') {
        out += '\b';
        cur += 1;
      } else if (esc === 'f') {
        out += '\f';
        cur += 1;
      } else if (esc >= '0' && esc <= '7') {
        let oct = esc;
        cur += 1;
        for (let k = 0; k < 2 && cur < end && src[cur] >= '0' && src[cur] <= '7'; k += 1) {
          oct += src[cur];
          cur += 1;
        }
        out += String.fromCharCode(Number.parseInt(oct, 8) & 0xff);
      } else {
        out += esc;
        cur += 1;
      }
      continue;
    }
    if (ch === '(') {
      depth += 1;
      out += ch;
      cur += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth > 0) {
        out += ch;
      }
      cur += 1;
    } else {
      out += ch;
      cur += 1;
    }
  }
  if (depth !== 0) {
    throw new Error('Malformed PDF: unterminated literal string.');
  }
  return { value: { kind: 'string', value: out }, pos: cur };
}

function decodeHexBytes(hexDigits) {
  const padded = hexDigits.length % 2 === 1 ? `${hexDigits}0` : hexDigits;
  const bytes = new Uint8Array(padded.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let text = '';
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      text += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return text;
  }
  return bytesToLatin1(bytes);
}

function parsePdfHexString(src, start, end) {
  let cur = start + 1;
  let hex = '';
  while (cur < end) {
    const ch = src[cur];
    if (ch === '>') {
      return { value: { kind: 'string', value: decodeHexBytes(hex) }, pos: cur + 1 };
    }
    if (/[0-9a-fA-F]/.test(ch)) {
      hex += ch;
    } else if (!isPdfWhitespace(src.charCodeAt(cur))) {
      throw new Error('Malformed PDF: invalid character in hex string.');
    }
    cur += 1;
  }
  throw new Error('Malformed PDF: unterminated hex string.');
}

function parsePdfValue(src, start, end, depth) {
  if (depth > MAX_PARSE_DEPTH) {
    throw new Error('Malformed PDF: excessive nesting depth.');
  }
  const pos = skipWsAndComments(src, start, end);
  if (pos >= end) {
    return null;
  }
  const ch = src[pos];
  if (ch === '<' && src[pos + 1] === '<') {
    const map = new Map();
    let cur = pos + 2;
    while (cur < end) {
      cur = skipWsAndComments(src, cur, end);
      if (cur >= end) {
        throw new Error('Malformed PDF: unterminated dictionary.');
      }
      if (src[cur] === '>' && src[cur + 1] === '>') {
        return { value: { kind: 'dict', map }, pos: cur + 2 };
      }
      if (src[cur] !== '/') {
        throw new Error('Malformed PDF: dictionary key must be a name.');
      }
      const keyRes = parsePdfName(src, cur, end);
      const valRes = parsePdfValue(src, keyRes.pos, end, depth + 1);
      if (!valRes) {
        throw new Error('Malformed PDF: missing dictionary value.');
      }
      map.set(keyRes.value.value, valRes.value);
      cur = valRes.pos;
    }
    throw new Error('Malformed PDF: unterminated dictionary.');
  }
  if (ch === '[') {
    const items = [];
    let cur = pos + 1;
    while (cur < end) {
      cur = skipWsAndComments(src, cur, end);
      if (cur >= end) {
        throw new Error('Malformed PDF: unterminated array.');
      }
      if (src[cur] === ']') {
        return { value: { kind: 'array', items }, pos: cur + 1 };
      }
      const itemRes = parsePdfValue(src, cur, end, depth + 1);
      if (!itemRes) {
        throw new Error('Malformed PDF: invalid array element.');
      }
      items.push(itemRes.value);
      cur = itemRes.pos;
    }
    throw new Error('Malformed PDF: unterminated array.');
  }
  if (ch === '(') {
    return parsePdfLiteralString(src, pos, end);
  }
  if (ch === '<') {
    return parsePdfHexString(src, pos, end);
  }
  if (ch === '/') {
    return parsePdfName(src, pos, end);
  }
  const tok = readToken(src, pos, end);
  if (!tok) {
    throw new Error(`Malformed PDF: unexpected token at offset ${pos}.`);
  }
  if (tok.text === 'true') {
    return { value: { kind: 'bool', value: true }, pos: tok.end };
  }
  if (tok.text === 'false') {
    return { value: { kind: 'bool', value: false }, pos: tok.end };
  }
  if (tok.text === 'null') {
    return { value: { kind: 'null', value: null }, pos: tok.end };
  }
  if (/^\d+$/.test(tok.text)) {
    const tok2 = readToken(src, tok.end, end);
    if (tok2 && /^\d+$/.test(tok2.text)) {
      const tok3 = readToken(src, tok2.end, end);
      if (tok3 && tok3.text === 'R') {
        return {
          value: { kind: 'ref', num: Number.parseInt(tok.text, 10), gen: Number.parseInt(tok2.text, 10) },
          pos: tok3.end,
        };
      }
    }
  }
  if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(tok.text)) {
    return { value: { kind: 'number', value: Number(tok.text) }, pos: tok.end };
  }
  return { value: { kind: 'keyword', value: tok.text }, pos: tok.end };
}

function dictGet(dict, key) {
  if (!dict || dict.kind !== 'dict') {
    return null;
  }
  return dict.map.get(key) ?? null;
}

function dictName(dict, key) {
  const v = dictGet(dict, key);
  return v && v.kind === 'name' ? v.value : null;
}

function dictNumber(dict, key) {
  const v = dictGet(dict, key);
  return v && v.kind === 'number' ? v.value : null;
}

function usesFlateFilter(dict, resolve) {
  const filter = resolve(dictGet(dict, 'Filter'));
  if (!filter) {
    return false;
  }
  if (filter.kind === 'name') {
    return filter.value === 'FlateDecode' || filter.value === 'Fl';
  }
  if (filter.kind === 'array') {
    return filter.items.some((it) => {
      const r = resolve(it);
      return r && r.kind === 'name' && (r.value === 'FlateDecode' || r.value === 'Fl');
    });
  }
  return false;
}

async function decodeStreamBytes(obj, resolve) {
  if (!obj || !obj.streamBytes) {
    return null;
  }
  if (usesFlateFilter(obj.value, resolve)) {
    return inflateZlibChunk(obj.streamBytes);
  }
  return obj.streamBytes;
}

function hasPdfMagic(bytes) {
  const limit = Math.min(bytes.length, 1024);
  for (let i = 0; i <= limit - 5; i += 1) {
    if (bytes[i] === 0x25 && bytes[i + 1] === 0x50 && bytes[i + 2] === 0x44 && bytes[i + 3] === 0x46 && bytes[i + 4] === 0x2d) {
      return true;
    }
  }
  return false;
}

async function parsePdfDocument(bytes) {
  const src = bytesToLatin1(bytes);
  if (!src.includes('%%EOF')) {
    throw new Error('Malformed PDF: missing %%EOF marker.');
  }

  const objects = new Map();
  const trailers = [];
  let pos = 0;
  const end = src.length;

  while (pos < end) {
    pos = skipWsAndComments(src, pos, end);
    if (pos >= end) {
      break;
    }
    const t1 = readToken(src, pos, end);
    if (!t1) {
      pos += 1;
      continue;
    }
    if (t1.text === 'trailer') {
      const trailerRes = parsePdfValue(src, t1.end, end, 0);
      if (!trailerRes || trailerRes.value.kind !== 'dict') {
        throw new Error('Malformed PDF: invalid trailer dictionary.');
      }
      trailers.push(trailerRes.value);
      pos = trailerRes.pos;
      continue;
    }
    if (t1.text === 'startxref') {
      const offTok = readToken(src, t1.end, end);
      pos = offTok ? offTok.end : t1.end;
      continue;
    }
    if (t1.text === 'xref') {
      pos = t1.end;
      while (pos < end) {
        const nextTok = readToken(src, pos, end);
        if (!nextTok || nextTok.text === 'trailer' || nextTok.text === 'startxref') {
          break;
        }
        pos = nextTok.end;
      }
      continue;
    }
    if (/^\d+$/.test(t1.text)) {
      const t2 = readToken(src, t1.end, end);
      const t3 = t2 && /^\d+$/.test(t2.text) ? readToken(src, t2.end, end) : null;
      if (t2 && t3 && t3.text === 'obj') {
        const objNum = Number.parseInt(t1.text, 10);
        const objGen = Number.parseInt(t2.text, 10);
        const valRes = parsePdfValue(src, t3.end, end, 0);
        if (!valRes) {
          throw new Error(`Malformed PDF: empty indirect object ${objNum} ${objGen}.`);
        }
        let cur = skipWsAndComments(src, valRes.pos, end);
        let streamBytes = null;
        const postTok = readToken(src, cur, end);
        if (postTok && postTok.text === 'stream') {
          let dataStart = postTok.end;
          if (src.charCodeAt(dataStart) === 0x0d && src.charCodeAt(dataStart + 1) === 0x0a) {
            dataStart += 2;
          } else if (src.charCodeAt(dataStart) === 0x0a || src.charCodeAt(dataStart) === 0x0d) {
            dataStart += 1;
          } else {
            throw new Error(`Malformed PDF: missing EOL after stream in object ${objNum} ${objGen}.`);
          }
          let endStreamIdx = -1;
          const declaredLen = dictNumber(valRes.value, 'Length');
          if (declaredLen !== null && Number.isInteger(declaredLen) && declaredLen >= 0 && dataStart + declaredLen <= end) {
            const afterLen = skipWsAndComments(src, dataStart + declaredLen, end);
            if (src.startsWith('endstream', afterLen)) {
              streamBytes = bytes.subarray(dataStart, dataStart + declaredLen);
              endStreamIdx = afterLen;
            }
          }
          if (endStreamIdx === -1) {
            endStreamIdx = src.indexOf('endstream', dataStart);
            if (endStreamIdx === -1) {
              throw new Error(`Malformed PDF: unterminated stream in object ${objNum} ${objGen}.`);
            }
            let dataEnd = endStreamIdx;
            if (dataEnd > dataStart && src.charCodeAt(dataEnd - 1) === 0x0a) {
              dataEnd -= 1;
            }
            if (dataEnd > dataStart && src.charCodeAt(dataEnd - 1) === 0x0d) {
              dataEnd -= 1;
            }
            streamBytes = bytes.subarray(dataStart, dataEnd);
          }
          cur = skipWsAndComments(src, endStreamIdx + 'endstream'.length, end);
          const endObjTok = readToken(src, cur, end);
          if (!endObjTok || endObjTok.text !== 'endobj') {
            throw new Error(`Malformed PDF: missing endobj after stream in object ${objNum} ${objGen}.`);
          }
          cur = endObjTok.end;
        } else if (postTok && postTok.text === 'endobj') {
          cur = postTok.end;
        } else {
          throw new Error(`Malformed PDF: missing endobj for object ${objNum} ${objGen}.`);
        }
        objects.set(`${objNum} ${objGen}`, { num: objNum, gen: objGen, value: valRes.value, streamBytes });
        pos = cur;
        continue;
      }
    }
    pos = t1.end;
  }

  if (objects.size === 0) {
    throw new Error('Malformed PDF: no valid indirect objects found.');
  }

  function resolveObj(val, seen = new Set()) {
    let cur = val;
    while (cur && cur.kind === 'ref') {
      const key = `${cur.num} ${cur.gen}`;
      if (seen.has(key)) {
        return null;
      }
      seen.add(key);
      const entry = objects.get(key);
      if (!entry) {
        return null;
      }
      if (entry.value.kind !== 'ref') {
        return entry;
      }
      cur = entry.value;
    }
    return cur ? { num: -1, gen: 0, value: cur, streamBytes: null } : null;
  }

  function resolve(val, seen = new Set()) {
    const entry = resolveObj(val, seen);
    return entry ? entry.value : null;
  }

  for (const obj of [...objects.values()]) {
    if (obj.value.kind === 'dict' && dictName(obj.value, 'Type') === 'ObjStm' && obj.streamBytes) {
      const n = dictNumber(obj.value, 'N');
      const first = dictNumber(obj.value, 'First');
      const decoded = await decodeStreamBytes(obj, resolve);
      if (!decoded || n === null || first === null || n <= 0 || first < 0 || first > decoded.length) {
        continue;
      }
      const stmText = bytesToLatin1(decoded);
      let hPos = 0;
      const pairs = [];
      for (let i = 0; i < n; i += 1) {
        const numTok = readToken(stmText, hPos, first);
        if (!numTok || !/^\d+$/.test(numTok.text)) {
          break;
        }
        const offTok = readToken(stmText, numTok.end, first);
        if (!offTok || !/^\d+$/.test(offTok.text)) {
          break;
        }
        pairs.push({ num: Number.parseInt(numTok.text, 10), off: Number.parseInt(offTok.text, 10) });
        hPos = offTok.end;
      }
      for (let i = 0; i < pairs.length; i += 1) {
        const key = `${pairs[i].num} 0`;
        if (objects.has(key)) {
          continue;
        }
        const startOff = first + pairs[i].off;
        const endOff = i + 1 < pairs.length ? first + pairs[i + 1].off : stmText.length;
        if (startOff >= stmText.length || endOff > stmText.length || startOff >= endOff) {
          continue;
        }
        try {
          const parsed = parsePdfValue(stmText, startOff, endOff, 0);
          if (parsed) {
            objects.set(key, { num: pairs[i].num, gen: 0, value: parsed.value, streamBytes: null });
          }
        } catch {
          continue;
        }
      }
    }
  }

  let hasDictObj = false;
  for (const obj of objects.values()) {
    if (obj.value.kind === 'dict') {
      hasDictObj = true;
      break;
    }
  }
  if (!hasDictObj) {
    throw new Error('Malformed PDF: no valid PDF dictionary objects found.');
  }

  return { objects, trailers, resolve, resolveObj };
}

function stripContentStreamComments(text) {
  let out = '';
  let inString = false;
  let parenDepth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < text.length) {
        i += 1;
        out += text[i];
      } else if (ch === '(') {
        parenDepth += 1;
      } else if (ch === ')') {
        parenDepth -= 1;
        if (parenDepth === 0) {
          inString = false;
        }
      }
      continue;
    }
    if (ch === '(') {
      inString = true;
      parenDepth = 1;
      out += ch;
      continue;
    }
    if (ch === '%') {
      while (i < text.length && text[i] !== '\n' && text[i] !== '\r') {
        i += 1;
      }
      out += '\n';
      continue;
    }
    out += ch;
  }
  return out;
}

function collectPages(catalog, objects, resolve) {
  const pages = [];
  const seen = new Set();

  function addPage(dict) {
    if (dict && dict.kind === 'dict' && dictName(dict, 'Type') === 'Page' && !seen.has(dict)) {
      seen.add(dict);
      pages.push(dict);
    }
  }

  function walkPages(nodeVal, depth) {
    if (depth > 32) {
      return;
    }
    const node = resolve(nodeVal);
    if (!node || node.kind !== 'dict' || seen.has(node)) {
      return;
    }
    const t = dictName(node, 'Type');
    if (t === 'Page') {
      addPage(node);
      return;
    }
    if (t === 'Pages') {
      seen.add(node);
      const kids = resolve(dictGet(node, 'Kids'));
      if (kids && kids.kind === 'array') {
        for (const kid of kids.items) {
          walkPages(kid, depth + 1);
        }
      }
    }
  }

  if (catalog) {
    walkPages(dictGet(catalog, 'Pages'), 0);
  }
  for (const obj of objects.values()) {
    if (obj.value.kind === 'dict' && dictName(obj.value, 'Type') === 'Page') {
      addPage(obj.value);
    }
  }
  return pages;
}

function collectStructElements(structRoot, objects, resolve) {
  const elems = [];
  const seen = new Set();

  function walk(val, depth) {
    if (depth > 64) {
      return;
    }
    const node = resolve(val);
    if (!node) {
      return;
    }
    if (node.kind === 'array') {
      for (const item of node.items) {
        walk(item, depth + 1);
      }
      return;
    }
    if (node.kind === 'dict') {
      if (seen.has(node)) {
        return;
      }
      seen.add(node);
      if (dictName(node, 'S')) {
        elems.push(node);
      }
      const k = dictGet(node, 'K');
      if (k) {
        walk(k, depth + 1);
      }
    }
  }

  if (structRoot) {
    walk(structRoot, 0);
  }
  for (const obj of objects.values()) {
    if (obj.value.kind === 'dict' && dictName(obj.value, 'S') && !seen.has(obj.value)) {
      walk(obj.value, 0);
    }
  }
  return elems;
}

function collectFonts(pages, objects, resolve) {
  const fonts = [];
  const seen = new Set();

  function addFont(dict) {
    if (dict && dict.kind === 'dict' && !seen.has(dict)) {
      seen.add(dict);
      fonts.push(dict);
    }
  }

  for (const page of pages) {
    const res = resolve(dictGet(page, 'Resources'));
    const fontMap = res ? resolve(dictGet(res, 'Font')) : null;
    if (fontMap && fontMap.kind === 'dict') {
      for (const fontVal of fontMap.map.values()) {
        addFont(resolve(fontVal));
      }
    }
  }

  for (const obj of objects.values()) {
    const d = obj.value;
    if (d.kind !== 'dict') {
      continue;
    }
    const t = dictName(d, 'Type');
    const st = dictName(d, 'Subtype');
    if (t === 'Font' || (st && FONT_SUBTYPES.has(st)) || dictName(d, 'BaseFont')) {
      addFont(d);
    }
  }
  return fonts;
}

function isFontEmbedded(fontDict, resolve, resolveObj, visited) {
  if (!fontDict || fontDict.kind !== 'dict' || visited.has(fontDict)) {
    return true;
  }
  visited.add(fontDict);
  const subtype = dictName(fontDict, 'Subtype');
  if (subtype === 'Type3') {
    return true;
  }
  if (subtype === 'Type0') {
    const desc = resolve(dictGet(fontDict, 'DescendantFonts'));
    if (!desc || desc.kind !== 'array' || desc.items.length === 0) {
      return false;
    }
    return desc.items.every((item) => isFontEmbedded(resolve(item), resolve, resolveObj, visited));
  }
  const baseFont = dictName(fontDict, 'BaseFont');
  if (baseFont && STANDARD_14_FONTS.has(baseFont)) {
    return true;
  }
  const fd = resolve(dictGet(fontDict, 'FontDescriptor'));
  if (!fd || fd.kind !== 'dict') {
    return false;
  }
  for (const key of ['FontFile', 'FontFile2', 'FontFile3']) {
    const ffVal = dictGet(fd, key);
    if (!ffVal) {
      continue;
    }
    const ffObj = resolveObj(ffVal);
    if (ffObj && ffObj.streamBytes && ffObj.streamBytes.length > 0) {
      return true;
    }
  }
  return false;
}

async function hasTextInPageStreams(pages, resolve, resolveObj) {
  for (const page of pages) {
    const contentsVal = dictGet(page, 'Contents');
    if (!contentsVal) {
      continue;
    }
    const resolvedContents = resolve(contentsVal);
    const streamRefs = resolvedContents && resolvedContents.kind === 'array'
      ? resolvedContents.items
      : [contentsVal];
    for (const ref of streamRefs) {
      const stmObj = resolveObj(ref);
      const decoded = await decodeStreamBytes(stmObj, resolve);
      if (!decoded) {
        continue;
      }
      const clean = stripContentStreamComments(bytesToLatin1(decoded));
      if (/\bBT\b[\s\S]{0,4000}?(?:\bTj\b|\bTJ\b|['"])[\s\S]{0,4000}?\bET\b/.test(clean)) {
        return true;
      }
    }
  }
  return false;
}

async function inspectPdfBytes(rawBytes, kernel, fileName = 'document.pdf') {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (bytes.length === 0) {
    throw new Error('Malformed PDF: file is empty.');
  }
  if (bytes.length > MAX_PDF_BYTES) {
    throw new Error(`PDF exceeds 50 MiB local inspection limit (${bytes.length} bytes).`);
  }
  if (!hasPdfMagic(bytes)) {
    throw new Error('Malformed PDF: file does not start with a valid %PDF- header.');
  }

  const { objects, trailers, resolve, resolveObj } = await parsePdfDocument(bytes);

  let catalog = null;
  for (let i = trailers.length - 1; i >= 0; i -= 1) {
    const root = resolve(dictGet(trailers[i], 'Root'));
    if (root && root.kind === 'dict' && (!dictName(root, 'Type') || dictName(root, 'Type') === 'Catalog')) {
      catalog = root;
      break;
    }
  }
  if (!catalog) {
    for (const obj of objects.values()) {
      if (obj.value.kind === 'dict' && dictName(obj.value, 'Type') === 'Catalog') {
        catalog = obj.value;
        break;
      }
    }
  }

  let infoDict = null;
  for (let i = trailers.length - 1; i >= 0; i -= 1) {
    const info = resolve(dictGet(trailers[i], 'Info'));
    if (info && info.kind === 'dict') {
      infoDict = info;
      break;
    }
  }
  if (!infoDict) {
    for (const obj of objects.values()) {
      const d = obj.value;
      if (d.kind !== 'dict') {
        continue;
      }
      const t = dictName(d, 'Type');
      if (t === 'Page' || t === 'Annot' || t === 'Outlines') {
        continue;
      }
      const titleVal = resolve(dictGet(d, 'Title'));
      if (titleVal && titleVal.kind === 'string' && titleVal.value.trim().length > 0) {
        infoDict = d;
        break;
      }
    }
  }

  const pages = collectPages(catalog, objects, resolve);
  const pageCount = pages.length;

  const markInfo = catalog ? resolve(dictGet(catalog, 'MarkInfo')) : null;
  const markedVal = markInfo && markInfo.kind === 'dict' ? resolve(dictGet(markInfo, 'Marked')) : null;
  const marked = Boolean(markedVal && markedVal.kind === 'bool' && markedVal.value === true);

  const structRoot = catalog ? resolve(dictGet(catalog, 'StructTreeRoot')) : null;
  const structTree = Boolean(
    structRoot &&
    structRoot.kind === 'dict' &&
    (!dictName(structRoot, 'Type') || dictName(structRoot, 'Type') === 'StructTreeRoot')
  );

  const langVal = catalog ? resolve(dictGet(catalog, 'Lang')) : null;
  const lang = Boolean(
    langVal &&
    langVal.kind === 'string' &&
    /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/.test(langVal.value.trim())
  );

  const metaObj = catalog ? resolveObj(dictGet(catalog, 'Metadata')) : null;
  const metaDecoded = metaObj && metaObj.value.kind === 'dict' ? await decodeStreamBytes(metaObj, resolve) : null;
  const xmpText = metaDecoded ? UTF8_DECODER.decode(metaDecoded) : '';

  const infoTitle = infoDict ? resolve(dictGet(infoDict, 'Title')) : null;
  const catalogTitle = catalog ? resolve(dictGet(catalog, 'Title')) : null;
  const hasTitle = Boolean(
    (infoTitle && infoTitle.kind === 'string' && infoTitle.value.trim().length > 0) ||
    (catalogTitle && catalogTitle.kind === 'string' && catalogTitle.value.trim().length > 0) ||
    /<dc:title\b[^>]*>[\s\S]*?<rdf:li\b[^>]*>[^<\s][^<]*<\/rdf:li>/i.test(xmpText)
  );
  const vp = catalog ? resolve(dictGet(catalog, 'ViewerPreferences')) : null;
  const ddtVal = vp && vp.kind === 'dict' ? resolve(dictGet(vp, 'DisplayDocTitle')) : null;
  const hasDisplayDocTitle = Boolean(ddtVal && ddtVal.kind === 'bool' && ddtVal.value === true);
  const titleDisplay = hasTitle && hasDisplayDocTitle;

  const xmpPdfUa = Boolean(
    xmpText &&
    (/<pdfuaid:part>\s*[12]\s*<\/pdfuaid:part>/i.test(xmpText) || /pdfuaid:part\s*=\s*["'][12]["']/i.test(xmpText))
  );

  const outlines = catalog ? resolve(dictGet(catalog, 'Outlines')) : null;
  const hasValidOutlines = Boolean(
    outlines &&
    outlines.kind === 'dict' &&
    (!dictName(outlines, 'Type') || dictName(outlines, 'Type') === 'Outlines')
  );
  const bookmarks = pageCount === 1 || (pageCount > 1 && hasValidOutlines);

  const roleMap = new Map();
  if (structTree) {
    const rmDict = resolve(dictGet(structRoot, 'RoleMap'));
    if (rmDict && rmDict.kind === 'dict') {
      for (const [k, v] of rmDict.map.entries()) {
        if (v && v.kind === 'name') {
          roleMap.set(k, v.value);
        }
      }
    }
  }
  const structElems = collectStructElements(structTree ? structRoot : null, objects, resolve);
  const figures = structElems.filter((el) => {
    const role = dictName(el, 'S');
    return role === 'Figure' || (role && roleMap.get(role) === 'Figure');
  });
  const altText = figures.every((fig) => {
    const alt = resolve(dictGet(fig, 'Alt'));
    if (alt && alt.kind === 'string' && alt.value.trim().length > 0) {
      return true;
    }
    const actual = resolve(dictGet(fig, 'ActualText'));
    return Boolean(actual && actual.kind === 'string' && actual.value.trim().length > 0);
  });

  const hasActualText = structElems.some((el) => {
    const actual = resolve(dictGet(el, 'ActualText'));
    return Boolean(actual && actual.kind === 'string' && actual.value.trim().length > 0);
  });
  const textLayer = (await hasTextInPageStreams(pages, resolve, resolveObj)) || hasActualText;

  const fontDicts = collectFonts(pages, objects, resolve);
  const fonts = fontDicts.every((font) => isFontEmbedded(font, resolve, resolveObj, new Set()));

  const tabOrder = pageCount > 0 && pages.every((p) => dictName(p, 'Tabs') === 'S');

  const results = {
    iso_14289_marked: marked,
    iso_14289_struct_tree: structTree,
    iso_14289_lang: lang,
    iso_14289_title_display: titleDisplay,
    iso_14289_xmp_pdfua: xmpPdfUa,
    iso_14289_bookmarks: bookmarks,
    iso_14289_alt_text: altText,
    iso_14289_text_layer: textLayer,
    iso_14289_fonts: fonts,
    iso_14289_tab_order: tabOrder,
  };

  let clauseMask = 0;
  const clauses = ISO_14289_CLAUSES.map((clause) => {
    const passed = Boolean(results[clause.id]);
    if (passed) {
      clauseMask |= clause.bit;
    }
    return { ...clause, passed };
  });

  const kernelGrade = kernel.gradePdfUa(clauseMask);
  const fileSha256 = await sha256Hex(bytes);

  return {
    kind: 'pdf_ua_audit',
    fileName,
    byteLength: bytes.length,
    pageCount,
    fileSha256,
    clauseMask,
    kernelGrade,
    clauses,
  };
}

function parseHtmlTagAttributes(tagText) {
  const attrs = new Map();
  let i = 1;
  const len = tagText.length;
  while (i < len && /[A-Za-z0-9:-]/.test(tagText[i])) {
    i += 1;
  }
  const end = tagText.endsWith('>') ? len - 1 : len;
  while (i < end) {
    while (i < end && /[\s/]/.test(tagText[i])) {
      i += 1;
    }
    if (i >= end) {
      break;
    }
    const nameStart = i;
    while (i < end && !/[\s=/>"'`]/.test(tagText[i])) {
      i += 1;
    }
    const rawName = tagText.slice(nameStart, i).toLowerCase();
    if (!rawName) {
      i += 1;
      continue;
    }
    while (i < end && /\s/.test(tagText[i])) {
      i += 1;
    }
    let val = '';
    if (i < end && tagText[i] === '=') {
      i += 1;
      while (i < end && /\s/.test(tagText[i])) {
        i += 1;
      }
      if (i < end && (tagText[i] === '"' || tagText[i] === "'")) {
        const q = tagText[i];
        i += 1;
        const valStart = i;
        while (i < end && tagText[i] !== q) {
          i += 1;
        }
        val = tagText.slice(valStart, i);
        if (i < end && tagText[i] === q) {
          i += 1;
        }
      } else {
        const valStart = i;
        while (i < end && !/[\s>]/.test(tagText[i])) {
          i += 1;
        }
        val = tagText.slice(valStart, i);
      }
    }
    if (!attrs.has(rawName)) {
      attrs.set(rawName, val.trim());
    }
  }
  return attrs;
}

function auditMarkdownWcag(markdownText, filePath = 'note.md') {
  const lines = String(markdownText || '').split(/\r?\n/);
  const findings = [];
  let inFence = false;
  let fenceChar = '';
  let lastHeadingLevel = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();

    if (/^(`{3,}|~{3,})/.test(trimmed)) {
      const ch = trimmed[0];
      if (!inFence) {
        inFence = true;
        fenceChar = ch;
      } else if (ch === fenceChar) {
        inFence = false;
        fenceChar = '';
      }
      continue;
    }
    if (inFence) {
      continue;
    }

    const heading = /^(#{1,6})\s+(.+)$/.exec(trimmed);
    if (heading) {
      const level = heading[1].length;
      if (lastHeadingLevel > 0 && level > lastHeadingLevel + 1) {
        findings.push({
          rule: 'WCAG-1.3.1-HEADING-SKIP',
          severity: 'error',
          file: filePath,
          line: lineNo,
          message: `Skipped heading level from H${lastHeadingLevel} to H${level}.`,
        });
      }
      lastHeadingLevel = level;
    }

    if (/!\[\s*\]\([^)]+\)/.test(raw)) {
      findings.push({
        rule: 'WCAG-1.1.1-IMG-ALT',
        severity: 'error',
        file: filePath,
        line: lineNo,
        message: 'Markdown image is missing descriptive alternative text inside ![alt](...).',
      });
    }

    const htmlImgs = raw.match(/<img\b[^>]*>/gi) || [];
    for (const tag of htmlImgs) {
      const attrs = parseHtmlTagAttributes(tag);
      if (!attrs.has('alt')) {
        findings.push({
          rule: 'WCAG-1.1.1-HTML-IMG',
          severity: 'error',
          file: filePath,
          line: lineNo,
          message: 'Raw HTML <img> tag is missing an alt attribute.',
        });
      } else if (attrs.get('alt') === '') {
        findings.push({
          rule: 'WCAG-1.1.1-HTML-IMG-DECORATIVE',
          severity: 'info',
          file: filePath,
          line: lineNo,
          message: 'Raw HTML <img> has explicit empty alt="" (valid for decorative images per W3C WAI); verify image is decorative.',
        });
      }
    }

    const linkRe = /(?<!!)\[([^\]]+)\]\(([^)]+)\)/g;
    let lm = linkRe.exec(raw);
    while (lm !== null) {
      const linkText = lm[1].trim();
      if (VAGUE_LINK_RE.test(linkText)) {
        findings.push({
          rule: 'WCAG-2.4.4-LINK-TEXT',
          severity: 'warning',
          file: filePath,
          line: lineNo,
          message: `Link text "${linkText}" is non-descriptive for screen readers.`,
        });
      }
      lm = linkRe.exec(raw);
    }

    const strippedLinks = raw.replace(/!?\[[^\]]*\]\([^)]*\)/g, '').replace(/`[^`]*`/g, '');
    if (/(?:^|\s)https?:\/\/\S+/.test(strippedLinks)) {
      findings.push({
        rule: 'WCAG-2.4.4-BARE-URL',
        severity: 'warning',
        file: filePath,
        line: lineNo,
        message: 'Raw bare URL found; wrap links in descriptive [label](url) Markdown text.',
      });
    }

    if (i + 1 < lines.length && /^\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?$/.test(lines[i + 1].trim())) {
      const cells = trimmed.replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
      if (cells.some((c) => c.length === 0)) {
        findings.push({
          rule: 'WCAG-1.3.1-EMPTY-TABLE-HDR',
          severity: 'warning',
          file: filePath,
          line: lineNo,
          message: 'Markdown table header row contains one or more empty column headings.',
        });
      }
    }
  }

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const score = Math.max(0, 100 - errorCount * 15 - warningCount * 5);

  return {
    kind: 'markdown_wcag_audit',
    filePath,
    score,
    passed: errorCount === 0,
    errorCount,
    warningCount,
    findings,
  };
}

function isAllowedCtaUrl(url) {
  return Object.values(ALLOWED_CTA_URLS).includes(String(url || ''));
}

function renderVaultAuditMarkdown(pdfReports, mdReports, kernelSha256) {
  const lines = [
    '# AccessTag PDF/UA & WCAG Structural Pre-Check Report',
    '',
    `- **Engine:** AccessTag Local 0-Import Idris 2 Wasm64 Kernel (\`${String(kernelSha256 || '').slice(0, 16)}...\`)`,
    `- **PDFs Audited:** ${pdfReports.length}`,
    `- **Markdown Notes Audited:** ${mdReports.length}`,
    `- **Privacy:** 100% local offline execution (zero files uploaded)`,
    `- **Scope:** Automated structural pre-check only; does not replace full veraPDF validation or manual screen-reader testing.`,
    '',
    '## PDF/UA-1 (ISO 14289-1) Structural Pre-Check Results',
    '',
  ];

  if (pdfReports.length === 0) {
    lines.push('_No PDF files found in vault._', '');
  } else {
    lines.push('| File | Score | Status | Critical OK | Failing Clauses | SHA-256 (Prefix) |');
    lines.push('|---|---:|---|---|---|---|');
    for (const r of pdfReports) {
      const failing = r.clauses.filter((c) => !c.passed).map((c) => c.id).join(', ') || 'None';
      lines.push(`| \`${r.fileName}\` | ${r.kernelGrade.score}/100 | ${String(r.kernelGrade.status).toUpperCase()} | ${r.kernelGrade.critical_ok ? 'YES' : 'NO'} | ${failing} | \`${r.fileSha256.slice(0, 12)}\` |`);
    }
    lines.push('');
  }

  lines.push('## Markdown WCAG 2.2 Findings', '');
  const mdWithIssues = mdReports.filter((m) => m.findings.length > 0);
  if (mdWithIssues.length === 0) {
    lines.push('_Zero WCAG 2.2 findings across audited Markdown notes._', '');
  } else {
    for (const m of mdWithIssues) {
      lines.push(`### ${m.filePath} (Score: ${m.score}/100)`, '');
      for (const f of m.findings) {
        lines.push(`- **Line ${f.line}** \`${f.rule}\` (${f.severity}): ${f.message}`);
      }
      lines.push('');
    }
  }

  lines.push(
    '## Optional Hosted PDF Remediation',
    '',
    `- [Single PDF Remediation ($19)](${ALLOWED_CTA_URLS.singleDoc})`,
    `- [Agency 25-PDF Pack](${ALLOWED_CTA_URLS.agencyPack})`,
    `- [Agency Monthly Remediation](${ALLOWED_CTA_URLS.agencyMonthly})`,
    ''
  );
  return lines.join('\n');
}

module.exports = {
  ALLOWED_CTA_URLS,
  ISO_14289_CLAUSES,
  decodeBase64Bytes,
  sha256Hex,
  loadAccessTagKernel,
  inspectPdfBytes,
  auditMarkdownWcag,
  isAllowedCtaUrl,
  renderVaultAuditMarkdown,
};
