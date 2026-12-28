const METHOD_GRADE_PDF_UA = 0;
const METHOD_GRADE_DELTA = 1;
const MAX_PDF_BYTES = 50 * 1024 * 1024;
const MAX_STREAMS_TO_INFLATE = 256;
const MAX_SINGLE_STREAM_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_INFLATED_BYTES = 8 * 1024 * 1024;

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

const STREAM_MARKER = new Uint8Array([115, 116, 114, 101, 97, 109]);
const ENDSTREAM_MARKER = new Uint8Array([101, 110, 100, 115, 116, 114, 101, 97, 109]);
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

function indexOfSequence(haystack, needle, fromIndex) {
  outer: for (let i = fromIndex; i <= haystack.length - needle.length; i += 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) {
        continue outer;
      }
    }
    return i;
  }
  return -1;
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

async function extractInflatedText(bytes) {
  const chunks = [];
  let cursor = 0;
  let streamsChecked = 0;
  let totalInflated = 0;

  while (cursor < bytes.length && streamsChecked < MAX_STREAMS_TO_INFLATE && totalInflated < MAX_TOTAL_INFLATED_BYTES) {
    const start = indexOfSequence(bytes, STREAM_MARKER, cursor);
    if (start === -1) {
      break;
    }
    let dataStart = start + STREAM_MARKER.length;
    if (bytes[dataStart] === 13 && bytes[dataStart + 1] === 10) {
      dataStart += 2;
    } else if (bytes[dataStart] === 10 || bytes[dataStart] === 13) {
      dataStart += 1;
    } else {
      cursor = dataStart;
      continue;
    }

    const end = indexOfSequence(bytes, ENDSTREAM_MARKER, dataStart);
    if (end === -1) {
      break;
    }
    let dataEnd = end;
    while (dataEnd > dataStart && (bytes[dataEnd - 1] === 10 || bytes[dataEnd - 1] === 13)) {
      dataEnd -= 1;
    }

    const rawSlice = bytes.subarray(dataStart, dataEnd);
    cursor = end + ENDSTREAM_MARKER.length;
    if (rawSlice.length < 2 || rawSlice.length > MAX_SINGLE_STREAM_BYTES) {
      continue;
    }
    if (rawSlice[0] === 0x78) {
      streamsChecked += 1;
      const inflated = await inflateZlibChunk(rawSlice);
      if (inflated && inflated.length > 0) {
        totalInflated += inflated.length;
        chunks.push(bytesToLatin1(inflated));
      }
    }
  }
  return chunks.join('\n');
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

async function inspectPdfBytes(rawBytes, kernel, fileName = 'document.pdf') {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (bytes.length === 0) {
    throw new Error('PDF file is empty.');
  }
  if (bytes.length > MAX_PDF_BYTES) {
    throw new Error(`PDF exceeds 50 MiB local inspection limit (${bytes.length} bytes).`);
  }
  if (!hasPdfMagic(bytes)) {
    throw new Error('File does not start with a valid %PDF- header.');
  }

  const rawText = bytesToLatin1(bytes);
  const inflatedText = await extractInflatedText(bytes);
  const combined = `${rawText}\n${inflatedText}`;

  const marked = /\/MarkInfo\s*<<[^>]*\/Marked\s+true/is.test(combined) || /\/Marked\s+true/i.test(combined);
  const structTree = /\/StructTreeRoot\b/.test(combined);
  const lang = /\/Lang\s*\(\s*[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*\s*\)/.test(combined) || /\/Lang\s*<[0-9A-Fa-f]{4,}>/.test(combined);
  const hasTitle = /\/Title\s*\([^)]+\)/.test(combined) || /\/Title\s*<[0-9A-Fa-f]{4,}>/.test(combined) || /<dc:title>[\s\S]*?<rdf:li[^>]*>[^<\s]+/i.test(combined);
  const hasDisplayDocTitle = /\/DisplayDocTitle\s+true/i.test(combined);
  const titleDisplay = hasTitle && hasDisplayDocTitle;
  const xmpPdfUa = /pdfuaid:part\s*[=>]\s*["']?[12]["']?/i.test(combined);

  const pageMatches = combined.match(/\/Type\s*\/Page\b(?!s\b)/g);
  const pageCount = Math.max(1, pageMatches ? pageMatches.length : 1);
  const bookmarks = pageCount <= 1 || /\/Outlines\b/.test(combined);

  const figureMatches = combined.match(/\/S\s*\/Figure\b/g);
  const figureCount = figureMatches ? figureMatches.length : 0;
  const altMatches = combined.match(/\/Alt\s*(?:\([^)]+\)|<[0-9A-Fa-f]{4,}>)/g);
  const altCount = altMatches ? altMatches.length : 0;
  const altText = figureCount === 0 || altCount >= figureCount;

  const textLayer = /\bBT\b[\s\S]{0,4000}?\bT[jJ]\b/.test(combined) || /\/ActualText\s*\([^)]+\)/.test(combined);

  const baseFonts = [];
  const baseFontRe = /\/BaseFont\s*\/([A-Za-z0-9_+.-]+)/g;
  let match = baseFontRe.exec(combined);
  while (match !== null) {
    baseFonts.push(match[1]);
    match = baseFontRe.exec(combined);
  }
  const hasEmbeddedFont = /\/FontFile[23]?\b/.test(combined);
  const onlyStandard14 = baseFonts.length === 0 || baseFonts.every((name) => STANDARD_14_FONTS.has(name));
  const fonts = hasEmbeddedFont || onlyStandard14;
  const tabOrder = /\/Tabs\s*\/S\b/.test(combined);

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
      if (!/\balt\s*=\s*(?:"[^"\s][^"]*"|'[^'\s][^']*')/i.test(tag)) {
        findings.push({
          rule: 'WCAG-1.1.1-HTML-IMG',
          severity: 'error',
          file: filePath,
          line: lineNo,
          message: 'Raw HTML <img> tag is missing a non-empty alt attribute.',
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
    '# AccessTag ADA Title II & WCAG 2.2 Vault Audit Report',
    '',
    `- **Engine:** AccessTag Local 0-Import Idris 2 Wasm64 Kernel (\`${String(kernelSha256 || '').slice(0, 16)}...\`)`,
    `- **PDFs Audited:** ${pdfReports.length}`,
    `- **Markdown Notes Audited:** ${mdReports.length}`,
    `- **Privacy:** 100% local offline execution (zero files uploaded)`,
    '',
    '## PDF/UA-1 (ISO 14289-1) Results',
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

  lines.push('## Markdown WCAG 2.2 AA Findings', '');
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
    '## Optional Automated PDF Remediation',
    '',
    `- [Single PDF Remediation & Certificate ($19)](${ALLOWED_CTA_URLS.singleDoc})`,
    `- [Agency 25-PDF Compliance Pack](${ALLOWED_CTA_URLS.agencyPack})`,
    `- [Agency Monthly Unlimited Remediation](${ALLOWED_CTA_URLS.agencyMonthly})`,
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
