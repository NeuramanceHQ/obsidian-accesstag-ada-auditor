import assert from 'node:assert/strict';
import fs from 'node:fs';
import Module from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const EXPECTED_WASM_SHA = 'f1264e5bb0af45add2753ff88804147b8991be8e13e9590def4a3f19d9631730';

function loadBuiltPlugin() {
  const notices = [];
  const openedModals = [];
  const mockObsidian = {
    Plugin: class {
      constructor(app, manifest) {
        this.app = app;
        this.manifest = manifest;
        this.commands = [];
      }
      addRibbonIcon() {}
      addCommand(cmd) {
        this.commands.push(cmd);
      }
      addSettingTab() {}
      async loadData() {
        return {};
      }
      async saveData() {}
    },
    Modal: class {
      constructor(app) {
        this.app = app;
        this.contentEl = {
          empty() {},
          createEl() { return { createEl() { return this; }, createSpan() {}, setAttr() {} }; },
          createDiv() { return { createEl() { return { setAttr() {} }; } }; },
        };
      }
      open() {
        openedModals.push(this);
        this.onOpen();
      }
    },
    PluginSettingTab: class {
      constructor(app, plugin) {
        this.app = app;
        this.plugin = plugin;
      }
    },
    Setting: class {
      setName() { return this; }
      setDesc() { return this; }
      addText() { return this; }
    },
    Notice: class {
      constructor(msg) {
        notices.push(msg);
      }
    },
  };

  const origLoad = Module._load;
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === 'obsidian') {
      return mockObsidian;
    }
    return origLoad.call(this, request, parent, isMain);
  };
  try {
    const req = Module.createRequire(import.meta.url);
    const mainPath = path.join(ROOT, 'main.js');
    delete req.cache[mainPath];
    const PluginClass = req(mainPath);
    return { PluginClass, notices, openedModals };
  } finally {
    Module._load = origLoad;
  }
}

function makeMinimalPdf(body, compressedPayload = null) {
  const parts = [Buffer.from(`%PDF-1.7\n${body}\n`, 'latin1')];
  if (compressedPayload) {
    const z = zlib.deflateSync(Buffer.from(compressedPayload, 'latin1'));
    parts.push(Buffer.from(`10 0 obj\n<< /Filter /FlateDecode /Length ${z.length} >>\nstream\n`, 'latin1'));
    parts.push(z);
    parts.push(Buffer.from('\nendstream\nendobj\n', 'latin1'));
  }
  parts.push(Buffer.from('%%EOF\n', 'latin1'));
  return Buffer.concat(parts);
}

test('Built main.js embeds byte-identical 0-import accesstag_kernel.wasm and passes 1,024/1,024 masks + 1,000-call zero-leak', async () => {
  const { PluginClass } = loadBuiltPlugin();
  const { engine } = PluginClass;
  assert.equal(engine.EMBEDDED_WASM_SHA256, EXPECTED_WASM_SHA);

  const plugin = new PluginClass({}, {});
  const kernel = await plugin.getKernel();
  assert.equal(kernel.importCount, 0);
  assert.equal(kernel.sizeBytes, 66245);
  assert.equal(kernel.sha256, EXPECTED_WASM_SHA);

  for (let mask = 0; mask < 1024; mask += 1) {
    const res = kernel.gradePdfUa(mask);
    assert.equal(res.proof_erased, true);
    assert.equal(res.totality, 'total');
    assert.ok(res.score >= 0 && res.score <= 100);
  }
  assert.equal(kernel.gradePdfUa(1023).score, 100);
  assert.equal(kernel.gradePdfUa(1023).status, 'pass');
  assert.equal(kernel.gradePdfUa(1023).critical_ok, true);
  assert.equal(kernel.gradePdfUa(0).score, 0);
  assert.equal(kernel.gradePdfUa(0).status, 'fail');
  assert.equal(kernel.gradePdfUa(0).critical_ok, false);

  const delta = kernel.gradeRemediationDelta(0, 1023);
  assert.equal(delta.score_delta, 100);
  assert.equal(delta.improved, true);

  const pagesBefore = kernel.memoryPages();
  for (let i = 0; i < 1000; i += 1) {
    kernel.gradePdfUa(i & 1023);
  }
  assert.equal(kernel.memoryPages(), pagesBefore);
});

test('PDF/UA-1 inspector scores compliant, failing, and FlateDecode zlib-compressed PDFs accurately', async () => {
  const { PluginClass } = loadBuiltPlugin();
  const plugin = new PluginClass({}, {});
  const kernel = await plugin.getKernel();

  const compliantPdf = makeMinimalPdf(
    '1 0 obj << /Type /Catalog /MarkInfo << /Marked true >> /StructTreeRoot 2 0 R /Lang (en-US) /Title (Budget Report) /ViewerPreferences << /DisplayDocTitle true >> /Outlines 3 0 R /Metadata 4 0 R /Pages 5 0 R >> endobj\n'
    + '2 0 obj << /Type /StructTreeRoot /K [ << /S /Figure /Alt (Budget chart) >> ] >> endobj\n'
    + '3 0 obj << /Type /Outlines /Count 1 >> endobj\n'
    + '4 0 obj << /Type /Metadata /Subtype /XML >> stream\n<x:xmpmeta><pdfuaid:part>1</pdfuaid:part></x:xmpmeta>\nendstream endobj\n'
    + '5 0 obj << /Type /Pages /Kids [6 0 R] /Count 1 >> endobj\n'
    + '6 0 obj << /Type /Page /Tabs /S /Contents 10 0 R /Resources << /Font << /F1 7 0 R >> >> >> endobj\n'
    + '7 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj',
    'BT /F1 12 Tf (Annual Municipal Budget) Tj ET'
  );
  const passRep = await PluginClass.engine.inspectPdfBytes(compliantPdf, kernel, 'budget.pdf');
  assert.equal(passRep.clauseMask, 1023);
  assert.equal(passRep.kernelGrade.score, 100);
  assert.equal(passRep.kernelGrade.status, 'pass');
  assert.equal(passRep.kernelGrade.critical_ok, true);

  const brokenPdf = makeMinimalPdf('1 0 obj << /Type /Page /S /Figure /BaseFont /CustomFont >> endobj\n2 0 obj << /Type /Page >> endobj');
  const failRep = await PluginClass.engine.inspectPdfBytes(brokenPdf, kernel, 'scan.pdf');
  assert.equal(failRep.clauseMask, 0);
  assert.equal(failRep.kernelGrade.score, 0);
  assert.equal(failRep.kernelGrade.status, 'fail');
  assert.equal(failRep.kernelGrade.critical_ok, false);
});

test('Rejects malformed PDFs and prevents comment, Figure/Alt, Font, and Page Tabs false accepts', async () => {
  const { PluginClass } = loadBuiltPlugin();
  const plugin = new PluginClass({}, {});
  const kernel = await plugin.getKernel();

  const commentOnlyPdf = Buffer.from(
    '%PDF-1.7\n'
    + '% /MarkInfo << /Marked true >> /StructTreeRoot /Lang (en) /Title (Test) /DisplayDocTitle true pdfuaid:part=1 /Type /Page /S /Figure /Alt (Comment only) BT (Comment only) Tj ET /Tabs /S\n'
    + '%%EOF\n',
    'latin1'
  );
  await assert.rejects(() => PluginClass.engine.inspectPdfBytes(commentOnlyPdf, kernel, 'comment-only.pdf'), /Malformed PDF/);

  const missingEof = Buffer.from('%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n', 'latin1');
  await assert.rejects(() => PluginClass.engine.inspectPdfBytes(missingEof, kernel, 'no-eof.pdf'), /Malformed PDF/);

  const unclosedDict = Buffer.from('%PDF-1.7\n1 0 obj << /Type /Catalog\n%%EOF\n', 'latin1');
  await assert.rejects(() => PluginClass.engine.inspectPdfBytes(unclosedDict, kernel, 'unclosed.pdf'), /Malformed PDF/);

  const commentInjectedShell = makeMinimalPdf(
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n'
    + '2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n'
    + '3 0 obj << /Type /Page >> endobj\n'
    + '4 0 obj << /Type /Page >> endobj\n'
    + '% /MarkInfo << /Marked true >> /StructTreeRoot /Lang (en) /Title (Test) /DisplayDocTitle true pdfuaid:part=1 /S /Figure /Alt (Comment only) BT (Comment only) Tj ET /Tabs /S /Outlines'
  );
  const shellRep = await PluginClass.engine.inspectPdfBytes(commentInjectedShell, kernel, 'shell.pdf');
  const shellById = new Map(shellRep.clauses.map((c) => [c.id, c.passed]));
  assert.equal(shellRep.kernelGrade.critical_ok, false);
  for (const id of [
    'iso_14289_marked',
    'iso_14289_struct_tree',
    'iso_14289_lang',
    'iso_14289_title_display',
    'iso_14289_xmp_pdfua',
    'iso_14289_bookmarks',
    'iso_14289_text_layer',
    'iso_14289_tab_order',
  ]) {
    assert.equal(shellById.get(id), false, `Expected comment-spoofed clause ${id} to fail`);
  }

  const mixedDefectPdf = makeMinimalPdf(
    '1 0 obj << /Type /Catalog /MarkInfo << /Marked true >> /StructTreeRoot 2 0 R /Lang (en-US) /Title (Mixed) /ViewerPreferences << /DisplayDocTitle true >> /Outlines 3 0 R /Metadata 4 0 R /Pages 5 0 R >> endobj\n'
    + '2 0 obj << /Type /StructTreeRoot /K [ << /S /Figure /Alt (Chart A) >> << /S /Figure >> << /S /P /Alt (Decoy) >> ] >> endobj\n'
    + '3 0 obj << /Type /Outlines /Count 2 >> endobj\n'
    + '4 0 obj << /Type /Metadata /Subtype /XML >> stream\n<x:xmpmeta><pdfuaid:part>1</pdfuaid:part></x:xmpmeta>\nendstream endobj\n'
    + '5 0 obj << /Type /Pages /Kids [6 0 R 7 0 R] /Count 2 >> endobj\n'
    + '6 0 obj << /Type /Page /Tabs /S /Contents 10 0 R /Resources << /Font << /F1 8 0 R /F2 11 0 R >> >> >> endobj\n'
    + '7 0 obj << /Type /Page /Contents 10 0 R >> endobj\n'
    + '8 0 obj << /Type /Font /Subtype /TrueType /BaseFont /EmbeddedCustom /FontDescriptor 9 0 R >> endobj\n'
    + '9 0 obj << /Type /FontDescriptor /FontName /EmbeddedCustom /FontFile2 12 0 R >> endobj\n'
    + '11 0 obj << /Type /Font /Subtype /TrueType /BaseFont /UnembeddedCustom >> endobj\n'
    + '12 0 obj << /Length 4 >> stream\nTTF0\nendstream endobj',
    'BT /F1 12 Tf (Hello) Tj ET'
  );
  const mixedRep = await PluginClass.engine.inspectPdfBytes(mixedDefectPdf, kernel, 'mixed.pdf');
  const mixedById = new Map(mixedRep.clauses.map((c) => [c.id, c.passed]));
  assert.equal(mixedById.get('iso_14289_alt_text'), false);
  assert.equal(mixedById.get('iso_14289_fonts'), false);
  assert.equal(mixedById.get('iso_14289_tab_order'), false);
});

test('Markdown WCAG 2.2 auditor catches all 6 defect classes including data-alt spoof while ignoring fenced code blocks', async () => {
  const { PluginClass, notices, openedModals } = loadBuiltPlugin();
  const dirtyMd = [
    '# Title',
    '### Skipped Level',
    '![](diagram.png)',
    '<img src="chart.png" data-alt="Not an alt attribute">',
    'See [click here](https://example.com) or https://example.com/raw',
    '| Name | |',
    '| --- | --- |',
    '| Alice | 100 |',
    '```markdown',
    '![](ignored-inside-fence.png)',
    '### Ignored Heading',
    '```',
  ].join('\n');

  const mdRep = PluginClass.engine.auditMarkdownWcag(dirtyMd, 'notes/draft.md');
  const rules = new Set(mdRep.findings.map((f) => f.rule));
  assert.ok(rules.has('WCAG-1.3.1-HEADING-SKIP'));
  assert.ok(rules.has('WCAG-1.1.1-IMG-ALT'));
  assert.ok(rules.has('WCAG-1.1.1-HTML-IMG'));
  assert.ok(rules.has('WCAG-2.4.4-LINK-TEXT'));
  assert.ok(rules.has('WCAG-2.4.4-BARE-URL'));
  assert.ok(rules.has('WCAG-1.3.1-EMPTY-TABLE-HDR'));
  assert.equal(mdRep.findings.length, 6);

  const missingAltRep = PluginClass.engine.auditMarkdownWcag('<img src="chart.png">', 'missing.md');
  assert.equal(missingAltRep.passed, false);
  assert.equal(missingAltRep.errorCount, 1);
  assert.equal(missingAltRep.score, 85);
  assert.equal(missingAltRep.findings[0].rule, 'WCAG-1.1.1-HTML-IMG');

  const dataAltRep = PluginClass.engine.auditMarkdownWcag('<img src="chart.png" data-alt="Not alt">', 'data-alt.md');
  assert.equal(dataAltRep.passed, false);
  assert.equal(dataAltRep.errorCount, 1);
  assert.equal(dataAltRep.score, 85);
  assert.equal(dataAltRep.findings[0].rule, 'WCAG-1.1.1-HTML-IMG');

  const emptyAltRep = PluginClass.engine.auditMarkdownWcag('<img src="divider.png" alt="">', 'decorative.md');
  assert.equal(emptyAltRep.passed, true);
  assert.equal(emptyAltRep.errorCount, 0);
  assert.equal(emptyAltRep.warningCount, 0);
  assert.equal(emptyAltRep.score, 100);
  assert.equal(emptyAltRep.findings.length, 1);
  assert.equal(emptyAltRep.findings[0].rule, 'WCAG-1.1.1-HTML-IMG-DECORATIVE');
  assert.equal(emptyAltRep.findings[0].severity, 'info');

  const nonemptyAltRep = PluginClass.engine.auditMarkdownWcag('<img src="logo.png" alt="Neuramance logo">', 'nonempty.md');
  assert.equal(nonemptyAltRep.passed, true);
  assert.equal(nonemptyAltRep.errorCount, 0);
  assert.equal(nonemptyAltRep.score, 100);
  assert.equal(nonemptyAltRep.findings.length, 0);

  const createdFiles = new Map();
  const samplePdf = makeMinimalPdf('1 0 obj << /Type /Page >> endobj');
  const pdfFile = { path: 'docs/notice.pdf', extension: 'pdf' };
  const mdFile = { path: 'notes/draft.md', extension: 'md' };

  const mockApp = {
    workspace: { getActiveFile: () => pdfFile },
    vault: {
      getFiles: () => [pdfFile, mdFile],
      readBinary: async () => samplePdf.buffer.slice(samplePdf.byteOffset, samplePdf.byteOffset + samplePdf.byteLength),
      read: async () => dirtyMd,
      getAbstractFileByPath: (p) => createdFiles.get(p) || null,
      create: async (p, content) => { createdFiles.set(p, content); },
      modify: async (p, content) => { createdFiles.set(p, content); },
    },
  };

  const plugin = new PluginClass(mockApp, {});
  await plugin.onload();
  assert.equal(plugin.commands.length, 3);
  await plugin.auditActiveFile();
  assert.equal(openedModals.length, 1);

  const vaultRes = await plugin.auditVault();
  assert.equal(vaultRes.pdfReports.length, 1);
  assert.equal(vaultRes.mdReports.length, 1);
  const reportText = createdFiles.get('AccessTag-ADA-Audit-Report.md');
  assert.ok(reportText.includes('docs/notice.pdf'));
  assert.ok(reportText.includes('notes/draft.md'));
  assert.ok(notices.some((n) => n.includes('AccessTag audited 1 PDF(s)')));
});

test('Obsidian manifest, versions.json, and live Stripe /go/ CTA funnel endpoints pass strict checks', async () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf-8'));
  const versions = JSON.parse(fs.readFileSync(path.join(ROOT, 'versions.json'), 'utf-8'));
  assert.equal(manifest.id, 'accesstag-ada-auditor');
  assert.equal(manifest.version, '1.0.0');
  assert.equal(manifest.isDesktopOnly, false);
  assert.equal(versions['1.0.0'], manifest.minAppVersion);

  for (const key of ['singleDoc', 'agencyPack', 'agencyMonthly']) {
    const url = loadBuiltPlugin().PluginClass.engine.ALLOWED_CTA_URLS[key];
    const resp = await fetch(url, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(10000) });
    assert.equal(resp.status, 302, `Expected HTTP 302 from ${url}, got ${resp.status}`);
  }
});
