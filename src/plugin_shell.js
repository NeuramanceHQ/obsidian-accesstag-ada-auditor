const obsidian = require('obsidian');

class AuditResultModal extends obsidian.Modal {
  constructor(app, report, kernelInfo) {
    super(app);
    this.report = report;
    this.kernelInfo = kernelInfo;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();

    if (this.report.kind === 'pdf_ua_audit') {
      const grade = this.report.kernelGrade;
      contentEl.createEl('h2', { text: `PDF/UA-1 Audit: ${this.report.fileName}` });
      const summary = contentEl.createDiv({ cls: 'accesstag-modal-summary' });
      const passed = grade.status === 'pass';
      summary.createEl('div', {
        text: `Score: ${grade.score}/100 · Status: ${String(grade.status).toUpperCase()} · Critical Gates OK: ${grade.critical_ok ? 'YES' : 'NO'} (${grade.passed}/10 clauses)`,
        cls: passed ? 'accesstag-badge-pass' : 'accesstag-badge-fail',
      });
      summary.createEl('div', {
        text: `Kernel: 0-import Wasm64 (${this.kernelInfo.sha256.slice(0, 12)}...) · File SHA-256: ${this.report.fileSha256.slice(0, 16)}...`,
      });

      const list = contentEl.createEl('ul', { cls: 'accesstag-clause-list' });
      for (const c of this.report.clauses) {
        const li = list.createEl('li', { cls: 'accesstag-clause-item' });
        li.createEl('strong', { text: `${c.passed ? '[PASS]' : '[FAIL]'} ${c.title}: ` });
        li.createSpan({ text: c.passed ? 'Satisfied' : c.remediation });
      }
    } else {
      contentEl.createEl('h2', { text: `WCAG 2.2 Note Audit: ${this.report.filePath}` });
      const summary = contentEl.createDiv({ cls: 'accesstag-modal-summary' });
      summary.createEl('div', {
        text: `Score: ${this.report.score}/100 · Errors: ${this.report.errorCount} · Warnings: ${this.report.warningCount}`,
        cls: this.report.passed ? 'accesstag-badge-pass' : 'accesstag-badge-fail',
      });

      const list = contentEl.createEl('ul', { cls: 'accesstag-clause-list' });
      if (this.report.findings.length === 0) {
        list.createEl('li', { cls: 'accesstag-clause-item', text: 'Zero WCAG 2.2 accessibility defects detected.' });
      } else {
        for (const f of this.report.findings) {
          const li = list.createEl('li', { cls: 'accesstag-clause-item' });
          li.createEl('strong', { text: `Line ${f.line} [${f.rule}]: ` });
          li.createSpan({ text: f.message });
        }
      }
    }

    const ctaRow = contentEl.createDiv({ cls: 'accesstag-cta-row' });
    const links = [
      { label: 'Single PDF Remediation ($19)', url: ALLOWED_CTA_URLS.singleDoc },
      { label: 'Agency Compliance Pack', url: ALLOWED_CTA_URLS.agencyPack },
      { label: 'Agency Monthly Pro', url: ALLOWED_CTA_URLS.agencyMonthly },
    ];
    for (const item of links) {
      const a = ctaRow.createEl('a', { text: item.label, href: item.url });
      a.setAttr('target', '_blank');
      a.setAttr('rel', 'noopener noreferrer');
    }
  }

  onClose() {
    this.contentEl.empty();
  }
}

class AccessTagSettingTab extends obsidian.PluginSettingTab {
  constructor(app, plugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  display() {
    const { containerEl } = this;
    containerEl.empty();
    containerEl.createEl('h2', { text: 'AccessTag ADA PDF & WCAG Auditor' });

    new obsidian.Setting(containerEl)
      .setName('Vault audit report path')
      .setDesc('Markdown note path created when running a full-vault ADA Title II audit.')
      .addText((text) => text
        .setPlaceholder('AccessTag-ADA-Audit-Report.md')
        .setValue(this.plugin.settings.reportPath)
        .onChange(async (value) => {
          this.plugin.settings.reportPath = value.trim() || 'AccessTag-ADA-Audit-Report.md';
          await this.plugin.saveSettings();
        }));

    new obsidian.Setting(containerEl)
      .setName('Local 0-import Wasm64 kernel')
      .setDesc(`Embedded SHA-256: ${EMBEDDED_WASM_SHA256} (100% offline, zero telemetry).`);
  }
}

class AccessTagAdaAuditorPlugin extends obsidian.Plugin {
  async onload() {
    this.settings = Object.assign({ reportPath: 'AccessTag-ADA-Audit-Report.md' }, await this.loadData());
    this.kernelPromise = null;

    this.addRibbonIcon('shield-check', 'AccessTag: Audit Active File (PDF/UA or WCAG)', () => {
      this.auditActiveFile();
    });

    this.addCommand({
      id: 'audit-active-file',
      name: 'Audit Active File (PDF/UA Wasm64 or Markdown WCAG 2.2)',
      callback: () => this.auditActiveFile(),
    });

    this.addCommand({
      id: 'audit-entire-vault',
      name: 'Audit Entire Vault & Create ADA Title II Report Note',
      callback: () => this.auditVault(),
    });

    this.addCommand({
      id: 'open-remediation-plans',
      name: 'Open AccessTag Bulk PDF Remediation Plans',
      callback: () => {
        if (typeof window !== 'undefined' && typeof window.open === 'function') {
          window.open(ALLOWED_CTA_URLS.pricing, '_blank', 'noopener,noreferrer');
        }
      },
    });

    this.addSettingTab(new AccessTagSettingTab(this.app, this));
  }

  async getKernel() {
    if (!this.kernelPromise) {
      this.kernelPromise = loadAccessTagKernel(decodeBase64Bytes(EMBEDDED_WASM_BASE64));
    }
    return this.kernelPromise;
  }

  async saveSettings() {
    await this.saveData(this.settings);
  }

  async auditActiveFile() {
    const file = this.app.workspace.getActiveFile();
    if (!file) {
      new obsidian.Notice('Open a PDF or Markdown note first.');
      return null;
    }
    const ext = String(file.extension || '').toLowerCase();
    if (ext === 'pdf') {
      const kernel = await this.getKernel();
      const buf = await this.app.vault.readBinary(file);
      const report = await inspectPdfBytes(new Uint8Array(buf), kernel, file.path);
      new AuditResultModal(this.app, report, kernel).open();
      return report;
    }
    if (ext === 'md') {
      const text = await this.app.vault.read(file);
      const report = auditMarkdownWcag(text, file.path);
      new AuditResultModal(this.app, report, { sha256: EMBEDDED_WASM_SHA256 }).open();
      return report;
    }
    new obsidian.Notice(`Unsupported file extension ".${ext}". Open a .pdf or .md file.`);
    return null;
  }

  async auditVault() {
    const kernel = await this.getKernel();
    const files = this.app.vault.getFiles();
    const pdfReports = [];
    const mdReports = [];

    for (const file of files) {
      const ext = String(file.extension || '').toLowerCase();
      if (ext === 'pdf') {
        try {
          const buf = await this.app.vault.readBinary(file);
          pdfReports.push(await inspectPdfBytes(new Uint8Array(buf), kernel, file.path));
        } catch {
          continue;
        }
      } else if (ext === 'md' && file.path !== this.settings.reportPath) {
        const text = await this.app.vault.read(file);
        mdReports.push(auditMarkdownWcag(text, file.path));
      }
    }

    const mdOut = renderVaultAuditMarkdown(pdfReports, mdReports, kernel.sha256);
    const existing = this.app.vault.getAbstractFileByPath(this.settings.reportPath);
    if (existing) {
      await this.app.vault.modify(existing, mdOut);
    } else {
      await this.app.vault.create(this.settings.reportPath, mdOut);
    }
    new obsidian.Notice(`AccessTag audited ${pdfReports.length} PDF(s) and ${mdReports.length} note(s) -> ${this.settings.reportPath}`);
    return { pdfReports, mdReports, reportPath: this.settings.reportPath };
  }
}

module.exports = AccessTagAdaAuditorPlugin;
module.exports.AccessTagAdaAuditorPlugin = AccessTagAdaAuditorPlugin;
module.exports.engine = {
  ALLOWED_CTA_URLS,
  ISO_14289_CLAUSES,
  EMBEDDED_WASM_SHA256,
  decodeBase64Bytes,
  sha256Hex,
  loadAccessTagKernel,
  inspectPdfBytes,
  auditMarkdownWcag,
  isAllowedCtaUrl,
  renderVaultAuditMarkdown,
};
