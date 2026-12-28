# AccessTag ADA PDF & WCAG Auditor for Obsidian

100% local, offline, zero-login **ISO 14289-1 (PDF/UA-1)** and **WCAG 2.2 AA** accessibility auditor for Obsidian vaults (Desktop and Mobile).

Powered by an embedded **`0`-import `%default total` Idris 2 Wasm64 formal verification kernel** (`accesstag_kernel.wasm`, `24,689 B`) bundled directly inside `main.js`. Your PDFs and notes never leave your device.

## Features

- **Local PDF/UA-1 Structural Audit (10 ISO 14289-1 Clauses):** Checks `/MarkInfo /Marked true`, `/StructTreeRoot`, `/Lang`, `/Title` + `/DisplayDocTitle`, `pdfuaid:part` XMP metadata, `/Outlines` bookmarks, `/Figure` `/Alt` text, searchable text layer (`BT...Tj/TJ` or `/ActualText`), embedded fonts, and `/Tabs /S` tab order — including native `DecompressionStream('deflate')` inspection of compressed FlateDecode PDF streams and SHA-256 tamper-evident receipts.
- **Markdown WCAG 2.2 AA Note Linter:** Detects missing image alt text (`![](...)` and `<img ...>`), skipped heading levels (`H1 -> H3`), vague link labels (`click here`, `read more`), raw unlabeled URLs, and empty Markdown table headers while cleanly ignoring fenced code blocks.
- **Vault-Wide ADA Title II Readiness Report:** Generates a structured Markdown compliance report note inside your vault with clause-by-clause scores, line numbers, SHA-256 file hashes, and remediation guidance ahead of the April 26, 2027 DOJ ADA Title II deadline.
- **Desktop & Mobile Compatible (`isDesktopOnly: false`):** Zero external binaries, zero npm runtime dependencies, zero network telemetry.

## Commands

- **Audit Active File (PDF/UA Wasm64 or Markdown WCAG 2.2)**
- **Audit Entire Vault & Create ADA Title II Report Note**
- **Open AccessTag Remediation Plans**

## Build & Verify Locally

```sh
python3 scripts/build_plugin.py
npm test
```

## Bulk PDF Remediation & Signed Compliance Certificates

Need automated PDF/UA tagging, remediation, or agency-wide compliance passes? Visit [https://accesstag.neuramance.com/#pricing](https://accesstag.neuramance.com/#pricing).
