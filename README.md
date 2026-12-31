# AccessTag ADA PDF & WCAG Auditor for Obsidian

100% local, offline, zero-login **PDF/UA-1 (ISO 14289-1) structural pre-check** and **Markdown WCAG 2.2** linter for Obsidian vaults (Desktop and Mobile).

PDF clause grading over the extracted 10-clause bitmask runs inside an embedded `0`-import zero-GMP `0BSD` `%default total` Idris 2 Wasm64 kernel (`accesstag_kernel.wasm`, `66,245 B`, `idris-llvm f78178b2`) bundled directly inside `main.js`. Your PDFs and notes never leave your device.

> **Scope:** Automated structural pre-check only. Passing these checks does **not** guarantee full PDF/UA or WCAG conformance and does **not** replace full `veraPDF` validation or manual keyboard and screen-reader testing.

## Features

- **Object-Aware PDF/UA-1 Structural Pre-Check (10 ISO 14289-1 Properties):** Parses PDF indirect objects, dictionaries, arrays, object streams (`/ObjStm`), and FlateDecode streams (via `DecompressionStream('deflate')`) while ignoring `%` comments and rejecting malformed PDFs (missing `%PDF-`, missing `%%EOF`, zero valid indirect objects, or unterminated objects/streams). Checks Catalog `/MarkInfo << /Marked true >>`, Catalog `/StructTreeRoot`, Catalog `/Lang`, Document `/Title` + Catalog `/ViewerPreferences << /DisplayDocTitle true >>`, Catalog `/Metadata` XMP `pdfuaid:part`, Catalog `/Outlines` for multi-page documents, per-`/Figure` `/Alt` (or `/ActualText`), resolved Page `/Contents` text operators (`BT ... Tj/TJ ... ET`) or `/ActualText`, per-font embedding (`/FontDescriptor` -> `/FontFile[23]` stream) for non-Standard-14 fonts, and per-Page `/Tabs /S`.
- **Markdown WCAG 2.2 Note Linter (6 Checks):** Detects missing image alt text (`![](...)` and parsed `<img ...>` `alt` attributes), skipped heading levels (`H1 -> H3`), vague link labels (`click here`, `read more`), raw unlabeled URLs, and empty Markdown table headers while ignoring fenced code blocks.
- **Vault-Wide Structural Report:** Generates a Markdown pre-check report note inside your vault with clause-by-clause scores, line numbers, SHA-256 file hashes, and remediation guidance.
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

## Optional Hosted PDF Remediation

- **$19 30-Day Instant Pass (Stripe — one-time, zero auto-renewal):** [https://accesstag.neuramance.com/go/pass](https://accesstag.neuramance.com/go/pass)
- **$19 9-in-1 All-Access Pass (unlocks AccessTag + all 9 Neuramance APIs/MCP & 14 OpenVSX extensions):** [https://verify.neuramance.com/go/pass](https://verify.neuramance.com/go/pass) ([Whop](https://verify.neuramance.com/go/all-access))
- **Hosted PDF/UA Remediation & Pricing:** [https://accesstag.neuramance.com/#pricing](https://accesstag.neuramance.com/#pricing)
