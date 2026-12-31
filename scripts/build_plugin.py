import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_WASM_SHA256 = "f1264e5bb0af45add2753ff88804147b8991be8e13e9590def4a3f19d9631730"


def main() -> None:
    wasm_path = ROOT / "wasm" / "accesstag_kernel.wasm"
    wasm_bytes = wasm_path.read_bytes()
    wasm_sha = hashlib.sha256(wasm_bytes).hexdigest()
    if wasm_sha != EXPECTED_WASM_SHA256:
        raise SystemExit(f"Wasm64 SHA-256 mismatch: {wasm_sha} != {EXPECTED_WASM_SHA256}")

    engine_src = (ROOT / "src" / "engine.js").read_text(encoding="utf-8")
    cut = engine_src.rfind("\nmodule.exports =")
    if cut < 0:
        raise SystemExit("Missing module.exports block in src/engine.js")
    engine_body = engine_src[:cut].rstrip()

    shell_src = (ROOT / "src" / "plugin_shell.js").read_text(encoding="utf-8").strip()
    wasm_b64 = base64.b64encode(wasm_bytes).decode("ascii")

    bundle = "\n".join([
        "'use strict';",
        f"const EMBEDDED_WASM_SHA256 = {json.dumps(wasm_sha)};",
        f"const EMBEDDED_WASM_BASE64 = {json.dumps(wasm_b64)};",
        engine_body,
        shell_src,
        "",
    ])

    main_path = ROOT / "main.js"
    main_path.write_text(bundle, encoding="utf-8")

    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    versions = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))
    if versions.get(manifest["version"]) != manifest["minAppVersion"]:
        raise SystemExit("versions.json does not match manifest.json version/minAppVersion")

    print(json.dumps({
        "plugin_id": manifest["id"],
        "version": manifest["version"],
        "main_js_bytes": main_path.stat().st_size,
        "main_js_sha256": hashlib.sha256(main_path.read_bytes()).hexdigest(),
        "wasm_sha256": wasm_sha,
        "wasm_bytes": len(wasm_bytes),
        "manifest_sha256": hashlib.sha256((ROOT / "manifest.json").read_bytes()).hexdigest(),
        "styles_sha256": hashlib.sha256((ROOT / "styles.css").read_bytes()).hexdigest(),
    }, indent=2))


if __name__ == "__main__":
    main()
