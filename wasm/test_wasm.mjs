import fs from "node:fs";
import path from "node:path";

const wasmPath = path.resolve("bin/softgrep_core.wasm");
const bytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
if (imports.length !== 0) {
  console.error(`FAIL: wasm32 has ${imports.length} host imports (must be 0)`);
  process.exit(1);
}
const inst = await WebAssembly.instantiate(mod, {});
const exp = inst.exports;
const digest = (exp.sg_wasm_selftest_digest() >>> 0);
if (digest === 0) {
  console.error("FAIL: sg_wasm_selftest_digest returned 0");
  process.exit(1);
}
console.log(JSON.stringify({
  wasm_bytes: bytes.length,
  wasm_imports: imports.length,
  wasm_selftest_digest: "0x" + digest.toString(16).padStart(8, "0"),
  wasm_pass: true
}));
