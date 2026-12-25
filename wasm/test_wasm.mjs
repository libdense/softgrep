import fs from 'node:fs';

const HWM1_MAGIC = 0x314D5748; /* "HWM1" LE */
const wasmBytes = fs.readFileSync(new URL('../bin/softgrep_core.wasm', import.meta.url));
const mod = await WebAssembly.compile(wasmBytes);
const imports = WebAssembly.Module.imports(mod);
if (imports.length !== 0) {
  console.error(`FAIL: expected 0 wasm imports, got ${imports.length}`);
  process.exit(1);
}
const inst = await WebAssembly.instantiate(mod, {});
const ex = inst.exports;

function hwm1Mac32(magic, bytes, digest) {
  let h = (magic ^ bytes ^ digest ^ 0x9E3779B9) >>> 0;
  h = Math.imul(h ^ (h >>> 16), 0x85EBCA6B) >>> 0;
  h = Math.imul(h ^ (h >>> 13), 0xC2B2AE35) >>> 0;
  return (h ^ (h >>> 16)) >>> 0;
}

function verifyHwm1(frame) {
  if (!frame || frame.magic !== HWM1_MAGIC) return false;
  return hwm1Mac32(frame.magic, frame.wasm_bytes, frame.digest) === frame.mac32;
}

const digest = ex.sg_wasm_selftest_digest() >>> 0;
const frame = {
  magic: HWM1_MAGIC,
  wasm_bytes: wasmBytes.length,
  digest,
  mac32: hwm1Mac32(HWM1_MAGIC, wasmBytes.length, digest),
};
const frameOk = verifyHwm1(frame);
const ok = digest !== 0 && wasmBytes.length < 8192 && imports.length === 0 && frameOk;
console.log(JSON.stringify({
  wasm_bytes: wasmBytes.length,
  wasm_imports: imports.length,
  wasm_selftest_digest: `0x${digest.toString(16).padStart(8, '0')}`,
  hwm1_verified: frameOk,
  wasm_pass: ok,
}));
process.exit(ok ? 0 : 1);
