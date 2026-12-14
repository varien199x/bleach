import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const cargoToml = readFileSync(resolve('Cargo.toml'), 'utf8');
const match = cargoToml.match(/wasm-bindgen\s*=\s*"([^"]+)"/);
if (!match) {
  console.error('Could not find pinned wasm-bindgen version in Cargo.toml');
  process.exit(1);
}
const expected = match[1];
const actual = execFileSync('wasm-bindgen', ['--version'], { encoding: 'utf8' }).trim();
if (actual !== `wasm-bindgen ${expected}`) {
  console.error(
    `wasm-bindgen host/guest mismatch! Cargo.toml requires "wasm-bindgen ${expected}", found "${actual}".`,
  );
  process.exit(1);
}
console.log(`Verified wasm-bindgen host == guest (${actual})`);
