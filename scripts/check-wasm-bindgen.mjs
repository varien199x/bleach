import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * Verify that the installed host `wasm-bindgen-cli` version matches the exact
 * resolved `wasm-bindgen` version in Cargo.lock (source of truth) and that
 * Cargo.toml's dependency declaration is satisfied by that resolved version.
 *
 * Supports both bare string (`wasm-bindgen = "0.2.130"`) and table form
 * (`wasm-bindgen = { version = "0.2.130", features = [...] }`).
 */
export function parseCargoTomlWasmBindgen(cargoTomlText) {
  const bare = cargoTomlText.match(/^\s*wasm-bindgen\s*=\s*"([^"]+)"/m);
  if (bare) return bare[1].trim();
  const table = cargoTomlText.match(
    /^\s*wasm-bindgen\s*=\s*\{[^}\n]*\bversion\s*=\s*"([^"]+)"[^}\n]*\}/m,
  );
  if (table) return table[1].trim();
  return null;
}

export function parseCargoLockWasmBindgen(cargoLockText) {
  const blocks = cargoLockText.split(/\[\[package\]\]/);
  for (const block of blocks) {
    if (/^\s*name\s*=\s*"wasm-bindgen"\s*$/m.test(block)) {
      const m = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
      if (m) return m[1].trim();
    }
  }
  return null;
}

function parseSemver(v) {
  const m = v.trim().match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function satisfiesRequirement(resolved, req) {
  const res = parseSemver(resolved);
  if (!res) return false;
  const trimmed = req.trim();
  if (trimmed.startsWith('=')) {
    return resolved === trimmed.slice(1).trim();
  }
  const clean = trimmed.replace(/^[\^~]/, '');
  const parts = clean.split('.').map((p) => Number(p));
  if (parts.some((n) => Number.isNaN(n))) return false;
  const [maj, min = 0, pat = 0] = parts;
  if (trimmed.startsWith('~')) {
    return res[0] === maj && res[1] === min && res[2] >= pat;
  }
  // Cargo default caret semantics
  if (maj > 0) {
    return res[0] === maj && (res[1] > min || (res[1] === min && res[2] >= pat));
  }
  if (min > 0) {
    return res[0] === 0 && res[1] === min && res[2] >= pat;
  }
  return res[0] === 0 && res[1] === 0 && res[2] === pat;
}

function main() {
  const tomlPath = resolve(process.env.BLEACH_CARGO_TOML || 'Cargo.toml');
  const lockPath = resolve(process.env.BLEACH_CARGO_LOCK || 'Cargo.lock');

  const cargoToml = readFileSync(tomlPath, 'utf8');
  const cargoLock = readFileSync(lockPath, 'utf8');

  const tomlReq = parseCargoTomlWasmBindgen(cargoToml);
  if (!tomlReq) {
    console.error(`Could not find wasm-bindgen dependency in ${tomlPath}`);
    process.exit(1);
  }

  const resolved = parseCargoLockWasmBindgen(cargoLock);
  if (!resolved) {
    console.error(`Could not find resolved wasm-bindgen package in ${lockPath}`);
    process.exit(1);
  }

  if (!satisfiesRequirement(resolved, tomlReq)) {
    console.error(
      `Cargo.lock resolved wasm-bindgen ${resolved} does not satisfy Cargo.toml requirement "${tomlReq}"`,
    );
    process.exit(1);
  }

  const actual =
    process.env.BLEACH_BINDGEN_VERSION?.trim() ||
    execFileSync('wasm-bindgen', ['--version'], { encoding: 'utf8' }).trim();

  if (actual !== `wasm-bindgen ${resolved}`) {
    console.error(
      `wasm-bindgen host/guest mismatch! Cargo.lock resolves "wasm-bindgen ${resolved}" (Cargo.toml: "${tomlReq}"), found "${actual}".\n` +
        `Fix: run cargo install wasm-bindgen-cli --version ${resolved} --locked`,
    );
    process.exit(1);
  }

  console.log(
    `Verified wasm-bindgen host == Cargo.lock guest (${actual}; Cargo.toml req "${tomlReq}")`,
  );
}

main();
