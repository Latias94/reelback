import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { homedir } from 'node:os';
import { resolve } from 'node:path';

const root = resolve(fileURLToPath(new URL('../../', import.meta.url)));
const target = resolve(
  process.env.REELBACK_WASM_DEMO_TARGET_DIR
    || process.env.CARGO_TARGET_DIR
    || resolve(root, 'website/wasm-demo/target'),
);
const triple = 'wasm32-unknown-unknown';

// Remap paths so zero host-local paths appear inside the published WASM artifact.
const flags = process.env.CARGO_ENCODED_RUSTFLAGS?.split('\x1f')
  ?? process.env.RUSTFLAGS?.split(/\s+/).filter(Boolean)
  ?? [];
flags.push(
  '--remap-path-prefix=' + homedir() + '=/home',
  '--remap-path-prefix=' + (process.env.CARGO_HOME || resolve(homedir(), '.cargo')) + '=/cargo',
  '--remap-path-prefix=' + root + '=/reelback',
);

execFileSync(
  'cargo',
  [
    'build',
    '--locked',
    '--manifest-path',
    'website/wasm-demo/Cargo.toml',
    '--target',
    triple,
    '--target-dir',
    target,
    '--release',
  ],
  {
    cwd: root,
    stdio: 'inherit',
    env: { ...process.env, CARGO_ENCODED_RUSTFLAGS: flags.join('\x1f') },
  },
);

const output = resolve(root, 'website/public/wasm');
mkdirSync(output, { recursive: true });
copyFileSync(
  resolve(target, triple, 'release/reelback_demo.wasm'),
  resolve(output, 'reelback_demo.wasm'),
);
