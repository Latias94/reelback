import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Compile and execute every ```rust block across website MDX pages and imported docs/*.md
// without touching the root workspace Cargo.toml / Cargo.lock.
const website = fileURLToPath(new URL('../', import.meta.url));
const dir = resolve(website, '.astro/snippets');
const docs = resolve(website, 'src/content/docs');
mkdirSync(resolve(dir, 'src'), { recursive: true });

writeFileSync(
  resolve(dir, 'Cargo.toml'),
  [
    '[package]',
    'name = "reelback-doc-snippets"',
    'version = "0.0.0"',
    'edition = "2024"',
    '[workspace]',
    '[dependencies]',
    'reelback = { path = "../../..", features = ["std", "simnet", "derive"] }',
    'reelback-relay = { path = "../../../crates/reelback-relay" }',
  ].join('\n'),
);

const modules = ['#![allow(dead_code)]'];
const seen = new Set();

const collect = (file, label) => {
  if (seen.has(file)) return;
  seen.add(file);
  const text = readFileSync(file, 'utf8');
  for (const [, code] of text.matchAll(/```rust\r?\n([\s\S]*?)```/g)) {
    modules.push(
      `mod ${label}_${modules.length} {\n`
        + code.replace(/^fn main\(/m, '#[test]\nfn example(')
        + '\n}',
    );
  }
  for (const [, rel] of text.matchAll(/^\s*import\b[^'"]*from\s+['"](\.[^'"]+\.md)['"]/gm)) {
    const target = resolve(file, '..', rel);
    collect(target, `${label}_inc`);
  }
};

for (const name of readdirSync(docs, { recursive: true }).sort()) {
  if (!name.endsWith('.mdx')) continue;
  const label = name.slice(0, -4).replace(/[^a-z0-9]/gi, '_');
  collect(resolve(docs, name), label);
}

if (modules.length < 2) throw new Error('No Rust snippets found in website docs');
writeFileSync(resolve(dir, 'src/lib.rs'), modules.join('\n'));
console.log(`Checking ${modules.length - 1} Rust doc snippets...`);

const snippetTarget =
  process.env.REELBACK_SNIPPETS_TARGET_DIR || process.env.CARGO_TARGET_DIR;
const args = ['test', '--lib', '--manifest-path', resolve(dir, 'Cargo.toml')];
if (snippetTarget) {
  args.push('--target-dir', resolve(snippetTarget));
}
execFileSync('cargo', args, { cwd: website, stdio: 'inherit' });
