// Run after building the website and running the reelback-trace capture example.
// Node with native TypeScript support. Pass the example's output directory.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { decodeTrace, parseJson } from '../src/components/rbtrace.ts';

const output = process.argv[2];
const wasm = await readFile(new URL('../public/wasm/reelback_demo.wasm', import.meta.url));
const { instance: { exports: api } } = await WebAssembly.instantiate(wasm);
const data = await readFile(join(output, 'capture.rbtrace'));
const json = parseJson(await readFile(join(output, 'capture.json'), 'utf8'));
assert.ok(data.length > 16384);
const decoded = decodeTrace(data, api);
for (const frame of json.frames) {
  for (const sample of frame.components) {
    assert.equal(sample.name, json.header.components.find(c => c.id === sample.component).name);
    delete sample.name; // Binary frames reference names through the dictionary.
  }
}
assert.deepEqual(decoded, json);
assert.equal(decoded.frames.length, 240);
assert.equal(decoded.frames[0].events[0].b, '18446744073709551615');
for (const index of [0, 16384, data.length - 1]) {
  data[index] ^= 1;
  assert.throws(() => decodeTrace(data, api), /integrity/);
  data[index] ^= 1;
}
assert.throws(() => parseJson('{"header":{},"frames":[]}'));
console.log('NetDbg binary, JSON and checksum oracles passed.');
