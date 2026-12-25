import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { homedir } from 'node:os';

const bytes = await readFile(new URL('../public/wasm/reelback_demo.wasm', import.meta.url));
for (const path of [homedir(), fileURLToPath(new URL('../../', import.meta.url))]) {
  assert(!bytes.includes(path), `absolute host path leaked into WASM: ${path}`);
}

const {
  module,
  instance: { exports: api },
} = await WebAssembly.instantiate(bytes, {});
assert.deepEqual(WebAssembly.Module.imports(module), [], 'WASM module must have zero host imports');

function assertRenderFinite() {
  api.render_frame();
  const lc = api.line_count();
  const cc = api.circle_count();
  assert(lc >= 4, `expected >= 4 arena lines, got ${lc}`);
  assert(cc >= 6, `expected >= 6 rendered circles, got ${cc}`);
  const lines = new Float32Array(api.memory.buffer, api.line_buf_ptr(), lc * 5);
  for (let i = 0; i < lc; i++) {
    for (let k = 0; k < 4; k++) {
      assert(Number.isFinite(lines[i * 5 + k]), 'non-finite line coordinate');
    }
  }
  const circles = new Float32Array(api.memory.buffer, api.circle_buf_ptr(), cc * 6);
  for (let i = 0; i < cc; i++) {
    for (let k = 0; k < 3; k++) {
      assert(Number.isFinite(circles[i * 6 + k]), 'non-finite circle geometry');
    }
  }
}

// Scene 0: Mode B Authoritative Sync + Weak-WiFi Interpolation + Teleport + Baseline Heal
assert.equal(api.init_scene(0), 1);
assert.equal(api.set_network_params(120, 5, 340), 1);
for (let t = 0; t < 140; t++) {
  assert.equal(api.step_scene(), 1);
  if (t === 60) assert.equal(api.trigger_teleport(), 1);
  if (t === 85) assert.equal(api.trigger_baseline_evict(), 1);
}
assertRenderFinite();
assert.equal(api.get_tick(), 140);
assert(api.get_bits_per_record_x100() > 0, 'Mode B profiler must record wire bits');
assert(api.get_rollbacks() >= 1, 'Baseline eviction must trigger automatic Lane 0 heal');
console.log({
  scene: 'mode-b',
  tick: api.get_tick(),
  rttMs: api.get_rtt_ms(),
  bitsPerRec: (api.get_bits_per_record_x100() / 100).toFixed(2),
  heals: api.get_rollbacks(),
});

// Scene 1: Mode A Bit-Exact Rollback Arena
assert.equal(api.init_scene(1), 1);
assert.equal(api.set_network_params(90, 4, 1150), 1);
for (let t = 0; t < 180; t++) {
  if (t === 40 || t === 90) assert.equal(api.trigger_teleport(), 1);
  assert.equal(api.step_scene(), 1);
}
assertRenderFinite();
assert.equal(api.get_digest_match(), 1, 'Mode A peers must maintain bit-exact BLAKE3 parity');
assert(api.get_rollbacks() > 0, 'Impaired Mode A arena must execute real rollback replays');
console.log({
  scene: 'mode-a',
  tick: api.get_tick(),
  replaySteps: api.get_rollbacks(),
  digestMatch: api.get_digest_match() === 1,
});

// Scene 2: Tight-MTU Priority Anti-Starvation Lab
assert.equal(api.init_scene(2), 1);
assert.equal(api.set_network_params(0, 0, 280), 1);
for (let t = 0; t < 120; t++) {
  assert.equal(api.step_scene(), 1);
}
assertRenderFinite();
assert(api.get_rollbacks() >= 3, 'Every entity must be sent >= 3 times under tight MTU (zero starvation)');
assert(api.get_bits_per_record_x100() > 0 && api.get_bits_per_record_x100() < 8000);
console.log({
  scene: 'mtu-priority',
  tick: api.get_tick(),
  minEntitySends: api.get_rollbacks(),
  avgBits: (api.get_bits_per_record_x100() / 100).toFixed(2),
});

assert.equal(api.init_scene(3), 0);
console.log(`ALL 3 REELBACK WASM SCENES PASSED (${(bytes.length / 1024).toFixed(1)} KiB).`);
