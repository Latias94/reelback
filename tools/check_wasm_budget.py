#!/usr/bin/env python3
"""Verify 3-way cross-architecture determinism (x86_64 == ARM64 == wasm32),
Wasm32 gzip bundle size budget, and 60 Hz compact-batch decode latency in Node.js.

Uses Python 3.11+ standard library only.
"""

from __future__ import annotations

import gzip
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
PINNED_GOLDEN_DIGEST = "6b2879f732e3202e12b6ebe9292edadb22a9ba00ce2248b057f3445ec1f93edb"
# Full-stack browser demo (`ServerRoom` + `ClientRoom` + `SimNet` + `DeterministicSession`).
# Measured ~164 KiB gzip after Wave C (full Mode B structural lifecycle, CutAssembler, causal
# events, and container consolidation); 192 KiB catches regressions while leaving clean headroom.
MAX_DEMO_GZIP_BYTES = 192 * 1024
MAX_DECODE_60HZ_MS = 2.0


def find_wasm_opt() -> str | None:
    if env := os.environ.get("WASM_OPT"):
        if pathlib.Path(env).is_file():
            return env
    return shutil.which("wasm-opt")


def run_checked(cmd: list[str], cwd: pathlib.Path, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        print(f"FAILED ({proc.returncode}): {' '.join(cmd)}", file=sys.stderr)
        if proc.stdout:
            print(proc.stdout, file=sys.stderr)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        raise SystemExit(proc.returncode)
    return proc.stdout


def main() -> int:
    node = shutil.which("node")
    if not node:
        print("ERROR: `node` is required to execute Wasm32 golden verification.", file=sys.stderr)
        return 1

    base_target = os.environ.get("CARGO_TARGET_DIR")
    golden_env = os.environ.copy()
    demo_env = os.environ.copy()
    if base_target:
        golden_target = pathlib.Path(base_target)
        demo_target = pathlib.Path(base_target)
    else:
        golden_target = ROOT / "tools" / "wasm32-golden" / "target"
        demo_target = ROOT / "website" / "wasm-demo" / "target"
    golden_env["CARGO_TARGET_DIR"] = str(golden_target)
    demo_env["CARGO_TARGET_DIR"] = str(demo_target)

    print("[1/3] Building wasm32-unknown-unknown golden determinism parity runner...")
    run_checked(
        ["cargo", "build", "--release", "--target", "wasm32-unknown-unknown"],
        cwd=ROOT / "tools" / "wasm32-golden",
        env=golden_env,
    )
    golden_wasm = (
        golden_target / "wasm32-unknown-unknown" / "release" / "reelback_wasm32_golden.wasm"
    )
    if not golden_wasm.is_file():
        print(f"ERROR: missing compiled wasm artifact at {golden_wasm}", file=sys.stderr)
        return 1

    print("[2/3] Executing Wasm32 golden vector + 64-entity compact decode bench in Node.js...")
    js_runner = r"""
const fs = require("fs");
const { performance } = require("perf_hooks");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const { memory, run_golden_vector, golden_digest_len, bench_compact_decode } = instance.exports;
  const t0 = performance.now();
  const ptr = run_golden_vector();
  const goldenMs = performance.now() - t0;
  const len = golden_digest_len();
  const digest = Buffer.from(memory.buffer, ptr, len).toString("utf8");

  // Warmup + measure 1000 iterations of 64-entity compact batch decode.
  bench_compact_decode(50);
  const iters = 1000;
  const b0 = performance.now();
  const decoded = bench_compact_decode(iters);
  const bMs = performance.now() - b0;
  const perTickMs = bMs / iters;

  console.log(JSON.stringify({ digest, goldenMs, perTickMs, decoded }));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
    import json

    out = run_checked([node, "-e", js_runner, str(golden_wasm)], cwd=ROOT)
    result = json.loads(out.strip().splitlines()[-1])
    digest = result["digest"]
    per_tick_ms = float(result["perTickMs"])
    print(f"  wasm32 golden digest : {digest}")
    print(f"  pinned x86_64/ARM64  : {PINNED_GOLDEN_DIGEST}")
    print(f"  180-tick + rollback + hot-join time : {result['goldenMs']:.2f} ms")
    print(f"  64-entity compact decode per tick   : {per_tick_ms:.4f} ms (budget <= {MAX_DECODE_60HZ_MS:.2f} ms)")

    if digest != PINNED_GOLDEN_DIGEST:
        print("ERROR: 3-way cross-architecture determinism mismatch (wasm32 != x86_64/ARM64)!", file=sys.stderr)
        return 1
    if per_tick_ms > MAX_DECODE_60HZ_MS:
        print(f"ERROR: Wasm32 compact decode exceeded budget ({per_tick_ms:.4f} ms > {MAX_DECODE_60HZ_MS} ms)", file=sys.stderr)
        return 1

    print("[3/3] Measuring browser client Wasm32 bundle size (website/wasm-demo: core+wire+simnet)...")
    run_checked(
        ["cargo", "build", "--release", "--target", "wasm32-unknown-unknown"],
        cwd=ROOT / "website" / "wasm-demo",
        env=demo_env,
    )
    demo_wasm = demo_target / "wasm32-unknown-unknown" / "release" / "reelback_demo.wasm"
    raw_bytes = demo_wasm.read_bytes()
    opt_bytes = raw_bytes
    wasm_opt = find_wasm_opt()
    if wasm_opt:
        with tempfile.TemporaryDirectory() as td:
            opt_path = pathlib.Path(td) / "opt.wasm"
            run_checked(
                [
                    wasm_opt,
                    "-Oz",
                    "--enable-bulk-memory",
                    "--enable-sign-ext",
                    "--enable-nontrapping-float-to-int",
                    "--enable-mutable-globals",
                    str(demo_wasm),
                    "-o",
                    str(opt_path),
                ],
                cwd=ROOT,
            )
            opt_bytes = opt_path.read_bytes()
    gz_bytes = gzip.compress(opt_bytes, compresslevel=9)
    print(
        f"  reelback_demo.wasm raw={len(raw_bytes):,} B | "
        f"{'wasm-opt -Oz' if wasm_opt else 'no wasm-opt'}={len(opt_bytes):,} B | "
        f"gzip={len(gz_bytes):,} B (budget <= {MAX_DEMO_GZIP_BYTES:,} B)"
    )
    if len(gz_bytes) > MAX_DEMO_GZIP_BYTES:
        print(f"ERROR: Wasm32 gzip size {len(gz_bytes)} exceeds budget {MAX_DEMO_GZIP_BYTES}", file=sys.stderr)
        return 1

    print("check_wasm_budget.py: OK (3-way x86_64 == ARM64 == wasm32 parity + size/decode budgets passed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
