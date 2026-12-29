# AGENTS.md

## Verified Commands

Run from the repository root with Rust `1.100.0` (pinned in `rust-toolchain.toml`). Keep one active
Cargo invocation per `CARGO_TARGET_DIR` and leave Cargo's default multi-core build parallelism intact.

```powershell
python tools/check_boundaries.py
cargo fmt --all -- --check
cargo deny --workspace check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-features
cargo test --workspace --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
node website/scripts/check-snippets.mjs
cargo check --target wasm32-unknown-unknown -p reelback-wire --no-default-features --features verim
cargo check --target wasm32-unknown-unknown -p reelback-core --no-default-features
cargo check --target wasm32-unknown-unknown -p reelback-relay --no-default-features
cargo check --target wasm32-unknown-unknown -p reelback-steam --no-default-features
cargo check --target wasm32-unknown-unknown -p reelback-udp --no-default-features
cargo check --target wasm32-unknown-unknown -p reelback --no-default-features --features derive
cargo clippy --target wasm32-unknown-unknown -p reelback-webtransport-web -- -D warnings
```

For fast inner-loop test feedback, run `cargo nextest run --workspace --profile fast`.
For 3-way determinism (`x86_64 == ARM64 == wasm32`) + Wasm32 bundle budgets, run
`python tools/check_wasm_budget.py`; for real Headless Chromium WebTransport six-lane E2E, run
`node tools/browser_wt_e2e.mjs`.
For release benchmarks and multi-transport load/anti-HoL testing, run `cargo bench -p reelback-stress`,
`cargo bench --manifest-path benchmarks/compare/Cargo.toml --bench bandwidth_density`,
`cargo run --release -p reelback-stress --bin reelback_loadgen`, and `hol_bench` (scale VOPR DST
sweeps via `REELBACK_DST_SEEDS=<N>` or reproduce one seed via `REELBACK_DST_SEED=<u64|0xhex>`).

## Hard Repository Invariants

- **Core purity & `#![no_std]` boundary.** Keep `reelback-wire`, `reelback-core`, `reelback-simnet`,
  `reelback-baryx`, `reelback-relay`, `reelback-steam`, `reelback-trace`, `reelback-udp` (core
  Sans-IO protocol), `reelback-webtransport-web`, and root `reelback` `#![no_std]` (with `alloc`
  where needed; `reelback-wire` core bit-codec stays allocation-free on caller slices) and keep
  `#![forbid(unsafe_code)]` on every workspace crate.
  Keep `tokio`, `wtransport`, `tokio-tungstenite`, `str0m`, `web-sys`, `bevy_ecs`, `wgpu`, `winit`,
  and `openssl-sys` out of the core and facade dependency graphs (enforced by
  `tools/check_boundaries.py` and `deny.toml`).
- **Engine & physics extensibility by capability tiers.** Keep `reelback-core` free of any physics
  engine or ECS dependency. Integrate physics engines exclusively through orthogonal traits
  (`ReplicateShadow`, `RollbackBackend`, and optional `NonDestructiveReconcile`,
  `PortableCheckpoint`, `DeterminismDiagnostics`) in separate adapter crates (`reelback-baryx` for
  Tier-3 `baryx 0.6` integration; host engines own their own adapters).
- **Zero-panic library discipline.** Return typed errors (`EncodeError`, `DecodeError`,
  `SessionError`, `TransportError`) on untrusted input, capacity limits, or host failures; keep
  `unwrap`, `expect`, `panic`, and unchecked `indexing_slicing` denied in library crates.
- **Deterministic wire & hash contracts.** Use domain-separated `blake3` (`pure`) for schema and
  state digests, canonical global dyadic fixed-point `i64` coordinates (via `verim` when enabled)
  with unwrapped `dq: i64` residuals, and strict wire gates rejecting `NaN`, `±Inf`, subnormals,
  `< 1e-20`, reserved codes, non-zero trailing bit padding, and quaternion sphere overflow.
- **Single history ownership & transactional rollback.** `reelback-core` owns rollback history
  slots, frame/generation tags, and confirmation frontiers; the host owns the live world. Execute
  rollbacks through `execute_reconcile` / `execute_advance` with off-ring rescue capture and typed
  `AbortDisposition`, failing closed (`Poisoned` / `Halted`) if rescue fails.
- **Semantic six-lane transport & ACK purity.** Route `InputAck`, `StateAck`, and
  `BaselineMissing` strictly on `Lane::UnreliableFast` (never `Lane::ReliableOrdered`). Keep smart
  transports free of software retransmission (zero double-ARQ) and keep fragment reassembly strictly
  lazy and bounded.
- **Public repository hygiene.** Keep `pub mod __private`, `process::abort()`, and `mem::forget()`
  out of library code; keep `/repo-ref` untracked and read-only.

## Architecture Map

| Read for | Source |
| --- | --- |
| Subsystem boundaries, workspace DAG, and 5 extension seams | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Accepted architectural contracts (ADR-0001 through ADR-0006) | [docs/adr/README.md](docs/adr/README.md) |
| Dependency purity, `no_std`, and `unsafe` enforcement | [tools/check_boundaries.py](tools/check_boundaries.py) |
| Determinism clippy bans and dependency supply-chain policy | [clippy.toml](clippy.toml), [deny.toml](deny.toml) |
| Layered test profiles and anti-hang timeouts | [.config/nextest.toml](.config/nextest.toml) |
