# ADR-0002: Runtime `SchemaTable`, Flat `[u32]` Shadows, and Deterministic Wire Codec

- **Status**: Accepted
- **Date**: 2026-12-25

## Context & Decision Drivers
- Non-self-describing bitstreams generated purely by Rust compile-time `#[derive]` macros cannot be
  decoded, validated, view-filtered, or delta-re-encoded by a zero-physics relay (`reelback-relay`),
  host reflection systems (`nara_reflect`), or cross-language bindings (Godot 4, C ABI, Wasm-TS).
- Unchecked bit-readers, unpadded POD `memcmp`, unbounded collections, and non-canonical floats
  (`NaN`, subnormals, `< 1e-20`, quaternion sphere overflow) break cross-ISA determinism and expose
  servers to memory-amplification attacks.
- Using closed-interval `[min, max]` quantization on tiled half-open world cells causes dual
  boundary encodings (`(cell=0, max) == (cell=1, 0)`) and continuous boundary jitter thrashing.

## Decision Outcome
1. **Runtime `SchemaTable` Over Flat `[u32]` Quantized Records**:
   - Every replicated component registers a closed-algebra `ComponentSchema` declaring fixed field
     kinds (`Bool`, `BoundedU32`, `BoundedI32`, `DyadicI64`, `Quat32`, `Quat62`, `SimF32`,
     `EntityRef`, `InternedId`, `UnitI16`, `EnumU32`), bit widths, quantization bounds, `ViewMask` (`NONE`, `PUBLIC`,
     `INTERPOLATED`, `PREDICTED`, `OWNER`, `ALL`), and static `max_full_bits`.
   - Quantized state lives in aligned flat `[u32]` slices with unused high bits explicitly masked to
     zero on write/decode, guaranteeing deterministic `Eq`, zero-padding `memcmp`, and zero-callback
     bulk FFI (with JS Wasm accessors checking `cachedBuf !== wasm.memory.buffer` against
     `memory.grow` detachment).
   - Hot `[u32]` shadows disallow inline variable-length strings and per-connection serialization
     closures; strings use `InternedId` (`u32`) or `Lane::ReliableBulk`.
   - Schema and protocol fingerprints use domain-separated `blake3` (`pure`, `#![no_std]`): 256-bit
     handshake digest and 64-bit truncated component IDs.
2. **Checked Bitstreams and Per-Field Accounting**:
   - `BitWriter` (64-bit LSB-first scratch) and `BitReader` (64-bit sliding window with stack tail
     fallback on arbitrary `&[u8]`, requiring zero hidden trailing capacity) return typed
     `EncodeError`/`DecodeError` in release builds.
   - `BitReader::finish()` enforces `remaining_bits < 8` with strictly zero trailing padding bits.
   - A one-bit tag selects `Full` or `Delta`. Delta records use a compact visible-field mask
     and choose a residual only when it saves bits. Unchanged projections emit no record.
   - A clear optional presence bit implies zero shadow words and no payload bits. A transition
     to present sends an absolute payload, including when the new value is zero.
   - `FieldBitStats` records actual writer costs and commits only after a successful record.
3. **Canonical Global Dyadic LWC & Strict Wire Gate**:
   - World positions encode as canonical absolute dyadic `i64` lattices via
     `verim::quant::quantize_dyadic_i64` (decoupled from peer-local `shift_origin`): `Full` encodes
     half-open `(div_euclid, rem_euclid)` cells, and `Residual` encodes unwrapped `dq: i64` ZigZag
     deltas (zero boundary flipping and strictly unique canonical representation).
   - Wire decoding validates bounds *before* dequantization: rejects `NaN`, `±Inf`, IEEE subnormals,
     tiny normals `< 1e-20`, reserved `i16::MIN` / quat negative codes, non-canonical varints, and
     smallest-three quaternion sphere overflow via exact integer check `a^2 + b^2 + c^2 <= 2 * max^2`.
   - `DecodeBudget` enforces per-packet, per-peer, and server-global ceilings before any allocation.

## Consequences & Trade-offs
- **Gains**: Quantize once per dirty entity and share read-only `&ShadowTable` across peers; native
  readiness for zero-physics relays and C/Godot/Wasm-TS bindings; zero boundary aliasing across
  large worlds; fuzz-hardened decoding.
- **Costs**: Hot-path replicated fields must fit the closed `SchemaTable` algebra; proc-macro derive
  ergonomics (`reelback-derive`) layer cleanly on top of the runtime schema algebra.

## Considered Options
- **Runtime `SchemaTable` + flat `[u32]` + `blake3` + canonical dyadic `i64` (Chosen)**: Unifies
  Rust, relay, reflection, and cross-language FFI with unique canonical wire encodings.
- **Compile-time `#[derive(NetState)]` + monomorphized `ShadowSlot<Q>` only**: Rejected because
  standalone relays and non-Rust hosts cannot decode or view-filter non-self-describing bitstreams.
- **`L/8` wire cell hysteresis guard band**: Rejected because overlapping cell bands create dual
  wire encodings across 57.8% of 3D space, breaking `Eq`, shared shadows, and canonical digests.
- **FNV-1a 64-bit schema hashes**: Rejected because the ecosystem already standardizes on `#![no_std]`
  `blake3` (`pure`) with far stronger collision resistance.
