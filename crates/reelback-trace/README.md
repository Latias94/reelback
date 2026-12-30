# reelback-trace

Structured `#![no_std]` NetTrace (`RBTRC01`) BLAKE3-authenticated binary recorder/reader, JSON exporter, multi-peer timeline merger, and optional zero-dependency live `std` SSE bridge (`TraceSseServer`) for Reelback NetDbg.

Features: `std` *(default; disable with `default-features = false` for `#![no_std] + alloc`)*.

See the [crate API](https://docs.rs/reelback-trace) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
