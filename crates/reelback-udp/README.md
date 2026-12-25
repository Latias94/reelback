# reelback-udp

Pure-Rust, `#![no_std]`-core, `#![forbid(unsafe_code)]` authenticated UDP [`TransportDriver`](https://docs.rs/reelback-core/latest/reelback_core/trait.TransportDriver.html) for [Reelback](../../README.md) with zero `tokio`, zero `async`, and zero native C/TLS dependencies.

## Security & Wire Properties

- **Stateless BLAKE3 anti-amplification handshake**: Clients must pad `ClientHello` to at least 128 bytes; the server answers with a 73-byte address-bound `CookieChallenge` (amplification factor `< 0.58x`) and allocates **zero** session state until a valid, non-expired cookie and AEAD-authenticated `ClientConnect` arrive.
- **ChaCha20-Poly1305 AEAD + domain-separated session keys**: Separate `C2S` and `S2C` 256-bit keys are derived via BLAKE3 KDF from the pre-shared room/connect key, client/server nonces, and wire connection ID, with key material zeroized on drop.
- **64-bit sliding anti-replay window**: Checked prior to decryption to shed obvious replays cheaply and advanced **only after** AEAD tag verification succeeds (immune to spoofed high-sequence DoS).
- **Semantic 3-lane isolation (ADR-0003)**:
  - `Lane::UnreliableFast`: Raw encrypted datagrams with deadline expiry (`software_retransmits == 0`).
  - `Lane::ReliableBulk`: Unordered chunked transfer reassembled lazily via `LazyFragmentPool` with selective ACK + `1.5x` RTO backoff + fast retransmit.
  - `Lane::ReliableOrdered`: Strictly ordered reliable messages on an independent ARQ window so bulk transfers never head-of-line block control traffic or fast snapshots.
- **Sans-IO + non-blocking `std::net::UdpSocket` drivers**: `UdpServerCore` / `UdpClientCore` run in `#![no_std]` or deterministic tests; `UdpServerDriver` / `UdpClientDriver` (under `std`) plug straight into `TransportMux`.
