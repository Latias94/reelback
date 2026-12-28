# reelback-udp

Pure-Rust, `#![no_std]`-core, `#![forbid(unsafe_code)]` authenticated UDP [`TransportDriver`](https://docs.rs/reelback-core/latest/reelback_core/trait.TransportDriver.html) for [Reelback](../../README.md) with zero `tokio`, zero `async`, and zero native C/TLS dependencies.

## Security & Wire Properties

- **Stateless BLAKE3 anti-amplification handshake**: Clients must pad `ClientHello` to at least 128 bytes; the server answers with a 73-byte address-bound `CookieChallenge` (amplification factor `< 0.58x`) and allocates **zero** session state until a valid, non-expired cookie and AEAD-authenticated `ClientConnect` arrive.
- **ChaCha20-Poly1305 AEAD + domain-separated session keys**: Separate `C2S` and `S2C` 256-bit keys are derived via BLAKE3 KDF from the pre-shared room/connect key, client/server nonces, and wire connection ID, with key material zeroized on drop.
- **64-bit sliding anti-replay window**: Checked prior to decryption to shed obvious replays cheaply and advanced **only after** AEAD tag verification succeeds (immune to spoofed high-sequence DoS).
- **Semantic 3-lane isolation (ADR-0003)**:
  - `Lane::UnreliableFast`: Raw encrypted datagrams with deadline expiry (`software_retransmits == 0`).
  - `Lane::ReliableBulk`: Unordered chunked transfer reassembled lazily under shared endpoint and per-peer byte limits with selective ACK + `1.5x` RTO backoff + fast retransmit.
  - `Lane::ReliableOrdered` delivers messages in order on its own ARQ window. Both reliable lanes draw on the same reassembly limits.
- **Sans-IO + non-blocking `std::net::UdpSocket` drivers**: `UdpServerCore` / `UdpClientCore` run in `#![no_std]` or deterministic tests; `UdpServerDriver` / `UdpClientDriver` (under `std`) plug straight into `TransportMux`.

## Configuring a connection

`UdpClientCore::new` returns `Result<Self, WireError>`. An oversized authentication payload returns
`WireError::OutOfBounds` before any handshake packet is queued. Socket drivers expose
`set_max_rx_datagrams_per_poll` with a default of 256 datagrams per poll.

The negotiated MTU determines the reliable chunk payload. A 1200-byte datagram carries up to
1147 payload bytes after the data header, authentication tag and reliable frame header.
`CongestionConfig` rates use bits per second. The `enable_pmtu_discovery` switch is independent of pacing.

Each incomplete message reserves its declared payload length, 128 bytes for the slot and 64 bytes
per potential part. The part count includes the smallest supported 64-byte layout plus three
layout changes. For example, a 512 KiB message reserves 1,048,896 bytes. The peer and endpoint
limits must each cover that amount to advertise the full message size. The server shares its
endpoint limit across all sessions. Parts are allocated as they arrive and stay until delivery
or session teardown. A completed out-of-order message retains only its payload and 192 bytes of
metadata until the ordered stream catches up.
