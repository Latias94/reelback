# reelback-udp

Pure-Rust, `#![no_std]`-core, `#![forbid(unsafe_code)]` authenticated UDP [`TransportDriver`](https://docs.rs/reelback-core/latest/reelback_core/trait.TransportDriver.html) for [Reelback](../../README.md) with zero `tokio`, zero `async`, and zero native C/TLS dependencies.

## Security & Wire Properties

- **Stateless BLAKE3 anti-amplification handshake**: Clients must pad `ClientHello` to at least 128 bytes; the server answers with a 73-byte address- and ephemeral-key-bound `CookieChallenge` (amplification factor `< 0.58x`) with **zero** elliptic-curve CPU work or session allocation until a valid, non-expired cookie and AEAD-authenticated `ClientConnect` arrive.
- **Noise-NKpsk-style hybrid X25519 + PSK key agreement & immediate forward secrecy**: Clients pin the server's static X25519 `UdpPublicKey`, encrypting `ClientConnect` `auth_payload` under `PSK || X25519(client_ephemeral_sk, server_static_pk)` (blocking passive eavesdropping and active MITM even by peers sharing a room `UdpPsk`). `ServerAccept` mixes a single-use server ephemeral X25519 keypair, fresh 192-bit `server_session_salt`, and full 256-bit BLAKE3 `HandshakeTranscript` (binding `ClientConnect`, `ServerAccept`, and negotiated transport parameters) into forward-secret `C2S` and `S2C` RFC 8439 ChaCha20-Poly1305 keys, immediately zeroizing both ephemeral secret keys, scrubbing handshake secrets, and ratcheting internal PRNG states forward.
- **64-bit sliding anti-replay window**: Checked prior to decryption to shed obvious replays cheaply and advanced **only after** AEAD tag verification succeeds (immune to spoofed high-sequence DoS).
- **Semantic six-lane isolation (ADR-0003)**:
  - `Lane::UnreliableFast` & `Lane::UnreliableLatest`: Raw encrypted datagrams with deadline expiry (`software_retransmits == 0`); `UnreliableFast` is prioritized ahead of replaceable `UnreliableLatest` snapshots.
  - `Lane::ReliableUnordered`, `Lane::ReliableBulk`, `Lane::ReliableOrdered`, and `Lane::ReliableOrderedGameplay`: Four independent KCP-style selective ARQ windows (`1.5x` RTO backoff + fast retransmit) with lazy bounded reassembly drawing on shared endpoint and per-peer byte limits.
- **Sans-IO + non-blocking `std::net::UdpSocket` drivers**: `UdpServerCore` / `UdpClientCore` run in `#![no_std]` or deterministic tests; `UdpServerDriver` / `UdpClientDriver` and `UdpSocketBridge::from_socket` / `from_socket_deferred_auth` (under `std`) plug straight into `TransportMux` with synchronous `AuthHook` or two-phase `DeferredAuthHook` (`ServerTransport::{poll_auth_requests, complete_auth}`).

## Configuring a connection

`UdpClientCore::new` returns `Result<Self, WireError>`. An oversized authentication payload returns
`WireError::OutOfBounds` before any handshake packet is queued. Socket drivers expose
`set_max_rx_datagrams_per_poll` with a default of 256 datagrams per poll.

The negotiated MTU determines the reliable chunk payload. A 1200-byte datagram carries up to
1147 payload bytes after the data header, authentication tag and reliable frame header.
`CongestionConfig` rates use bits per second. The `enable_pmtu_discovery` switch is independent of pacing.

Each incomplete message reserves its declared payload length, 128 bytes for the slot and 64 bytes
per potential part. The part count includes the smallest supported 64-byte layout plus three
layout changes. For example, a 512 KiB message reserves 1,048,896 bytes (note
`UdpConfig::default().max_reliable_message` is 256 KiB; raise it when larger messages are needed). The peer and endpoint
limits must each cover that amount to advertise the full message size. The server shares its
endpoint limit across all sessions. Parts are allocated as they arrive and stay until delivery
or session teardown. A completed out-of-order message retains only its payload and 192 bytes of
metadata until the ordered stream catches up.
