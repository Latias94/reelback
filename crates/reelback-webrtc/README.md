# reelback-webrtc

Isolated Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) six-lane `ServerTransport` (`WebRtcServerDriver`) & `ClientTransport` (`WebRtcClientDriver`) for Reelback built on `str0m` (zero `tokio`, zero `openssl-sys`; ADR-0001, ADR-0003).

Maps all six semantic lanes onto dedicated SCTP DataChannels (`rb-fast`, `rb-latest`, `rb-unordered`, `rb-bulk`, `rb-ordered`, `rb-gameplay`), supports trickle ICE routing, two-phase deferred server auth (`poll_auth_requests` / `complete_auth`), and deterministic `Timestamp` time anchoring.

See the [crate API](https://docs.rs/reelback-webrtc) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
