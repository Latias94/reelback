//! Wire framing, canonical peer address representation, and inner six-lane packet codecs.

use alloc::vec::Vec;
use core::fmt;

use reelback_core::Lane;

/// Protocol version nibble encoded into the upper 4 bits of the outer packet tag.
///
/// Mandates Noise-NKpsk-style hybrid ephemeral X25519 + PSK key agreement with zero extra
/// round trips, per-session forward secrecy, full 256-bit transcript binding, stateless cookie
/// binding to the client's ephemeral public key, and six semantic lanes (2 unreliable datagram
/// classes + 4 independent selective-ARQ reliable windows).
pub const UDP_PROTOCOL_VERSION: u8 = 1;

/// Packet tag: padded client hello (`>= 128 B`, triggers stateless cookie challenge).
pub const TAG_CLIENT_HELLO: u8 = (UDP_PROTOCOL_VERSION << 4) | 0x01;
/// Packet tag: stateless server cookie challenge (`73 B`, `< 0.58x` amplification).
pub const TAG_COOKIE_CHALLENGE: u8 = (UDP_PROTOCOL_VERSION << 4) | 0x02;
/// Packet tag: client connect echoing cookie + AEAD-encrypted `auth_payload`.
pub const TAG_CLIENT_CONNECT: u8 = (UDP_PROTOCOL_VERSION << 4) | 0x03;
/// Packet tag: AEAD-encrypted multiplexed six-lane session data packet.
pub const TAG_DATA: u8 = (UDP_PROTOCOL_VERSION << 4) | 0x04;
/// Packet tag: AEAD-encrypted server accept carrying fresh `server_session_salt` and limits.
pub const TAG_SERVER_ACCEPT: u8 = (UDP_PROTOCOL_VERSION << 4) | 0x05;

/// Minimum byte length required for `ClientHello` to enforce anti-amplification (`< 0.58x`).
pub const MIN_CLIENT_HELLO_BYTES: usize = 128;
/// Exact byte length of `CookieChallenge`: `1 + 8 + 24 + 24 + 16 = 73` bytes.
pub const COOKIE_CHALLENGE_BYTES: usize = 73;
/// X25519 elliptic-curve public/secret key size in bytes.
pub const X25519_KEY_BYTES: usize = 32;
/// Nonce entropy length (192 bits) used for client and server handshake nonces.
pub const NONCE_ENTROPY_BYTES: usize = 24;
/// Truncated BLAKE3 keyed MAC cookie length (128 bits).
pub const COOKIE_BYTES: usize = 16;
/// Poly1305 AEAD tag size in bytes.
pub const AEAD_TAG_BYTES: usize = 16;
/// Cleartext outer header size of an encrypted `Data` packet (`1 + 8 + 8 = 17` bytes).
pub const DATA_HEADER_BYTES: usize = 17;
/// Total per-packet outer overhead on encrypted `Data` packets (`17 B header + 16 B tag = 33 B`).
pub const DATA_OVERHEAD_BYTES: usize = DATA_HEADER_BYTES + AEAD_TAG_BYTES;
/// Cleartext AAD header size of `ClientConnect` (`1 + 8 + 24 + 24 + 16 + 32 + 2 + 8 = 115` bytes).
pub const CLIENT_CONNECT_HEADER_BYTES: usize =
    1 + 8 + NONCE_ENTROPY_BYTES + NONCE_ENTROPY_BYTES + COOKIE_BYTES + X25519_KEY_BYTES + 2 + 8;
/// Cleartext AAD header size of `ServerAccept` (`1 + 8 + 24 + 32 = 65` bytes:
/// tag + `hs_conn_id` + `server_session_salt` + `server_ephemeral_pk`).
pub const SERVER_ACCEPT_HEADER_BYTES: usize = 1 + 8 + NONCE_ENTROPY_BYTES + X25519_KEY_BYTES;
/// Maximum opaque `auth_payload` size carried inside `ClientConnect`.
pub const MAX_AUTH_PAYLOAD_BYTES: usize = 1024;
/// Maximum inner fast-datagram frame header overhead (`1 B kind + 2 B len`).
pub const INNER_FAST_HEADER_BYTES: usize = 3;
/// Maximum inner reliable-chunk frame header overhead (`1 + 1 + 4 + 4 + 2 + 2 + 4 + 2 = 20 B`).
pub const INNER_RELIABLE_CHUNK_HEADER_BYTES: usize = 20;
/// Exact byte length of an inner `ReliableAck` frame (`1 + 1 + 4 + 8 + 4 = 18 B`).
pub const INNER_RELIABLE_ACK_BYTES: usize = 18;
/// Exact byte length of an inner `Ping` or `Pong` frame (`1 + 8 = 9 B`).
pub const INNER_PING_PONG_BYTES: usize = 9;
/// Exact byte length of an inner `Disconnect` frame (`1 + 2 = 3 B`).
pub const INNER_DISCONNECT_BYTES: usize = 3;
/// Exact byte length of an inner `HandshakeConfirm` frame (`1 B`).
pub const INNER_HANDSHAKE_CONFIRM_BYTES: usize = 1;
/// Exact byte length of an inner `AuthAccept` frame (`1 + 4 + 8 = 13 B`).
pub const INNER_AUTH_ACCEPT_BYTES: usize = 13;
/// Exact byte length of an inner `AuthReject` frame (`1 + 2 = 3 B`).
pub const INNER_AUTH_REJECT_BYTES: usize = 3;
/// Exact byte length of an inner `ReliableSkip` frame (`1 + 1 + 4 = 6 B`).
pub const INNER_RELIABLE_SKIP_BYTES: usize = 6;
/// Exact byte length of an inner `ServerFull` capacity rejection frame (`1 B`).
pub const INNER_SERVER_FULL_BYTES: usize = 1;
/// Exact byte length of an inner `AuthPending` deferred-auth progress frame (`1 B`).
pub const INNER_AUTH_PENDING_BYTES: usize = 1;
/// Exact byte length of an inner `AuthTimeout` server-side auth timeout frame (`1 B`).
pub const INNER_AUTH_TIMEOUT_BYTES: usize = 1;

/// Inner frame kind tags inside an encrypted `Data` packet payload.
pub const INNER_FAST_DATAGRAM: u8 = 0x01;
/// Inner frame kind: reliable chunk (unordered or ordered).
pub const INNER_RELIABLE_CHUNK: u8 = 0x02;
/// Inner frame kind: KCP-style UNA + 64-bit selective ACK for a reliable window.
pub const INNER_RELIABLE_ACK: u8 = 0x03;
/// Inner frame kind: keepalive + RTT probe.
pub const INNER_PING: u8 = 0x04;
/// Inner frame kind: keepalive + RTT reply.
pub const INNER_PONG: u8 = 0x05;
/// Inner frame kind: authenticated graceful disconnect.
pub const INNER_DISCONNECT: u8 = 0x06;
/// Inner frame kind: client 3-way handshake liveness confirmation under fresh `server_session_salt`.
pub const INNER_HANDSHAKE_CONFIRM: u8 = 0x07;
/// Inner frame kind: server post-confirmation authentication approval with assigned peer & limits.
pub const INNER_AUTH_ACCEPT: u8 = 0x08;
/// Inner frame kind: server post-confirmation authentication rejection with application reason code.
pub const INNER_AUTH_REJECT: u8 = 0x09;
/// Inner frame kind: idempotent tombstone retiring an obsolete in-flight reliable `chunk_seq`
/// after blackhole MTU re-fragmentation without recycling sequence numbers.
pub const INNER_RELIABLE_SKIP: u8 = 0x0A;
/// Replaceable datagram with the same header length as a fast input.
pub const INNER_LATEST_DATAGRAM: u8 = 0x0B;
/// Server capacity exhaustion rejection (retryable `DisconnectReason::ServerFull`).
pub const INNER_SERVER_FULL: u8 = 0x0C;
/// Server acknowledgment that `HandshakeConfirm` entered asynchronous deferred authentication.
pub const INNER_AUTH_PENDING: u8 = 0x0D;
/// Server-side deferred authentication timeout (retryable `DisconnectReason::TimedOut`).
pub const INNER_AUTH_TIMEOUT: u8 = 0x0E;

/// Wire decoding or encoding error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Buffer truncated before a complete header or payload could be parsed.
    Truncated,
    /// Unknown packet or inner-frame tag or unsupported protocol version.
    InvalidTag,
    /// Trailing unparsed bytes or length mismatch.
    TrailingBytes,
    /// Field value outside permitted protocol bounds.
    OutOfBounds,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("UDP packet truncated"),
            Self::InvalidTag => f.write_str("invalid UDP packet or frame tag"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes in UDP packet"),
            Self::OutOfBounds => f.write_str("UDP wire field out of bounds"),
        }
    }
}

impl core::error::Error for WireError {}

/// `#![no_std]` peer address key used to bind stateless cookies and route datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UdpPeerAddr {
    /// IPv4 address + UDP port.
    V4([u8; 4], u16),
    /// IPv6 address + UDP port + scope ID (preserves link-local `fe80::/10` routing).
    V6([u8; 16], u16, u32),
    /// Virtual in-memory peer identifier for Sans-IO / `#![no_std]` / Wasm simulations.
    Virtual(u64),
}

impl UdpPeerAddr {
    /// Returns whether two peer addresses belong to the same host IP (ignoring UDP source port).
    #[must_use]
    pub fn same_host(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::V4(a, _), Self::V4(b, _)) => a == b,
            (Self::V6(a, _, sa), Self::V6(b, _, sb)) => a == b && sa == sb,
            (Self::Virtual(a), Self::Virtual(b)) => a == b,
            _ => false,
        }
    }

    /// Feeds a canonical, domain-separated representation of this address into `hasher`.
    pub fn hash_into(&self, hasher: &mut blake3::Hasher) {
        match *self {
            Self::V4(ip, port) => {
                hasher.update(&[4u8]);
                hasher.update(&ip);
                hasher.update(&port.to_le_bytes());
            }
            Self::V6(ip, port, scope_id) => {
                hasher.update(&[6u8]);
                hasher.update(&ip);
                hasher.update(&port.to_le_bytes());
                hasher.update(&scope_id.to_le_bytes());
            }
            Self::Virtual(id) => {
                hasher.update(&[0u8]);
                hasher.update(&id.to_le_bytes());
            }
        }
    }
}

#[cfg(feature = "std")]
impl From<std::net::SocketAddr> for UdpPeerAddr {
    fn from(addr: std::net::SocketAddr) -> Self {
        match addr {
            std::net::SocketAddr::V4(v4) => Self::V4(v4.ip().octets(), v4.port()),
            std::net::SocketAddr::V6(v6) => Self::V6(v6.ip().octets(), v6.port(), v6.scope_id()),
        }
    }
}

#[cfg(feature = "std")]
impl TryFrom<UdpPeerAddr> for std::net::SocketAddr {
    type Error = WireError;

    fn try_from(addr: UdpPeerAddr) -> Result<Self, Self::Error> {
        match addr {
            UdpPeerAddr::V4(ip, port) => Ok(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::from(ip),
                port,
            ))),
            UdpPeerAddr::V6(ip, port, scope_id) => Ok(std::net::SocketAddr::V6(
                std::net::SocketAddrV6::new(std::net::Ipv6Addr::from(ip), port, 0, scope_id),
            )),
            UdpPeerAddr::Virtual(_) => Err(WireError::OutOfBounds),
        }
    }
}

/// Decoded inner frame carried inside an authenticated `Data` datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerFrame<'a> {
    /// `Lane::UnreliableFast` payload (never retransmitted).
    FastDatagram(&'a [u8]),
    /// Replaceable state snapshot.
    LatestDatagram(&'a [u8]),
    /// Fragment of a message on any reliable lane.
    ReliableChunk {
        /// Original reliable lane.
        lane: Lane,
        /// Per-lane monotonic chunk sequence number (`>= 1`).
        chunk_seq: u32,
        /// Per-lane logical message identifier (`>= 1`).
        msg_id: u32,
        /// Zero-based fragment index.
        part_idx: u16,
        /// Total fragments belonging to `msg_id`.
        part_count: u16,
        /// Total reassembled payload byte length.
        declared_total_bytes: u32,
        /// Chunk payload slice.
        data: &'a [u8],
    },
    /// KCP-style UNA + 64-bit selective ACK for any of the four reliable lanes.
    ReliableAck {
        /// Acknowledged reliable lane.
        lane: Lane,
        /// Highest contiguous chunk sequence received on `lane`.
        una: u32,
        /// Selective ACK bitmask for `[una + 1 ..= una + 64]`.
        sack_bits: u64,
        /// Most recently received chunk sequence for Karn's RTT sampling.
        echo_seq: u32,
    },
    /// Keepalive & RTT probe carrying sender's timestamp in microseconds.
    Ping(u64),
    /// Echoed keepalive & RTT probe timestamp.
    Pong(u64),
    /// Authenticated graceful disconnect with application reason code.
    Disconnect(u16),
    /// Client 3-way confirmation proving live possession of `psk` + `server_session_salt`.
    HandshakeConfirm,
    /// Server authentication acceptance confirming peer assignment and negotiated payload limits.
    AuthAccept {
        /// Server-assigned `PeerId` raw value.
        peer_id: u32,
        /// Negotiated data-plane limits.
        params: UdpTransportParams,
    },
    /// Server authentication rejection carrying application reason code.
    AuthReject(u16),
    /// Server temporary capacity exhaustion rejection (retryable `DisconnectReason::ServerFull`).
    ServerFull,
    /// Server progress signal confirming deferred authentication is actively running.
    AuthPending,
    /// Server-side deferred authentication timeout (maps to retryable `DisconnectReason::TimedOut`).
    AuthTimeout,
    /// Idempotent tombstone retiring an obsolete in-flight `chunk_seq` after blackhole MTU shrink.
    ReliableSkip {
        /// Reliable lane (`ReliableUnordered`, `ReliableBulk`, `ReliableOrdered`, or `ReliableOrderedGameplay`).
        lane: Lane,
        /// Retired monotonic chunk sequence number (`>= 1`).
        chunk_seq: u32,
    },
}

/// Decoded `ClientHello` carrying the client's 192-bit nonce and 32-byte X25519 ephemeral key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHelloView {
    /// Client's 192-bit ephemeral nonce.
    pub client_nonce: [u8; NONCE_ENTROPY_BYTES],
    /// Client's 32-byte X25519 ephemeral public key.
    pub client_ephemeral_pk: [u8; X25519_KEY_BYTES],
}

/// Encodes a padded `ClientHello` packet (`128` bytes) carrying `client_nonce` and
/// `client_ephemeral_pk`.
#[must_use]
pub fn encode_client_hello(
    client_nonce: &[u8; NONCE_ENTROPY_BYTES],
    client_ephemeral_pk: &[u8; X25519_KEY_BYTES],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MIN_CLIENT_HELLO_BYTES);
    out.push(TAG_CLIENT_HELLO);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(client_ephemeral_pk);
    out.resize(MIN_CLIENT_HELLO_BYTES, 0);
    out
}

/// Parses a `ClientHello` enforcing the anti-amplification minimum size (`>= 128` bytes).
pub fn decode_client_hello(data: &[u8]) -> Result<ClientHelloView, WireError> {
    if data.len() < MIN_CLIENT_HELLO_BYTES {
        return Err(WireError::Truncated);
    }
    if data.first().copied() != Some(TAG_CLIENT_HELLO) {
        return Err(WireError::InvalidTag);
    }
    let client_nonce = read_array::<NONCE_ENTROPY_BYTES>(data, 1)?;
    let client_ephemeral_pk = read_array::<X25519_KEY_BYTES>(data, 1 + NONCE_ENTROPY_BYTES)?;
    Ok(ClientHelloView {
        client_nonce,
        client_ephemeral_pk,
    })
}

/// Encodes a 73-byte stateless `CookieChallenge`.
#[must_use]
pub fn encode_cookie_challenge(
    epoch: u64,
    client_nonce: &[u8; NONCE_ENTROPY_BYTES],
    server_nonce: &[u8; NONCE_ENTROPY_BYTES],
    cookie: &[u8; COOKIE_BYTES],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(COOKIE_CHALLENGE_BYTES);
    out.push(TAG_COOKIE_CHALLENGE);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(cookie);
    out
}

/// Decoded `CookieChallenge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieChallenge {
    /// Server cookie epoch echoed back in `ClientConnect`.
    pub epoch: u64,
    /// Client's original nonce.
    pub client_nonce: [u8; NONCE_ENTROPY_BYTES],
    /// Server's stateless nonce.
    pub server_nonce: [u8; NONCE_ENTROPY_BYTES],
    /// Address-bound 128-bit cookie MAC.
    pub cookie: [u8; COOKIE_BYTES],
}

/// Parses a strict 73-byte `CookieChallenge`.
pub fn decode_cookie_challenge(data: &[u8]) -> Result<CookieChallenge, WireError> {
    if data.len() != COOKIE_CHALLENGE_BYTES {
        return Err(WireError::Truncated);
    }
    if data.first().copied() != Some(TAG_COOKIE_CHALLENGE) {
        return Err(WireError::InvalidTag);
    }
    let epoch = read_u64_le(data, 1)?;
    let client_nonce = read_array::<NONCE_ENTROPY_BYTES>(data, 9)?;
    let server_nonce = read_array::<NONCE_ENTROPY_BYTES>(data, 33)?;
    let cookie = read_array::<COOKIE_BYTES>(data, 57)?;
    Ok(CookieChallenge {
        epoch,
        client_nonce,
        server_nonce,
        cookie,
    })
}

/// Authenticated data-plane limits negotiated across the handshake packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpTransportParams {
    /// UDP payload including header and authentication tag.
    pub max_datagram_bytes: u16,
    /// Maximum bytes per reliable message.
    pub max_reliable_message: u32,
    /// Includes ACKs and other control frames.
    pub max_messages_per_packet: u16,
}

impl UdpTransportParams {
    pub(crate) const MIN_DATAGRAM: usize =
        DATA_OVERHEAD_BYTES + INNER_RELIABLE_CHUNK_HEADER_BYTES + 64;
    pub(crate) const MAX_DATAGRAM: usize = 65_507;
    pub(crate) fn negotiate(self, peer: Self) -> Self {
        Self {
            max_datagram_bytes: self.max_datagram_bytes.min(peer.max_datagram_bytes),
            max_reliable_message: self.max_reliable_message.min(peer.max_reliable_message),
            max_messages_per_packet: self
                .max_messages_per_packet
                .min(peer.max_messages_per_packet),
        }
    }
    pub(crate) fn encode(self) -> [u8; 8] {
        let [a, b] = self.max_datagram_bytes.to_le_bytes();
        let [c, d, e, f] = self.max_reliable_message.to_le_bytes();
        let [g, h] = self.max_messages_per_packet.to_le_bytes();
        [a, b, c, d, e, f, g, h]
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let params = Self {
            max_datagram_bytes: read_u16_le(bytes, 0)?,
            max_reliable_message: read_u32_le(bytes, 2)?,
            max_messages_per_packet: read_u16_le(bytes, 6)?,
        };
        if !(Self::MIN_DATAGRAM..=Self::MAX_DATAGRAM)
            .contains(&usize::from(params.max_datagram_bytes))
            || params.max_messages_per_packet == 0
        {
            return Err(WireError::OutOfBounds);
        }
        Ok(params)
    }
}

/// Parsed cleartext header and ciphertext/tag slices of `ClientConnect`.
#[derive(Debug, Clone, Copy)]
pub struct ClientConnectView<'a> {
    /// Client limits bound to the authenticated header.
    pub params: UdpTransportParams,
    /// Cookie epoch echoed by client.
    pub epoch: u64,
    /// Client ephemeral nonce.
    pub client_nonce: [u8; NONCE_ENTROPY_BYTES],
    /// Server stateless nonce.
    pub server_nonce: [u8; NONCE_ENTROPY_BYTES],
    /// Echoed stateless cookie.
    pub cookie: [u8; COOKIE_BYTES],
    /// Client's 32-byte X25519 ephemeral public key bound into both the cookie and AAD.
    pub client_ephemeral_pk: [u8; X25519_KEY_BYTES],
    /// Cleartext AAD slice (`115` bytes).
    pub aad: &'a [u8],
    /// Encrypted `auth_payload` ciphertext bytes.
    pub ciphertext: &'a [u8],
    /// 16-byte Poly1305 tag.
    pub tag: [u8; AEAD_TAG_BYTES],
}

/// Parses a `ClientConnect` wire packet without allocating.
pub fn decode_client_connect(data: &[u8]) -> Result<ClientConnectView<'_>, WireError> {
    if data.len() < CLIENT_CONNECT_HEADER_BYTES + AEAD_TAG_BYTES {
        return Err(WireError::Truncated);
    }
    if data.first().copied() != Some(TAG_CLIENT_CONNECT) {
        return Err(WireError::InvalidTag);
    }
    let epoch = read_u64_le(data, 1)?;
    let client_nonce = read_array::<NONCE_ENTROPY_BYTES>(data, 9)?;
    let server_nonce = read_array::<NONCE_ENTROPY_BYTES>(data, 33)?;
    let cookie = read_array::<COOKIE_BYTES>(data, 57)?;
    let client_ephemeral_pk = read_array::<X25519_KEY_BYTES>(data, 73)?;
    let auth_len = usize::from(read_u16_le(data, 105)?);
    if auth_len > MAX_AUTH_PAYLOAD_BYTES {
        return Err(WireError::OutOfBounds);
    }
    let expected_total = CLIENT_CONNECT_HEADER_BYTES
        .checked_add(auth_len)
        .and_then(|n| n.checked_add(AEAD_TAG_BYTES))
        .ok_or(WireError::OutOfBounds)?;
    if data.len() != expected_total {
        return Err(WireError::TrailingBytes);
    }
    let aad = data
        .get(..CLIENT_CONNECT_HEADER_BYTES)
        .ok_or(WireError::Truncated)?;
    let ct_end = CLIENT_CONNECT_HEADER_BYTES + auth_len;
    let ciphertext = data
        .get(CLIENT_CONNECT_HEADER_BYTES..ct_end)
        .ok_or(WireError::Truncated)?;
    let tag = read_array::<AEAD_TAG_BYTES>(data, ct_end)?;
    Ok(ClientConnectView {
        params: UdpTransportParams::decode(
            data.get(107..CLIENT_CONNECT_HEADER_BYTES)
                .ok_or(WireError::Truncated)?,
        )?,
        epoch,
        client_nonce,
        server_nonce,
        cookie,
        client_ephemeral_pk,
        aad,
        ciphertext,
        tag,
    })
}

/// Appends one [`InnerFrame`] into `out`.
pub fn encode_inner_frame(frame: &InnerFrame<'_>, out: &mut Vec<u8>) -> Result<(), WireError> {
    match *frame {
        InnerFrame::FastDatagram(payload) | InnerFrame::LatestDatagram(payload) => {
            let len = u16::try_from(payload.len()).map_err(|_| WireError::OutOfBounds)?;
            out.push(if matches!(frame, InnerFrame::LatestDatagram(_)) {
                INNER_LATEST_DATAGRAM
            } else {
                INNER_FAST_DATAGRAM
            });
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(payload);
        }
        InnerFrame::ReliableChunk {
            lane,
            chunk_seq,
            msg_id,
            part_idx,
            part_count,
            declared_total_bytes,
            data,
        } => {
            let lane_byte = reliable_lane_byte(lane)?;
            let len = u16::try_from(data.len()).map_err(|_| WireError::OutOfBounds)?;
            out.push(INNER_RELIABLE_CHUNK);
            out.push(lane_byte);
            out.extend_from_slice(&chunk_seq.to_le_bytes());
            out.extend_from_slice(&msg_id.to_le_bytes());
            out.extend_from_slice(&part_idx.to_le_bytes());
            out.extend_from_slice(&part_count.to_le_bytes());
            out.extend_from_slice(&declared_total_bytes.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(data);
        }
        InnerFrame::ReliableAck {
            lane,
            una,
            sack_bits,
            echo_seq,
        } => {
            let lane_byte = reliable_lane_byte(lane)?;
            out.push(INNER_RELIABLE_ACK);
            out.push(lane_byte);
            out.extend_from_slice(&una.to_le_bytes());
            out.extend_from_slice(&sack_bits.to_le_bytes());
            out.extend_from_slice(&echo_seq.to_le_bytes());
        }
        InnerFrame::Ping(ts) => {
            out.push(INNER_PING);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        InnerFrame::Pong(ts) => {
            out.push(INNER_PONG);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        InnerFrame::Disconnect(code) => {
            out.push(INNER_DISCONNECT);
            out.extend_from_slice(&code.to_le_bytes());
        }
        InnerFrame::HandshakeConfirm => {
            out.push(INNER_HANDSHAKE_CONFIRM);
        }
        InnerFrame::AuthAccept { peer_id, params } => {
            out.push(INNER_AUTH_ACCEPT);
            out.extend_from_slice(&peer_id.to_le_bytes());
            out.extend_from_slice(&params.encode());
        }
        InnerFrame::AuthReject(code) => {
            out.push(INNER_AUTH_REJECT);
            out.extend_from_slice(&code.to_le_bytes());
        }
        InnerFrame::ServerFull => {
            out.push(INNER_SERVER_FULL);
        }
        InnerFrame::AuthPending => {
            out.push(INNER_AUTH_PENDING);
        }
        InnerFrame::AuthTimeout => {
            out.push(INNER_AUTH_TIMEOUT);
        }
        InnerFrame::ReliableSkip { lane, chunk_seq } => {
            let lane_byte = reliable_lane_byte(lane)?;
            out.push(INNER_RELIABLE_SKIP);
            out.push(lane_byte);
            out.extend_from_slice(&chunk_seq.to_le_bytes());
        }
    }
    Ok(())
}

/// Decodes all coalesced [`InnerFrame`]s from a decrypted `Data` payload, enforcing `max_frames`
/// (from `UdpConfig::max_messages_per_packet`) and rejecting trailing junk.
pub fn decode_inner_frames_bounded<'a>(
    plaintext: &'a [u8],
    max_frames: usize,
    out: &mut Vec<InnerFrame<'a>>,
) -> Result<(), WireError> {
    out.clear();
    let mut pos = 0usize;
    while pos < plaintext.len() {
        if out.len() >= max_frames {
            return Err(WireError::OutOfBounds);
        }
        let kind = *plaintext.get(pos).ok_or(WireError::Truncated)?;
        pos += 1;
        match kind {
            INNER_FAST_DATAGRAM | INNER_LATEST_DATAGRAM => {
                let len = usize::from(read_u16_le(plaintext, pos)?);
                pos += 2;
                let end = pos.checked_add(len).ok_or(WireError::OutOfBounds)?;
                let payload = plaintext.get(pos..end).ok_or(WireError::Truncated)?;
                pos = end;
                out.push(if kind == INNER_FAST_DATAGRAM {
                    InnerFrame::FastDatagram(payload)
                } else {
                    InnerFrame::LatestDatagram(payload)
                });
            }
            INNER_RELIABLE_CHUNK => {
                let lane = parse_reliable_lane(*plaintext.get(pos).ok_or(WireError::Truncated)?)?;
                pos += 1;
                let chunk_seq = read_u32_le(plaintext, pos)?;
                pos += 4;
                let msg_id = read_u32_le(plaintext, pos)?;
                pos += 4;
                let part_idx = read_u16_le(plaintext, pos)?;
                pos += 2;
                let part_count = read_u16_le(plaintext, pos)?;
                pos += 2;
                let declared_total_bytes = read_u32_le(plaintext, pos)?;
                pos += 4;
                let len = usize::from(read_u16_le(plaintext, pos)?);
                pos += 2;
                let end = pos.checked_add(len).ok_or(WireError::OutOfBounds)?;
                let data = plaintext.get(pos..end).ok_or(WireError::Truncated)?;
                pos = end;
                out.push(InnerFrame::ReliableChunk {
                    lane,
                    chunk_seq,
                    msg_id,
                    part_idx,
                    part_count,
                    declared_total_bytes,
                    data,
                });
            }
            INNER_RELIABLE_ACK => {
                let lane = parse_reliable_lane(*plaintext.get(pos).ok_or(WireError::Truncated)?)?;
                pos += 1;
                let una = read_u32_le(plaintext, pos)?;
                pos += 4;
                let sack_bits = read_u64_le(plaintext, pos)?;
                pos += 8;
                let echo_seq = read_u32_le(plaintext, pos)?;
                pos += 4;
                out.push(InnerFrame::ReliableAck {
                    lane,
                    una,
                    sack_bits,
                    echo_seq,
                });
            }
            INNER_PING => {
                let ts = read_u64_le(plaintext, pos)?;
                pos += 8;
                out.push(InnerFrame::Ping(ts));
            }
            INNER_PONG => {
                let ts = read_u64_le(plaintext, pos)?;
                pos += 8;
                out.push(InnerFrame::Pong(ts));
            }
            INNER_DISCONNECT => {
                let code = read_u16_le(plaintext, pos)?;
                pos += 2;
                out.push(InnerFrame::Disconnect(code));
            }
            INNER_HANDSHAKE_CONFIRM => {
                out.push(InnerFrame::HandshakeConfirm);
            }
            INNER_AUTH_ACCEPT => {
                let peer_id = read_u32_le(plaintext, pos)?;
                pos += 4;
                let params =
                    UdpTransportParams::decode(plaintext.get(pos..).ok_or(WireError::Truncated)?)?;
                pos += 8;
                out.push(InnerFrame::AuthAccept { peer_id, params });
            }
            INNER_AUTH_REJECT => {
                let code = read_u16_le(plaintext, pos)?;
                pos += 2;
                out.push(InnerFrame::AuthReject(code));
            }
            INNER_SERVER_FULL => {
                out.push(InnerFrame::ServerFull);
            }
            INNER_AUTH_PENDING => {
                out.push(InnerFrame::AuthPending);
            }
            INNER_AUTH_TIMEOUT => {
                out.push(InnerFrame::AuthTimeout);
            }
            INNER_RELIABLE_SKIP => {
                let lane = parse_reliable_lane(*plaintext.get(pos).ok_or(WireError::Truncated)?)?;
                pos += 1;
                let chunk_seq = read_u32_le(plaintext, pos)?;
                pos += 4;
                out.push(InnerFrame::ReliableSkip { lane, chunk_seq });
            }
            _ => return Err(WireError::InvalidTag),
        }
    }
    Ok(())
}

fn reliable_lane_byte(lane: Lane) -> Result<u8, WireError> {
    match lane {
        Lane::ReliableUnordered => Ok(1),
        Lane::ReliableBulk => Ok(2),
        Lane::ReliableOrdered => Ok(3),
        Lane::ReliableOrderedGameplay => Ok(4),
        _ => Err(WireError::OutOfBounds),
    }
}
fn parse_reliable_lane(byte: u8) -> Result<Lane, WireError> {
    match byte {
        1 => Ok(Lane::ReliableUnordered),
        2 => Ok(Lane::ReliableBulk),
        3 => Ok(Lane::ReliableOrdered),
        4 => Ok(Lane::ReliableOrderedGameplay),
        _ => Err(WireError::OutOfBounds),
    }
}

/// Reads a little-endian `u16` safely without unchecked indexing.
pub(crate) fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, WireError> {
    let arr = read_array::<2>(buf, offset)?;
    Ok(u16::from_le_bytes(arr))
}

/// Reads a little-endian `u32` safely without unchecked indexing.
pub(crate) fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, WireError> {
    let arr = read_array::<4>(buf, offset)?;
    Ok(u32::from_le_bytes(arr))
}

/// Reads a little-endian `u64` safely without unchecked indexing.
pub(crate) fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, WireError> {
    let arr = read_array::<8>(buf, offset)?;
    Ok(u64::from_le_bytes(arr))
}

/// Copies a fixed-size array from `buf[offset..offset + N]` without unchecked indexing.
pub(crate) fn read_array<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], WireError> {
    let end = offset.checked_add(N).ok_or(WireError::OutOfBounds)?;
    let slice = buf.get(offset..end).ok_or(WireError::Truncated)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}
