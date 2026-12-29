//! Authenticated encryption (RFC 8439 ChaCha20-Poly1305), Noise-NKpsk-style hybrid ephemeral
//! X25519 + PSK key agreement with immediate per-session forward secrecy, rotating stateless
//! anti-amplification cookies, and a 64-bit anti-replay window.

use core::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::wire::{
    AEAD_TAG_BYTES, COOKIE_BYTES, NONCE_ENTROPY_BYTES, UdpPeerAddr, X25519_KEY_BYTES,
};

const KDF_CONTEXT_HS_CONN_ID: &str = "reelback-udp-v2 hs-conn-id";
const KDF_CONTEXT_HS_TRANSCRIPT: &str = "reelback-udp-v2 handshake-transcript";
const KDF_CONTEXT_HS_C2S: &str = "reelback-udp-v2 hs-c2s-connect";
const KDF_CONTEXT_HS_ACCEPT_BASE: &str = "reelback-udp-v2 hs-accept-base";
const KDF_CONTEXT_HS_S2C_ACCEPT: &[u8] = b"reelback-udp-v2 hs-s2c-accept";
const KDF_CONTEXT_DATA_CONN_ID: &str = "reelback-udp-v2 data-conn-id";
const KDF_CONTEXT_DATA_C2S: &str = "reelback-udp-v2 data-c2s-aead-key";
const KDF_CONTEXT_DATA_S2C: &str = "reelback-udp-v2 data-s2c-aead-key";
const TRANSCRIPT_CLIENT_CONNECT_DOMAIN: &[u8] = b"reelback-udp-v2 transcript-c2s-connect";
const TRANSCRIPT_SERVER_ACCEPT_DOMAIN: &[u8] = b"reelback-udp-v2 transcript-s2c-accept";
const CLIENT_RNG_INIT_DOMAIN: &[u8] = b"reelback-udp-v2 client-rng-init";
const CLIENT_RNG_NONCE_DOMAIN: &[u8] = b"reelback-udp-v2 client-rng-nonce";
const CLIENT_RNG_SK_DOMAIN: &[u8] = b"reelback-udp-v2 client-rng-x25519-sk";
const CLIENT_RNG_RATCHET_DOMAIN: &[u8] = b"reelback-udp-v2 client-rng-ratchet";
const COOKIE_INIT_CURR_DOMAIN: &[u8] = b"reelback-udp-v2 init-curr-cookie-secret";
const COOKIE_DOMAIN: &[u8] = b"reelback-udp-v2 stateless-cookie";
const COOKIE_NONCE_DOMAIN: &[u8] = b"reelback-udp-v2 cookie-nonce";
const SERVER_RNG_INIT_DOMAIN: &[u8] = b"reelback-udp-v2 server-rng-init";
const SERVER_RNG_SALT_DOMAIN: &[u8] = b"reelback-udp-v2 server-session-salt";
const SERVER_RNG_SK_DOMAIN: &[u8] = b"reelback-udp-v2 server-ephemeral-sk";
const SERVER_RNG_RATCHET_DOMAIN: &[u8] = b"reelback-udp-v2 server-rng-ratchet";

/// Errors raised by UDP cryptographic primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// AEAD authentication tag verification failed (tampered, corrupted, or wrong key).
    AuthFailed,
    /// Packet sequence number was zero, duplicated, or outside the 64-packet anti-replay window.
    ReplayedOrStale,
    /// Monotonic transmit sequence space exhausted; session must reconnect.
    NonceExhausted,
    /// Ciphertext slice was shorter than the 16-byte Poly1305 tag.
    CiphertextTooShort,
    /// X25519 Diffie-Hellman yielded a non-contributory (low-order / all-zero) shared secret.
    WeakKeyExchange,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthFailed => f.write_str("AEAD authentication failed"),
            Self::ReplayedOrStale => f.write_str("packet sequence replayed or outside window"),
            Self::NonceExhausted => f.write_str("64-bit packet nonce sequence exhausted"),
            Self::CiphertextTooShort => f.write_str("ciphertext shorter than Poly1305 tag"),
            Self::WeakKeyExchange => f.write_str("non-contributory X25519 key exchange rejected"),
        }
    }
}

impl core::error::Error for CryptoError {}

/// The only two nonce domains available to data-plane keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DataDirection {
    /// Post-handshake client-to-server `Data` traffic (`seq >= 1`).
    ClientToServer = 0x01,
    /// Post-handshake server-to-client `Data` traffic (`seq >= 1`).
    ServerToClient = 0x02,
}

#[repr(u8)]
enum ControlTag {
    /// `ClientConnect` handshake payload (`seq = 0`, under [`HandshakeKeys`]).
    ClientConnectCtrl = 0x81,
    /// `ServerAccept` handshake reply (`seq = 0`, under per-salt + ephemeral-pk + transcript key).
    ServerAcceptCtrl = 0x82,
}

/// 32-byte X25519 public key identifying a UDP server or one ephemeral handshake participant.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UdpPublicKey([u8; X25519_KEY_BYTES]);

impl UdpPublicKey {
    /// Wraps raw 32-byte X25519 public key octets.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; X25519_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte public key octets.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for UdpPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UdpPublicKey({:02x}{:02x}{:02x}{:02x}..{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[30], self.0[31]
        )
    }
}

/// Static X25519 server identity keypair authenticating the UDP server to connecting clients.
///
/// Clients pin the public [`UdpPublicKey`] (safe to publish in server lists or matchmakers) so
/// even a malicious peer holding a shared [`UdpPsk`] cannot passively decrypt another client's
/// `auth_payload` or actively MITM the server. Secret material is zeroized on drop.
#[derive(Clone)]
pub struct UdpServerKeypair {
    secret: StaticSecret,
    public: UdpPublicKey,
}

impl UdpServerKeypair {
    /// Constructs a deterministic server identity keypair from 32 bytes of secret entropy.
    #[must_use]
    pub fn from_secret_bytes(secret_bytes: [u8; X25519_KEY_BYTES]) -> Self {
        let raw = Zeroizing::new(secret_bytes);
        Self::from_secret_ref(&raw)
    }

    fn from_secret_ref(secret_bytes: &[u8; X25519_KEY_BYTES]) -> Self {
        let secret = StaticSecret::from(*secret_bytes);
        let public = UdpPublicKey::from_bytes(PublicKey::from(&secret).to_bytes());
        Self { secret, public }
    }

    /// Generates a fresh server identity keypair using the OS CSPRNG.
    #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
    pub fn generate() -> std::io::Result<Self> {
        let mut raw = Zeroizing::new([0u8; X25519_KEY_BYTES]);
        getrandom::fill(&mut *raw)
            .map_err(|_| std::io::Error::other("OS CSPRNG unavailable for X25519 keypair"))?;
        Ok(Self::from_secret_ref(&raw))
    }

    /// Public X25519 key that clients pin when dialing this server.
    #[inline]
    #[must_use]
    pub const fn public_key(&self) -> UdpPublicKey {
        self.public
    }

    /// Performs X25519 Diffie-Hellman against `peer_pk`, rejecting non-contributory low-order points.
    pub fn diffie_hellman(
        &self,
        peer_pk: &UdpPublicKey,
    ) -> Result<Zeroizing<[u8; X25519_KEY_BYTES]>, CryptoError> {
        let shared = self
            .secret
            .diffie_hellman(&PublicKey::from(*peer_pk.as_bytes()));
        if !shared.was_contributory() {
            return Err(CryptoError::WeakKeyExchange);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

impl fmt::Debug for UdpServerKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpServerKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Single-use X25519 ephemeral keypair scrubbed automatically on drop.
pub(crate) struct EphemeralKeypair {
    secret: StaticSecret,
    public: UdpPublicKey,
}

impl EphemeralKeypair {
    #[must_use]
    pub(crate) fn from_secret_bytes(secret_bytes: &[u8; X25519_KEY_BYTES]) -> Self {
        let secret = StaticSecret::from(*secret_bytes);
        let public = UdpPublicKey::from_bytes(PublicKey::from(&secret).to_bytes());
        Self { secret, public }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn public_key(&self) -> UdpPublicKey {
        self.public
    }

    pub(crate) fn diffie_hellman(
        &self,
        peer_pk: &UdpPublicKey,
    ) -> Result<Zeroizing<[u8; X25519_KEY_BYTES]>, CryptoError> {
        let shared = self
            .secret
            .diffie_hellman(&PublicKey::from(*peer_pk.as_bytes()));
        if !shared.was_contributory() {
            return Err(CryptoError::WeakKeyExchange);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

/// Optional 256-bit pre-shared room/match key mixed alongside X25519 DH for defense-in-depth.
///
/// Public servers authenticating purely via [`UdpServerKeypair`] + `AuthHook` tokens can pass
/// [`UdpPsk::NONE`]; private/LAN rooms can supply a 32-byte secret via [`UdpPsk::new`].
/// Key material is scrubbed from memory on drop and never printed by [`fmt::Debug`].
#[derive(Clone)]
pub struct UdpPsk([u8; 32]);

impl Drop for UdpPsk {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl UdpPsk {
    /// Zero PSK sentinel for public servers relying on [`UdpServerKeypair`] + `AuthHook` + ephemeral X25519.
    pub const NONE: Self = Self([0u8; 32]);

    /// Wraps a 32-byte pre-shared secret key.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte key material.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for UdpPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UdpPsk([REDACTED])")
    }
}

/// Forward-secure `#![no_std]` client handshake PRNG that ratchets its state via one-way BLAKE3
/// on every handshake attempt so post-compromise RAM cannot recover prior ephemeral secret keys.
pub(crate) struct ClientEntropyRng {
    state: Zeroizing<[u8; 32]>,
}

impl ClientEntropyRng {
    #[must_use]
    pub(crate) fn new(seed: &[u8; 32]) -> Self {
        Self {
            state: keyed_blake3_zeroizing(seed, &[CLIENT_RNG_INIT_DOMAIN]),
        }
    }

    /// Produces a fresh `(client_nonce, EphemeralKeypair)` and immediately ratchets internal state
    /// forward with a one-way keyed hash so prior ephemeral keys are unrecoverable.
    #[must_use]
    pub(crate) fn next_attempt(&mut self) -> ([u8; NONCE_ENTROPY_BYTES], EphemeralKeypair) {
        let nonce_digest = keyed_blake3_zeroizing(&self.state, &[CLIENT_RNG_NONCE_DOMAIN]);
        let mut nonce = [0u8; NONCE_ENTROPY_BYTES];
        if let Some(prefix) = nonce_digest.get(..NONCE_ENTROPY_BYTES) {
            nonce.copy_from_slice(prefix);
        }

        let sk_raw = keyed_blake3_zeroizing(&self.state, &[CLIENT_RNG_SK_DOMAIN]);
        let keypair = EphemeralKeypair::from_secret_bytes(&sk_raw);

        // Immediately ratchet forward (one-way) so memory dumps cannot invert prior keys.
        let next_state = keyed_blake3_zeroizing(&self.state, &[CLIENT_RNG_RATCHET_DOMAIN]);
        *self.state = *next_state;

        (nonce, keypair)
    }
}

/// Forward-secure `#![no_std]` server PRNG generating strictly unique `(server_session_salt,
/// EphemeralKeypair)` pairs for every `ServerAccept` and ratcheting its seed immediately after
/// every draw so post-compromise server memory cannot recover prior session DH secrets.
pub(crate) struct ServerEphemeralRng {
    secret: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl ServerEphemeralRng {
    #[must_use]
    pub(crate) fn new(seed: &[u8; 32]) -> Self {
        Self {
            secret: keyed_blake3_zeroizing(seed, &[SERVER_RNG_INIT_DOMAIN]),
            counter: 0,
        }
    }

    #[must_use]
    pub(crate) fn next_handshake_ephemeral(
        &mut self,
    ) -> ([u8; NONCE_ENTROPY_BYTES], EphemeralKeypair) {
        self.counter = self.counter.wrapping_add(1);
        let ctr = self.counter.to_le_bytes();

        let salt_digest = keyed_blake3_zeroizing(&self.secret, &[SERVER_RNG_SALT_DOMAIN, &ctr]);
        let mut salt = [0u8; NONCE_ENTROPY_BYTES];
        if let Some(prefix) = salt_digest.get(..NONCE_ENTROPY_BYTES) {
            salt.copy_from_slice(prefix);
        }

        let sk_raw = keyed_blake3_zeroizing(&self.secret, &[SERVER_RNG_SK_DOMAIN, &ctr]);
        let keypair = EphemeralKeypair::from_secret_bytes(&sk_raw);

        // Immediately ratchet internal secret forward (one-way) for immediate forward secrecy.
        let next_secret = keyed_blake3_zeroizing(&self.secret, &[SERVER_RNG_RATCHET_DOMAIN, &ctr]);
        *self.secret = *next_secret;

        (salt, keypair)
    }
}

/// Rotating server-side secret driving stateless anti-amplification cookies.
///
/// Retains both the active epoch secret and the immediately preceding epoch secret so legitimate
/// clients crossing a rotation boundary can still complete their handshake cleanly.
#[derive(Clone)]
pub struct CookieSecret {
    current: [u8; 32],
    previous: [u8; 32],
    epoch: u64,
    last_rotated_us: u64,
}

impl Drop for CookieSecret {
    fn drop(&mut self) {
        self.current.zeroize();
        self.previous.zeroize();
    }
}

impl fmt::Debug for CookieSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieSecret")
            .field("epoch", &self.epoch)
            .field("last_rotated_us", &self.last_rotated_us)
            .finish_non_exhaustive()
    }
}

impl CookieSecret {
    /// Creates a rotating cookie secret initialized from 32 bytes of server entropy.
    ///
    /// Immediately derives the epoch-1 cookie key via one-way keyed BLAKE3 and scrubs
    /// `initial_secret` so retaining `CookieSecret` in RAM never exposes the root seed shared
    /// with any other server subsystem.
    #[must_use]
    pub fn new(initial_secret: [u8; 32], now_us: u64) -> Self {
        let initial_secret = Zeroizing::new(initial_secret);
        Self::from_seed(&initial_secret, now_us)
    }

    #[must_use]
    pub(crate) fn from_seed(seed: &[u8; 32], now_us: u64) -> Self {
        let current = keyed_blake3_zeroizing(seed, &[COOKIE_INIT_CURR_DOMAIN]);
        Self {
            current: *current,
            previous: [0u8; 32],
            epoch: 1,
            last_rotated_us: now_us,
        }
    }

    /// Current active cookie epoch.
    #[inline]
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Advances the rotating secret whenever `rotation_period_us` has elapsed since last rotation.
    pub fn maybe_rotate(&mut self, now_us: u64, rotation_period_us: u64) {
        if rotation_period_us == 0 {
            return;
        }
        let elapsed = now_us.saturating_sub(self.last_rotated_us);
        if elapsed < rotation_period_us {
            return;
        }
        let steps = (elapsed / rotation_period_us).min(4);
        for _ in 0..steps {
            let next_epoch = self.epoch.saturating_add(1);
            let epoch_le = next_epoch.to_le_bytes();
            let next_secret = keyed_blake3_zeroizing(
                &self.current,
                &[b"reelback-udp-v2 rotate-cookie-secret", &epoch_le],
            );
            self.previous.zeroize();
            self.previous = self.current;
            self.current = *next_secret;
            self.epoch = next_epoch;
        }
        self.last_rotated_us = now_us;
    }

    /// Deterministically derives a stateless 24-byte `server_nonce` (cookie nonce) bound to
    /// `(epoch, addr, client_nonce, client_ephemeral_pk)`.
    #[must_use]
    pub fn derive_server_nonce(
        &self,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        client_ephemeral_pk: &UdpPublicKey,
    ) -> [u8; NONCE_ENTROPY_BYTES] {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(&self.current));
        hasher.update(COOKIE_NONCE_DOMAIN);
        hasher.update(&self.epoch.to_le_bytes());
        addr.hash_into(&mut hasher);
        hasher.update(client_nonce);
        hasher.update(client_ephemeral_pk.as_bytes());
        let digest = Zeroizing::new(hasher.finalize());
        let mut out = [0u8; NONCE_ENTROPY_BYTES];
        if let Some(prefix) = digest.as_bytes().get(..NONCE_ENTROPY_BYTES) {
            out.copy_from_slice(prefix);
        }
        out
    }

    /// Computes a 128-bit address- and key-bound stateless cookie for the active epoch.
    #[must_use]
    pub fn compute_current(
        &self,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_nonce: &[u8; NONCE_ENTROPY_BYTES],
        client_ephemeral_pk: &UdpPublicKey,
    ) -> [u8; COOKIE_BYTES] {
        Self::mac(
            &self.current,
            self.epoch,
            addr,
            client_nonce,
            server_nonce,
            client_ephemeral_pk,
        )
    }

    /// Verifies `cookie` in constant time against the active epoch or the immediately preceding epoch.
    #[must_use]
    pub fn verify(
        &self,
        epoch: u64,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_nonce: &[u8; NONCE_ENTROPY_BYTES],
        client_ephemeral_pk: &UdpPublicKey,
        cookie: &[u8; COOKIE_BYTES],
    ) -> bool {
        let secret = if epoch == self.epoch {
            &self.current
        } else if self.epoch > 1 && epoch == self.epoch - 1 {
            &self.previous
        } else {
            return false;
        };
        let expected = Self::mac(
            secret,
            epoch,
            addr,
            client_nonce,
            server_nonce,
            client_ephemeral_pk,
        );
        bool::from(expected.ct_eq(cookie))
    }

    fn mac(
        secret: &[u8; 32],
        epoch: u64,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_nonce: &[u8; NONCE_ENTROPY_BYTES],
        client_ephemeral_pk: &UdpPublicKey,
    ) -> [u8; COOKIE_BYTES] {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(secret));
        hasher.update(COOKIE_DOMAIN);
        hasher.update(&epoch.to_le_bytes());
        addr.hash_into(&mut hasher);
        hasher.update(client_nonce);
        hasher.update(server_nonce);
        hasher.update(client_ephemeral_pk.as_bytes());
        let digest = Zeroizing::new(hasher.finalize());
        let mut out = [0u8; COOKIE_BYTES];
        if let Some(prefix) = digest.as_bytes().get(..COOKIE_BYTES) {
            out.copy_from_slice(prefix);
        }
        out
    }
}

pub(crate) fn keyed_blake3_zeroizing(key: &[u8; 32], chunks: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(key));
    for chunk in chunks {
        hasher.update(chunk);
    }
    let digest = Zeroizing::new(hasher.finalize());
    Zeroizing::new(*digest.as_bytes())
}

pub(crate) fn derive_fields(context: &str, fields: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(context));
    for field in fields {
        hasher.update(field);
    }
    let digest = Zeroizing::new(hasher.finalize());
    Zeroizing::new(*digest.as_bytes())
}

#[inline]
pub(crate) fn scrub_vec_preserve_capacity(buf: &mut Zeroizing<alloc::vec::Vec<u8>>) {
    buf.as_mut_slice().zeroize();
    buf.clear();
}

fn routing_id(context: &str, fields: &[&[u8]]) -> u64 {
    let digest = derive_fields(context, fields);
    let [a, b, c, d, e, f, g, h, ..] = *digest;
    u64::from_le_bytes([a, b, c, d, e, f, g, h]) | 1
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Public handshake identity parameters common to `CookieChallenge` and `ClientConnect`.
///
/// Grouping these public fields allows the server to derive [`HandshakeContext::hs_conn_id`]
/// and filter duplicate, already-active, rejected, or over-capacity handshakes **before**
/// performing any elliptic-curve X25519 scalar multiplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeContext {
    /// Server stateless cookie epoch echoed in `ClientConnect`.
    pub epoch: u64,
    /// Client's 192-bit ephemeral nonce.
    pub client_nonce: [u8; NONCE_ENTROPY_BYTES],
    /// Server's stateless 192-bit cookie nonce.
    pub cookie_nonce: [u8; NONCE_ENTROPY_BYTES],
    /// Echoed 128-bit address- and key-bound stateless cookie.
    pub cookie: [u8; COOKIE_BYTES],
    /// Client's 32-byte X25519 ephemeral public key.
    pub client_ephemeral_pk: UdpPublicKey,
    /// Server's pinned 32-byte static X25519 public key.
    pub server_static_pk: UdpPublicKey,
}

impl HandshakeContext {
    /// Derives the non-zero 64-bit handshake routing identifier purely from public fields
    /// (zero X25519 work).
    #[must_use]
    pub fn hs_conn_id(&self) -> u64 {
        let epoch = self.epoch.to_le_bytes();
        routing_id(
            KDF_CONTEXT_HS_CONN_ID,
            &[
                &epoch,
                &self.client_nonce,
                &self.cookie_nonce,
                &self.cookie,
                self.client_ephemeral_pk.as_bytes(),
                self.server_static_pk.as_bytes(),
            ],
        )
    }
}

/// Collision-resistant 256-bit BLAKE3 running handshake transcript (Noise `MixHash` style).
///
/// Maintains a 32-byte chaining digest (`Zeroizing<[u8; 32]>`) rather than a multi-kilobyte
/// streaming Merkle stack, absorbing every cleartext header, ciphertext, negotiated parameter
/// block, and AEAD tag exchanged during `ClientConnect` and `ServerAccept` so [`SessionKeys`]
/// are cryptographically bound to the exact handshake bytes seen by both peers (never relying
/// on a 128-bit Poly1305 tag alone).
#[derive(Clone)]
pub struct HandshakeTranscript {
    digest: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for HandshakeTranscript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeTranscript")
            .finish_non_exhaustive()
    }
}

impl HandshakeTranscript {
    /// Initializes a handshake transcript committed to the public [`HandshakeContext`] and its
    /// derived `hs_conn_id`.
    #[must_use]
    pub fn new(ctx: &HandshakeContext) -> Self {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(KDF_CONTEXT_HS_TRANSCRIPT));
        hasher.update(&ctx.epoch.to_le_bytes());
        hasher.update(&ctx.client_nonce);
        hasher.update(&ctx.cookie_nonce);
        hasher.update(&ctx.cookie);
        hasher.update(ctx.client_ephemeral_pk.as_bytes());
        hasher.update(ctx.server_static_pk.as_bytes());
        hasher.update(&ctx.hs_conn_id().to_le_bytes());
        let digest = Zeroizing::new(hasher.finalize());
        Self {
            digest: Zeroizing::new(*digest.as_bytes()),
        }
    }

    /// Absorbs the wire `ClientConnect` AAD header, encrypted `auth_payload`, and AEAD tag.
    pub fn mix_client_connect(
        &mut self,
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(&self.digest));
        hasher.update(TRANSCRIPT_CLIENT_CONNECT_DOMAIN);
        update_len_prefixed(&mut hasher, aad);
        update_len_prefixed(&mut hasher, ciphertext);
        hasher.update(tag);
        let digest = Zeroizing::new(hasher.finalize());
        *self.digest = *digest.as_bytes();
    }

    /// Absorbs the wire `ServerAccept` AAD header (including `server_session_salt` and
    /// `server_ephemeral_pk`), encrypted negotiated `UdpTransportParams`, and AEAD tag.
    pub fn mix_server_accept(&mut self, aad: &[u8], ciphertext: &[u8], tag: &[u8; AEAD_TAG_BYTES]) {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(&self.digest));
        hasher.update(TRANSCRIPT_SERVER_ACCEPT_DOMAIN);
        update_len_prefixed(&mut hasher, aad);
        update_len_prefixed(&mut hasher, ciphertext);
        hasher.update(tag);
        let digest = Zeroizing::new(hasher.finalize());
        *self.digest = *digest.as_bytes();
    }

    /// Snapshots the current 256-bit transcript digest without consuming the running state.
    #[inline]
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        *self.digest
    }
}

/// Handshake-stage keys derived from `(psk, dh_static, HandshakeContext)`.
///
/// Mixing `dh_static = X25519(client_ephemeral_sk, server_static_pk)` into `c2s_connect`
/// protects `ClientConnect`'s `auth_payload` from both passive eavesdroppers and active MITM
/// peers sharing the same [`UdpPsk`]. Binding `server_session_salt`, `server_ephemeral_pk`, and
/// the full 256-bit [`HandshakeTranscript`] into `ServerAccept` authenticates the server's
/// ephemeral X25519 key with zero extra round trips.
#[derive(Clone)]
pub struct HandshakeKeys {
    hs_conn_id: u64,
    c2s_connect: ChaCha20Poly1305,
    accept_base_secret: [u8; 32],
}

impl Drop for HandshakeKeys {
    fn drop(&mut self) {
        self.accept_base_secret.zeroize();
    }
}

impl fmt::Debug for HandshakeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeKeys")
            .field("hs_conn_id", &self.hs_conn_id)
            .finish_non_exhaustive()
    }
}

impl HandshakeKeys {
    /// Derives handshake routing ID, `ClientConnect` AEAD cipher, and per-handshake accept base
    /// secret bound to `psk`, `dh_static = X25519(c_sk, server_static_pk)`, and `ctx`.
    #[must_use]
    pub fn derive(
        psk: &UdpPsk,
        dh_static: &[u8; X25519_KEY_BYTES],
        ctx: &HandshakeContext,
    ) -> Self {
        let epoch = ctx.epoch.to_le_bytes();
        let hs_conn_id = ctx.hs_conn_id();
        let id = hs_conn_id.to_le_bytes();
        let fields: &[&[u8]] = &[
            psk.as_bytes(),
            dh_static,
            &epoch,
            &ctx.client_nonce,
            &ctx.cookie_nonce,
            &ctx.cookie,
            ctx.client_ephemeral_pk.as_bytes(),
            ctx.server_static_pk.as_bytes(),
            &id,
        ];
        let raw = derive_fields(KDF_CONTEXT_HS_C2S, fields);
        let c2s_connect = ChaCha20Poly1305::new((&*raw).into());
        let accept_base_secret = *derive_fields(KDF_CONTEXT_HS_ACCEPT_BASE, fields);

        Self {
            hs_conn_id,
            c2s_connect,
            accept_base_secret,
        }
    }

    /// Derived non-zero 64-bit handshake routing identifier.
    #[inline]
    #[must_use]
    pub const fn hs_conn_id(&self) -> u64 {
        self.hs_conn_id
    }

    /// Encrypts `ClientConnect` `auth_payload` in-place under `ControlTag::ClientConnectCtrl`.
    pub fn encrypt_client_connect(
        &self,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], CryptoError> {
        let nonce = Nonce::from(build_nonce(ControlTag::ClientConnectCtrl as u8, 0));
        let tag = self
            .c2s_connect
            .encrypt_inout_detached(&nonce, aad, InOutBuf::from(buf))
            .map_err(|_| CryptoError::AuthFailed)?;
        let mut out = [0u8; AEAD_TAG_BYTES];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Decrypts `ClientConnect` `auth_payload` in-place under `ControlTag::ClientConnectCtrl`.
    pub fn decrypt_client_connect(
        &self,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<(), CryptoError> {
        let nonce = Nonce::from(build_nonce(ControlTag::ClientConnectCtrl as u8, 0));
        let parsed_tag = Tag::from(*tag);
        self.c2s_connect
            .decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf), &parsed_tag)
            .map_err(|_| CryptoError::AuthFailed)
    }

    /// Encrypts a `ServerAccept` payload under a fresh key bound to `server_session_salt`,
    /// `server_ephemeral_pk`, and the full 256-bit `transcript` (post-`ClientConnect`).
    pub fn encrypt_server_accept(
        &self,
        server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
        server_ephemeral_pk: &UdpPublicKey,
        transcript: &HandshakeTranscript,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], CryptoError> {
        let cipher = self.accept_cipher(server_session_salt, server_ephemeral_pk, transcript);
        let nonce = Nonce::from(build_nonce(ControlTag::ServerAcceptCtrl as u8, 0));
        let tag = cipher
            .encrypt_inout_detached(&nonce, aad, InOutBuf::from(buf))
            .map_err(|_| CryptoError::AuthFailed)?;
        let mut out = [0u8; AEAD_TAG_BYTES];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Decrypts a `ServerAccept` payload bound to `server_session_salt`, `server_ephemeral_pk`,
    /// and the full 256-bit `transcript` (post-`ClientConnect`).
    pub fn decrypt_server_accept(
        &self,
        server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
        server_ephemeral_pk: &UdpPublicKey,
        transcript: &HandshakeTranscript,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<(), CryptoError> {
        let cipher = self.accept_cipher(server_session_salt, server_ephemeral_pk, transcript);
        let nonce = Nonce::from(build_nonce(ControlTag::ServerAcceptCtrl as u8, 0));
        let parsed_tag = Tag::from(*tag);
        cipher
            .decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf), &parsed_tag)
            .map_err(|_| CryptoError::AuthFailed)
    }

    fn accept_cipher(
        &self,
        server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
        server_ephemeral_pk: &UdpPublicKey,
        transcript: &HandshakeTranscript,
    ) -> ChaCha20Poly1305 {
        let digest = transcript.digest();
        let raw = keyed_blake3_zeroizing(
            &self.accept_base_secret,
            &[
                KDF_CONTEXT_HS_S2C_ACCEPT,
                server_session_salt,
                server_ephemeral_pk.as_bytes(),
                &digest,
            ],
        );
        ChaCha20Poly1305::new((&*raw).into())
    }
}

/// Directional RFC 8439 ChaCha20-Poly1305 data-plane session cipher pair derived from
/// `(psk, dh_static, dh_ephemeral, transcript_hash)`.
///
/// Mixing `dh_ephemeral = X25519(client_ephemeral_sk, server_ephemeral_sk)` provides immediate
/// forward secrecy as soon as both ephemeral private keys are zeroized upon handshake completion,
/// while `transcript_hash` commits to every wire byte of `ClientConnect` and `ServerAccept`
/// (including `server_session_salt`, all public keys, and negotiated `UdpTransportParams`).
#[derive(Clone)]
pub struct SessionKeys {
    conn_id: u64,
    c2s: ChaCha20Poly1305,
    s2c: ChaCha20Poly1305,
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("conn_id", &self.conn_id)
            .finish_non_exhaustive()
    }
}

impl SessionKeys {
    /// Derives a fresh per-session non-zero wire `conn_id` and forward-secret `C2S` / `S2C` AEAD
    /// keys cryptographically bound to `psk`, `dh_static`, `dh_ephemeral`, and the 256-bit
    /// post-`ServerAccept` [`HandshakeTranscript::digest`].
    #[must_use]
    pub fn derive(
        psk: &UdpPsk,
        dh_static: &[u8; X25519_KEY_BYTES],
        dh_ephemeral: &[u8; X25519_KEY_BYTES],
        transcript_hash: &[u8; 32],
    ) -> Self {
        let conn_id = routing_id(KDF_CONTEXT_DATA_CONN_ID, &[transcript_hash]);
        let id = conn_id.to_le_bytes();
        let fields: &[&[u8]] = &[
            psk.as_bytes(),
            dh_static,
            dh_ephemeral,
            transcript_hash,
            &id,
        ];
        let c2s_raw = derive_fields(KDF_CONTEXT_DATA_C2S, fields);
        let s2c_raw = derive_fields(KDF_CONTEXT_DATA_S2C, fields);
        let c2s = ChaCha20Poly1305::new((&*c2s_raw).into());
        let s2c = ChaCha20Poly1305::new((&*s2c_raw).into());

        Self { conn_id, c2s, s2c }
    }

    /// Derived non-zero 64-bit wire connection identifier for `TAG_DATA` packets.
    #[inline]
    #[must_use]
    pub const fn conn_id(&self) -> u64 {
        self.conn_id
    }

    /// Encrypts `plaintext` in-place under `dir` and `seq`, returning the 16-byte Poly1305 tag.
    pub fn encrypt_in_place_detached(
        &self,
        dir: DataDirection,
        seq: u64,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], CryptoError> {
        let nonce = Nonce::from(build_nonce(dir as u8, seq));
        let cipher = self.cipher_for(dir);
        let tag = cipher
            .encrypt_inout_detached(&nonce, aad, InOutBuf::from(buf))
            .map_err(|_| CryptoError::AuthFailed)?;
        let mut out = [0u8; AEAD_TAG_BYTES];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Decrypts `ciphertext` in-place under `dir` and `seq` after verifying `tag` and `aad`.
    pub fn decrypt_in_place_detached(
        &self,
        dir: DataDirection,
        seq: u64,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<(), CryptoError> {
        let nonce = Nonce::from(build_nonce(dir as u8, seq));
        let cipher = self.cipher_for(dir);
        let parsed_tag = Tag::from(*tag);
        cipher
            .decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf), &parsed_tag)
            .map_err(|_| CryptoError::AuthFailed)
    }

    #[inline]
    fn cipher_for(&self, dir: DataDirection) -> &ChaCha20Poly1305 {
        match dir {
            DataDirection::ClientToServer => &self.c2s,
            DataDirection::ServerToClient => &self.s2c,
        }
    }
}

#[inline]
fn build_nonce(dir: u8, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let seq_le = seq.to_le_bytes();
    if let Some(first) = nonce.first_mut() {
        *first = dir;
    }
    if let Some(tail) = nonce.get_mut(4..12) {
        tail.copy_from_slice(&seq_le);
    }
    nonce
}

/// RFC 4303-style 64-bit sliding anti-replay window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    baseline: u64,
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    /// Creates an empty anti-replay window expecting sequences `>= 1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            baseline: 1,
            highest: 0,
            bitmap: 0,
        }
    }

    /// Accepts the initial session-admission sequence `seq` and anchors `baseline = seq` so
    /// pre-admission handshake sequence numbers (`1..seq`) never inflate `longest_gap()`.
    pub(crate) fn accept_initial(&mut self, seq: u64) -> Result<(), CryptoError> {
        if seq == 0 || self.highest != 0 {
            return Err(CryptoError::ReplayedOrStale);
        }
        self.baseline = seq;
        self.highest = seq;
        self.bitmap = 1;
        Ok(())
    }

    /// Highest authenticated packet sequence accepted so far (`0` if none).
    #[inline]
    #[must_use]
    pub const fn highest_seq(&self) -> u64 {
        self.highest
    }

    /// Longest unfilled gap in the authenticated receive window, excluding pre-session bits.
    pub(crate) fn longest_gap(&self) -> u16 {
        if self.highest == 0 {
            return 0;
        }
        let span = self
            .highest
            .saturating_sub(self.baseline.max(1))
            .saturating_add(1)
            .min(64) as u32;
        let mut gaps = !self.bitmap
            & u64::MAX
                .checked_shr(64u32.saturating_sub(span))
                .unwrap_or(0);
        let mut longest = 0;
        while gaps != 0 {
            gaps &= gaps << 1;
            longest += 1;
        }
        longest
    }

    /// Read-only check verifying `seq` is fresh without mutating state.
    #[must_use]
    pub const fn check(&self, seq: u64) -> bool {
        if seq == 0 || (self.highest > 0 && seq < self.baseline) {
            return false;
        }
        if seq > self.highest {
            return true;
        }
        let delta = self.highest - seq;
        if delta >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << delta)) == 0
    }

    /// Records an AEAD-verified `seq` in the sliding window, returning `Err` if already seen/stale.
    pub fn accept(&mut self, seq: u64) -> Result<u64, CryptoError> {
        if !self.check(seq) {
            return Err(CryptoError::ReplayedOrStale);
        }
        if self.highest == 0 {
            self.highest = seq;
            self.bitmap = 1;
            return Ok(seq.saturating_sub(1));
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = seq;
            Ok(shift.saturating_sub(1))
        } else {
            let delta = self.highest - seq;
            self.bitmap |= 1u64 << delta;
            Ok(0)
        }
    }
}

#[test]
fn streaming_kdf_matches_v2_transcripts_and_rejects_low_order_points() {
    let psk = UdpPsk::new([1; 32]);
    let server_kp = UdpServerKeypair::from_secret_bytes([0x11; 32]);
    let client_ephem = EphemeralKeypair::from_secret_bytes(&[0x22; 32]);
    let server_ephem = EphemeralKeypair::from_secret_bytes(&[0x33; 32]);

    // Low-order all-zero point MUST fail closed with WeakKeyExchange.
    assert_eq!(
        server_kp.diffie_hellman(&UdpPublicKey::from_bytes([0u8; 32])),
        Err(CryptoError::WeakKeyExchange)
    );

    let dh_static_c = client_ephem
        .diffie_hellman(&server_kp.public_key())
        .expect("valid static DH");
    let dh_static_s = server_kp
        .diffie_hellman(&client_ephem.public_key())
        .expect("valid static DH");
    assert_eq!(*dh_static_c, *dh_static_s);

    let dh_ephem_c = client_ephem
        .diffie_hellman(&server_ephem.public_key())
        .expect("valid ephemeral DH");
    let dh_ephem_s = server_ephem
        .diffie_hellman(&client_ephem.public_key())
        .expect("valid ephemeral DH");
    assert_eq!(*dh_ephem_c, *dh_ephem_s);

    let ctx = HandshakeContext {
        epoch: 0x12345678_u64,
        client_nonce: [2; 24],
        cookie_nonce: [3; 24],
        cookie: [4; 16],
        client_ephemeral_pk: client_ephem.public_key(),
        server_static_pk: server_kp.public_key(),
    };
    let hs = HandshakeKeys::derive(&psk, &dh_static_c, &ctx);
    assert_eq!(hs.hs_conn_id(), ctx.hs_conn_id());

    let mut transcript = HandshakeTranscript::new(&ctx);
    transcript.mix_client_connect(b"connect-aad", b"connect-ct", &[6; 16]);
    let mut accept_ct = [0xAAu8; 8];
    let accept_tag = hs
        .encrypt_server_accept(
            &[5; 24],
            &server_ephem.public_key(),
            &transcript,
            b"accept-aad",
            &mut accept_ct,
        )
        .expect("encrypt server accept");
    transcript.mix_server_accept(b"accept-aad", &accept_ct, &accept_tag);
    let transcript_hash = transcript.digest();
    let data = SessionKeys::derive(&psk, &dh_static_c, &dh_ephem_c, &transcript_hash);

    // Changing any ServerAccept ciphertext byte or tag MUST alter transcript_hash & session keys!
    let mut altered_transcript = HandshakeTranscript::new(&ctx);
    altered_transcript.mix_client_connect(b"connect-aad", b"connect-ct", &[6; 16]);
    let mut bad_ct = accept_ct;
    bad_ct[0] ^= 0x01;
    altered_transcript.mix_server_accept(b"accept-aad", &bad_ct, &accept_tag);
    assert_ne!(altered_transcript.digest(), transcript_hash);
    assert_ne!(
        SessionKeys::derive(
            &psk,
            &dh_static_c,
            &dh_ephem_c,
            &altered_transcript.digest()
        )
        .conn_id(),
        data.conn_id()
    );

    // CookieSecret MUST one-way derive `current` and never retain raw `initial_secret`.
    let raw_seed = [0x5Cu8; 32];
    let cs = CookieSecret::new(raw_seed, 0);
    assert_ne!(cs.current, raw_seed);
    assert_ne!(cs.previous, raw_seed);

    let hs_transcript = [
        ctx.epoch.to_le_bytes().as_slice(),
        &ctx.client_nonce,
        &ctx.cookie_nonce,
        &ctx.cookie,
        ctx.client_ephemeral_pk.as_bytes(),
        ctx.server_static_pk.as_bytes(),
    ]
    .concat();
    for (context, input, id) in [
        (
            KDF_CONTEXT_HS_CONN_ID,
            hs_transcript.as_slice(),
            hs.hs_conn_id(),
        ),
        (
            KDF_CONTEXT_DATA_CONN_ID,
            transcript_hash.as_slice(),
            data.conn_id(),
        ),
    ] {
        let hash = blake3::derive_key(context, input);
        assert_eq!(
            hash.first_chunk::<8>()
                .copied()
                .map(u64::from_le_bytes)
                .map(|v| v | 1),
            Some(id)
        );
    }

    let hs_material = [
        psk.as_bytes().as_slice(),
        dh_static_c.as_slice(),
        &hs_transcript,
        &hs.hs_conn_id().to_le_bytes(),
    ]
    .concat();
    let data_material = [
        psk.as_bytes().as_slice(),
        dh_static_c.as_slice(),
        dh_ephem_c.as_slice(),
        transcript_hash.as_slice(),
        &data.conn_id().to_le_bytes(),
    ]
    .concat();
    assert_eq!(
        hs.accept_base_secret,
        blake3::derive_key(KDF_CONTEXT_HS_ACCEPT_BASE, &hs_material)
    );
    for (cipher, context, material, domain) in [
        (&hs.c2s_connect, KDF_CONTEXT_HS_C2S, &hs_material, 0x81),
        (&data.c2s, KDF_CONTEXT_DATA_C2S, &data_material, 1),
        (&data.s2c, KDF_CONTEXT_DATA_S2C, &data_material, 2),
    ] {
        let reference = ChaCha20Poly1305::new((&blake3::derive_key(context, material)).into());
        let seal = |key: &ChaCha20Poly1305| {
            key.encrypt_inout_detached(
                &Nonce::from(build_nonce(domain, 0)),
                b"v2",
                InOutBuf::from([7u8; 5].as_mut_slice()),
            )
            .ok()
        };
        let expected = seal(&reference);
        assert!(expected.is_some());
        assert_eq!(seal(cipher), expected);
    }
}
