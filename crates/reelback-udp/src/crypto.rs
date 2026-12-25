//! Authenticated encryption (RFC 8439 ChaCha20-Poly1305), domain-separated BLAKE3 session
//! key derivation, rotating stateless anti-amplification cookies, and a 64-bit anti-replay window.

use core::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::wire::{AEAD_TAG_BYTES, COOKIE_BYTES, NONCE_ENTROPY_BYTES, UdpPeerAddr};

const KDF_CONTEXT_C2S: &str = "reelback-udp-v1 c2s-aead-key";
const KDF_CONTEXT_S2C: &str = "reelback-udp-v1 s2c-aead-key";
const KDF_CONTEXT_CONN_ID: &str = "reelback-udp-v1 wire-conn-id";
const COOKIE_DOMAIN: &[u8] = b"reelback-udp-v1 stateless-cookie";
const SERVER_NONCE_DOMAIN: &[u8] = b"reelback-udp-v1 server-nonce";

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
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthFailed => f.write_str("AEAD authentication failed"),
            Self::ReplayedOrStale => f.write_str("packet sequence replayed or outside window"),
            Self::NonceExhausted => f.write_str("64-bit packet nonce sequence exhausted"),
            Self::CiphertextTooShort => f.write_str("ciphertext shorter than Poly1305 tag"),
        }
    }
}

/// Direction and control-domain tag mixed into the 96-bit ChaCha20-Poly1305 nonce alongside
/// directional keys so handshake control messages and post-handshake `Data` packets can never
/// share a `(key, nonce)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    /// Post-handshake client-to-server `Data` traffic (`seq >= 1`).
    ClientToServer = 0x01,
    /// Post-handshake server-to-client `Data` traffic (`seq >= 1`).
    ServerToClient = 0x02,
    /// `ClientConnect` handshake payload (`seq = 0`, encrypted under `c2s`).
    ClientConnectCtrl = 0x81,
    /// `ServerAccept` handshake reply (`seq = 0`, encrypted under `s2c`).
    ServerAcceptCtrl = 0x82,
    /// `ServerReject` handshake reply (`seq = 0`, encrypted under `s2c`).
    ServerRejectCtrl = 0x42,
}

/// 256-bit pre-shared room/match key shared between server and authorized clients.
///
/// Key material is scrubbed from memory on drop and never printed by [`fmt::Debug`].
#[derive(Clone)]
pub struct UdpPsk([u8; 32]);

impl Drop for UdpPsk {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl UdpPsk {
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
    #[must_use]
    pub fn new(initial_secret: [u8; 32], now_us: u64) -> Self {
        let mut prev_hasher = blake3::Hasher::new_keyed(&initial_secret);
        prev_hasher.update(b"reelback-udp-v1 init-prev-cookie-secret");
        let previous: [u8; 32] = *prev_hasher.finalize().as_bytes();
        Self {
            current: initial_secret,
            previous,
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
            let mut hasher = blake3::Hasher::new_keyed(&self.current);
            hasher.update(b"reelback-udp-v1 rotate-cookie-secret");
            hasher.update(&next_epoch.to_le_bytes());
            let next_secret = *hasher.finalize().as_bytes();
            self.previous = self.current;
            self.current = next_secret;
            self.epoch = next_epoch;
        }
        self.last_rotated_us = now_us;
    }

    /// Deterministically derives a stateless 24-byte `server_nonce` for `(epoch, addr, client_nonce)`.
    ///
    /// Keeps `ClientHello` retries idempotent while allocating zero per-client server memory.
    #[must_use]
    pub fn derive_server_nonce(
        &self,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
    ) -> [u8; NONCE_ENTROPY_BYTES] {
        let mut hasher = blake3::Hasher::new_keyed(&self.current);
        hasher.update(SERVER_NONCE_DOMAIN);
        hasher.update(&self.epoch.to_le_bytes());
        addr.hash_into(&mut hasher);
        hasher.update(client_nonce);
        let digest = hasher.finalize();
        let mut out = [0u8; NONCE_ENTROPY_BYTES];
        if let Some(prefix) = digest.as_bytes().get(..NONCE_ENTROPY_BYTES) {
            out.copy_from_slice(prefix);
        }
        out
    }

    /// Computes a 128-bit address-bound stateless cookie for the active epoch.
    #[must_use]
    pub fn compute_current(
        &self,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_nonce: &[u8; NONCE_ENTROPY_BYTES],
    ) -> [u8; COOKIE_BYTES] {
        Self::mac(&self.current, self.epoch, addr, client_nonce, server_nonce)
    }

    /// Verifies `cookie` in constant time against the active epoch or the immediately preceding epoch.
    #[must_use]
    pub fn verify(
        &self,
        epoch: u64,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_nonce: &[u8; NONCE_ENTROPY_BYTES],
        cookie: &[u8; COOKIE_BYTES],
    ) -> bool {
        let secret = if epoch == self.epoch {
            &self.current
        } else if self.epoch > 1 && epoch == self.epoch - 1 {
            &self.previous
        } else {
            return false;
        };
        let expected = Self::mac(secret, epoch, addr, client_nonce, server_nonce);
        bool::from(expected.ct_eq(cookie))
    }

    fn mac(
        secret: &[u8; 32],
        epoch: u64,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_nonce: &[u8; NONCE_ENTROPY_BYTES],
    ) -> [u8; COOKIE_BYTES] {
        let mut hasher = blake3::Hasher::new_keyed(secret);
        hasher.update(COOKIE_DOMAIN);
        hasher.update(&epoch.to_le_bytes());
        addr.hash_into(&mut hasher);
        hasher.update(client_nonce);
        hasher.update(server_nonce);
        let digest = hasher.finalize();
        let mut out = [0u8; COOKIE_BYTES];
        if let Some(prefix) = digest.as_bytes().get(..COOKIE_BYTES) {
            out.copy_from_slice(prefix);
        }
        out
    }
}

/// Directional RFC 8439 ChaCha20-Poly1305 session cipher pair derived from `(psk, client_nonce, server_nonce)`.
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
    /// Derives deterministic wire `conn_id` and independent `C2S` / `S2C` AEAD keys.
    #[must_use]
    pub fn derive(
        psk: &UdpPsk,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_nonce: &[u8; NONCE_ENTROPY_BYTES],
    ) -> Self {
        let mut id_material = [0u8; NONCE_ENTROPY_BYTES * 2];
        if let Some(a) = id_material.get_mut(..NONCE_ENTROPY_BYTES) {
            a.copy_from_slice(client_nonce);
        }
        if let Some(b) = id_material.get_mut(NONCE_ENTROPY_BYTES..) {
            b.copy_from_slice(server_nonce);
        }
        let id_bytes = blake3::derive_key(KDF_CONTEXT_CONN_ID, &id_material);
        let mut conn_id_arr = [0u8; 8];
        if let Some(prefix) = id_bytes.get(..8) {
            conn_id_arr.copy_from_slice(prefix);
        }
        // Keep wire `conn_id` strictly non-zero.
        let conn_id = u64::from_le_bytes(conn_id_arr) | 1;

        let mut ikm = [0u8; 32 + NONCE_ENTROPY_BYTES * 2 + 8];
        if let Some(p) = ikm.get_mut(0..32) {
            p.copy_from_slice(psk.as_bytes());
        }
        if let Some(cn) = ikm.get_mut(32..56) {
            cn.copy_from_slice(client_nonce);
        }
        if let Some(sn) = ikm.get_mut(56..80) {
            sn.copy_from_slice(server_nonce);
        }
        if let Some(cid) = ikm.get_mut(80..88) {
            cid.copy_from_slice(&conn_id.to_le_bytes());
        }

        let mut c2s_raw = blake3::derive_key(KDF_CONTEXT_C2S, &ikm);
        let mut s2c_raw = blake3::derive_key(KDF_CONTEXT_S2C, &ikm);
        let c2s = ChaCha20Poly1305::new(&Key::from(c2s_raw));
        let s2c = ChaCha20Poly1305::new(&Key::from(s2c_raw));

        ikm.zeroize();
        c2s_raw.zeroize();
        s2c_raw.zeroize();

        Self { conn_id, c2s, s2c }
    }

    /// Derived non-zero 64-bit wire connection identifier.
    #[inline]
    #[must_use]
    pub const fn conn_id(&self) -> u64 {
        self.conn_id
    }

    /// Encrypts `plaintext` in-place under `dir` and `seq`, returning the 16-byte Poly1305 tag.
    pub fn encrypt_in_place_detached(
        &self,
        dir: Direction,
        seq: u64,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], CryptoError> {
        let nonce = Nonce::from(build_nonce(dir, seq));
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
        dir: Direction,
        seq: u64,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<(), CryptoError> {
        let nonce = Nonce::from(build_nonce(dir, seq));
        let cipher = self.cipher_for(dir);
        let parsed_tag = Tag::from(*tag);
        cipher
            .decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf), &parsed_tag)
            .map_err(|_| CryptoError::AuthFailed)
    }

    #[inline]
    fn cipher_for(&self, dir: Direction) -> &ChaCha20Poly1305 {
        match dir {
            Direction::ClientToServer | Direction::ClientConnectCtrl => &self.c2s,
            Direction::ServerToClient
            | Direction::ServerAcceptCtrl
            | Direction::ServerRejectCtrl => &self.s2c,
        }
    }
}

#[inline]
fn build_nonce(dir: Direction, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let seq_le = seq.to_le_bytes();
    if let Some(first) = nonce.first_mut() {
        *first = dir as u8;
    }
    if let Some(tail) = nonce.get_mut(4..12) {
        tail.copy_from_slice(&seq_le);
    }
    nonce
}

/// RFC 4303-style 64-bit sliding anti-replay window.
///
/// Always call [`ReplayWindow::check`] prior to AEAD decryption to shed obvious replays cheaply,
/// and call [`ReplayWindow::accept`] **only after** AEAD verification succeeds so unauthenticated
/// spoofed packets can never advance the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    /// Creates an empty anti-replay window expecting sequences `>= 1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest: 0,
            bitmap: 0,
        }
    }

    /// Highest authenticated packet sequence accepted so far (`0` if none).
    #[inline]
    #[must_use]
    pub const fn highest_seq(&self) -> u64 {
        self.highest
    }

    /// Read-only check verifying `seq` is fresh without mutating state.
    #[must_use]
    pub const fn check(&self, seq: u64) -> bool {
        if seq == 0 {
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
    ///
    /// Returns the number of skipped sequence slots observed when advancing `highest` (excluding
    /// normal sequential step `+1`), useful for transport packet-loss tracking.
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
