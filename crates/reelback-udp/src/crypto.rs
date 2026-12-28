//! Authenticated encryption (RFC 8439 ChaCha20-Poly1305), domain-separated BLAKE3 handshake &
//! session key derivation with per-session server salt and transcript binding, rotating stateless
//! anti-amplification cookies, and a 64-bit anti-replay window.

use core::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::wire::{AEAD_TAG_BYTES, COOKIE_BYTES, NONCE_ENTROPY_BYTES, UdpPeerAddr};

const KDF_CONTEXT_HS_CONN_ID: &str = "reelback-udp-v1 hs-conn-id";
const KDF_CONTEXT_HS_C2S: &str = "reelback-udp-v1 hs-c2s-connect";
const KDF_CONTEXT_HS_ACCEPT_BASE: &str = "reelback-udp-v1 hs-accept-base";
const KDF_CONTEXT_HS_S2C_ACCEPT: &[u8] = b"reelback-udp-v1 hs-s2c-accept";
const KDF_CONTEXT_DATA_CONN_ID: &str = "reelback-udp-v1 data-conn-id";
const KDF_CONTEXT_DATA_C2S: &str = "reelback-udp-v1 data-c2s-aead-key";
const KDF_CONTEXT_DATA_S2C: &str = "reelback-udp-v1 data-s2c-aead-key";
const KDF_CONTEXT_CLIENT_RATCHET: &str = "reelback-udp-v1 client-nonce-ratchet";
const COOKIE_DOMAIN: &[u8] = b"reelback-udp-v1 stateless-cookie";
const COOKIE_NONCE_DOMAIN: &[u8] = b"reelback-udp-v1 cookie-nonce";
const SALT_GEN_INIT_DOMAIN: &[u8] = b"reelback-udp-v1 salt-gen-init";
const SALT_GEN_REKEY_DOMAIN: &[u8] = b"reelback-udp-v1 salt-gen-rekey";
const SALT_GEN_STEP_DOMAIN: &[u8] = b"reelback-udp-v1 server-session-salt";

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
    /// `ServerAccept` handshake reply (`seq = 0`, under per-salt + transcript accept key).
    ServerAcceptCtrl = 0x82,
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

/// Deterministically ratchets a 192-bit client nonce to a fresh value on handshake fallback so
/// two `ClientHello` / `ClientConnect` attempts can never reuse the same `client_nonce`.
#[must_use]
pub(crate) fn ratchet_client_nonce(prev: &[u8; NONCE_ENTROPY_BYTES]) -> [u8; NONCE_ENTROPY_BYTES] {
    let digest = blake3::derive_key(KDF_CONTEXT_CLIENT_RATCHET, prev);
    let mut out = [0u8; NONCE_ENTROPY_BYTES];
    if let Some(prefix) = digest.get(..NONCE_ENTROPY_BYTES) {
        out.copy_from_slice(prefix);
    }
    out
}

/// Monotonic `#![no_std]` server salt generator producing strictly unique 192-bit
/// `server_session_salt` values for every newly issued `ServerAccept`.
#[derive(Clone)]
pub(crate) struct SaltGenerator {
    secret: [u8; 32],
    counter: u64,
}

impl Drop for SaltGenerator {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl SaltGenerator {
    #[must_use]
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        let mut h = blake3::Hasher::new_keyed(&seed);
        h.update(SALT_GEN_INIT_DOMAIN);
        let secret = *h.finalize().as_bytes();
        Self { secret, counter: 0 }
    }

    #[must_use]
    pub(crate) fn next_salt(&mut self) -> [u8; NONCE_ENTROPY_BYTES] {
        self.counter = self.counter.wrapping_add(1);
        if self.counter == 0 {
            let mut rk = blake3::Hasher::new_keyed(&self.secret);
            rk.update(SALT_GEN_REKEY_DOMAIN);
            self.secret = *rk.finalize().as_bytes();
            self.counter = 1;
        }
        let mut h = blake3::Hasher::new_keyed(&self.secret);
        h.update(SALT_GEN_STEP_DOMAIN);
        h.update(&self.counter.to_le_bytes());
        let digest = h.finalize();
        let mut out = [0u8; NONCE_ENTROPY_BYTES];
        if let Some(prefix) = digest.as_bytes().get(..NONCE_ENTROPY_BYTES) {
            out.copy_from_slice(prefix);
        }
        out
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

    /// Deterministically derives a stateless 24-byte `server_nonce` (cookie nonce) for
    /// `(epoch, addr, client_nonce)`.
    #[must_use]
    pub fn derive_server_nonce(
        &self,
        addr: UdpPeerAddr,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
    ) -> [u8; NONCE_ENTROPY_BYTES] {
        let mut hasher = blake3::Hasher::new_keyed(&self.current);
        hasher.update(COOKIE_NONCE_DOMAIN);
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

fn derive_fields(context: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for field in fields {
        hasher.update(field);
    }
    *hasher.finalize().as_bytes()
}
fn routing_id(context: &str, fields: &[&[u8]]) -> u64 {
    let digest = derive_fields(context, fields);
    let [a, b, c, d, e, f, g, h, ..] = digest;
    u64::from_le_bytes([a, b, c, d, e, f, g, h]) | 1
}
/// Handshake-stage keys derived from `(psk, epoch, client_nonce, cookie_nonce, cookie)`.
///
/// Binding `epoch` and `cookie` into `c2s_connect` ensures distinct `CookieChallenge` values
/// never share a ChaCha20-Poly1305 key, and binding `client_connect_tag` + `server_session_salt`
/// into `ServerAccept` guarantees full transcript commitment and zero `(key, nonce)` reuse.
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
    /// Derives handshake routing ID, `ClientConnect` AEAD cipher, and per-handshake base secret
    /// bound to `(psk, epoch, client_nonce, cookie_nonce, cookie)`.
    #[must_use]
    pub fn derive(
        psk: &UdpPsk,
        epoch: u64,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        cookie_nonce: &[u8; NONCE_ENTROPY_BYTES],
        cookie: &[u8; COOKIE_BYTES],
    ) -> Self {
        let epoch = epoch.to_le_bytes();
        let hs_conn_id = routing_id(
            KDF_CONTEXT_HS_CONN_ID,
            &[&epoch, client_nonce, cookie_nonce, cookie],
        );
        let id = hs_conn_id.to_le_bytes();
        let fields: &[&[u8]] = &[
            psk.as_bytes(),
            &epoch,
            client_nonce,
            cookie_nonce,
            cookie,
            &id,
        ];
        let mut raw = derive_fields(KDF_CONTEXT_HS_C2S, fields);
        let c2s_connect = ChaCha20Poly1305::new(&Key::from(raw));
        let accept_base_secret = derive_fields(KDF_CONTEXT_HS_ACCEPT_BASE, fields);
        raw.zeroize();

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

    /// Encrypts a `ServerAccept` payload under a fresh key bound to both `server_session_salt` and
    /// `client_connect_tag` (transcript commitment).
    pub fn encrypt_server_accept(
        &self,
        server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
        client_connect_tag: &[u8; AEAD_TAG_BYTES],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], CryptoError> {
        let cipher = self.accept_cipher(server_session_salt, client_connect_tag);
        let nonce = Nonce::from(build_nonce(ControlTag::ServerAcceptCtrl as u8, 0));
        let tag = cipher
            .encrypt_inout_detached(&nonce, aad, InOutBuf::from(buf))
            .map_err(|_| CryptoError::AuthFailed)?;
        let mut out = [0u8; AEAD_TAG_BYTES];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Decrypts a `ServerAccept` payload bound to `server_session_salt` and `client_connect_tag`.
    pub fn decrypt_server_accept(
        &self,
        server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
        client_connect_tag: &[u8; AEAD_TAG_BYTES],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<(), CryptoError> {
        let cipher = self.accept_cipher(server_session_salt, client_connect_tag);
        let nonce = Nonce::from(build_nonce(ControlTag::ServerAcceptCtrl as u8, 0));
        let parsed_tag = Tag::from(*tag);
        cipher
            .decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf), &parsed_tag)
            .map_err(|_| CryptoError::AuthFailed)
    }

    fn accept_cipher(
        &self,
        server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
        client_connect_tag: &[u8; AEAD_TAG_BYTES],
    ) -> ChaCha20Poly1305 {
        let mut h = blake3::Hasher::new_keyed(&self.accept_base_secret);
        h.update(KDF_CONTEXT_HS_S2C_ACCEPT);
        h.update(server_session_salt);
        h.update(client_connect_tag);
        let mut raw = *h.finalize().as_bytes();
        let cipher = ChaCha20Poly1305::new(&Key::from(raw));
        raw.zeroize();
        cipher
    }
}

/// Directional RFC 8439 ChaCha20-Poly1305 data-plane session cipher pair derived from
/// `(psk, client_nonce, cookie_nonce, server_session_salt, client_connect_tag)`.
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
    /// Derives a fresh per-session non-zero wire `conn_id` and independent `C2S` / `S2C` AEAD keys
    /// cryptographically bound to `server_session_salt` and the authenticated `client_connect_tag`.
    #[must_use]
    pub fn derive(
        psk: &UdpPsk,
        client_nonce: &[u8; NONCE_ENTROPY_BYTES],
        cookie_nonce: &[u8; NONCE_ENTROPY_BYTES],
        server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
        client_connect_tag: &[u8; AEAD_TAG_BYTES],
    ) -> Self {
        let conn_id = routing_id(
            KDF_CONTEXT_DATA_CONN_ID,
            &[
                client_nonce,
                cookie_nonce,
                server_session_salt,
                client_connect_tag,
            ],
        );
        let id = conn_id.to_le_bytes();
        let fields: &[&[u8]] = &[
            psk.as_bytes(),
            client_nonce,
            cookie_nonce,
            server_session_salt,
            client_connect_tag,
            &id,
        ];
        let mut c2s_raw = derive_fields(KDF_CONTEXT_DATA_C2S, fields);
        let mut s2c_raw = derive_fields(KDF_CONTEXT_DATA_S2C, fields);
        let c2s = ChaCha20Poly1305::new(&Key::from(c2s_raw));
        let s2c = ChaCha20Poly1305::new(&Key::from(s2c_raw));

        c2s_raw.zeroize();
        s2c_raw.zeroize();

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

    /// Longest unfilled gap in the authenticated receive window, excluding pre-session bits.
    pub(crate) fn longest_gap(&self) -> u16 {
        let mut gaps = !self.bitmap
            & u64::MAX
                .checked_shr(64u32.saturating_sub(self.highest.min(64) as u32))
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
fn streaming_kdf_matches_v1_transcripts() {
    let psk = UdpPsk::new([1; 32]);
    let (client, cookie_nonce, cookie, salt, tag) = ([2; 24], [3; 24], [4; 16], [5; 24], [6; 16]);
    let epoch = 0x12345678_u64;
    let hs = HandshakeKeys::derive(&psk, epoch, &client, &cookie_nonce, &cookie);
    let data = SessionKeys::derive(&psk, &client, &cookie_nonce, &salt, &tag);
    let hs_transcript = [
        epoch.to_le_bytes().as_slice(),
        &client,
        &cookie_nonce,
        &cookie,
    ]
    .concat();
    let data_transcript = [client.as_slice(), &cookie_nonce, &salt, &tag].concat();
    for (context, transcript, id) in [
        (
            KDF_CONTEXT_HS_CONN_ID,
            hs_transcript.as_slice(),
            hs.hs_conn_id(),
        ),
        (
            KDF_CONTEXT_DATA_CONN_ID,
            data_transcript.as_slice(),
            data.conn_id(),
        ),
    ] {
        let hash = blake3::derive_key(context, transcript);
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
        &hs_transcript,
        &hs.hs_conn_id().to_le_bytes(),
    ]
    .concat();
    let data_material = [
        psk.as_bytes().as_slice(),
        &data_transcript,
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
        let reference = ChaCha20Poly1305::new(&Key::from(blake3::derive_key(context, material)));
        let seal = |key: &ChaCha20Poly1305| {
            key.encrypt_inout_detached(
                &Nonce::from(build_nonce(domain, 0)),
                b"v1",
                InOutBuf::from([7u8; 5].as_mut_slice()),
            )
            .ok()
        };
        let expected = seal(&reference);
        assert!(expected.is_some());
        assert_eq!(seal(cipher), expected);
    }
}
