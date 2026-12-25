//! Clock-skew-safe WebTransport self-signed certificate builder & SHA-256 hash extractor (ADR-0003).
//!
//! Avoids `wtransport::Identity::self_signed()`'s zero-backdating + exact 14-day ceiling cliff
//! by enforcing `not_before = now - 1h` and total validity strictly within `10..=13 days` so
//! Chrome, Firefox, and Safari accept `serverCertificateHashes` reliably across client clock skew.

use std::fmt;
use std::path::Path;

use wtransport::Identity;
use wtransport::tls::Sha256Digest;
use wtransport::tls::self_signed::time::{Duration as TimeDuration, OffsetDateTime};

/// Minimum recommended dev/LAN self-signed validity in days (ADR-0003).
pub const MIN_SELF_SIGNED_VALIDITY_DAYS: u8 = 10;
/// Maximum permitted dev/LAN self-signed validity in days (`<= 13` so `not_before = now - 1h`
/// keeps total certificate lifetime strictly `< 14` days for browser `serverCertificateHashes`).
pub const MAX_SELF_SIGNED_VALIDITY_DAYS: u8 = 13;
/// Clock-skew safety backdating applied to `not_before` (`1 hour`).
pub const CLOCK_SKEW_BACKDATE_HOURS: i64 = 1;

/// Errors returned when constructing or loading a WebTransport server TLS identity.
#[derive(Debug)]
pub enum IdentityError {
    /// Subject Alternative Names were empty or invalid.
    InvalidSan(String),
    /// Requested self-signed validity fell outside ADR-0003's `10..=13` day safe window.
    InvalidValidityDays(u8),
    /// Loaded identity had an empty certificate chain.
    EmptyCertificateChain,
    /// Filesystem or PEM parsing error while loading production certificates.
    PemLoad(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSan(s) => write!(f, "invalid subject alternative name: {s}"),
            Self::InvalidValidityDays(d) => write!(
                f,
                "self-signed validity {d}d outside safe browser window ({MIN_SELF_SIGNED_VALIDITY_DAYS}..={MAX_SELF_SIGNED_VALIDITY_DAYS}d)"
            ),
            Self::EmptyCertificateChain => f.write_str("TLS identity has no leaf certificate"),
            Self::PemLoad(e) => write!(f, "TLS identity PEM load error: {e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Verified WebTransport server identity paired with its leaf SHA-256 certificate hash and
/// validity timestamps for `serverCertificateHashes` browser pinning.
pub struct SelfSignedIdentity {
    identity: Identity,
    cert_sha256: [u8; 32],
    not_before_unix: i64,
    not_after_unix: i64,
}

impl SelfSignedIdentity {
    /// Generates an ADR-0003 compliant ECDSA P-256 self-signed identity for dev/LAN WebTransport:
    /// - `not_before = now_utc - 1 hour` (clock-skew backdating)
    /// - `validity_days` strictly validated in `10..=13` (keeps total span `< 14` days for W3C WebTransport)
    pub fn build_dev_lan<I, S>(
        subject_alt_names: I,
        validity_days: u8,
    ) -> Result<Self, IdentityError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        if !(MIN_SELF_SIGNED_VALIDITY_DAYS..=MAX_SELF_SIGNED_VALIDITY_DAYS).contains(&validity_days)
        {
            return Err(IdentityError::InvalidValidityDays(validity_days));
        }
        let sans: Vec<String> = subject_alt_names
            .into_iter()
            .map(|s| s.as_ref().to_owned())
            .collect();
        if sans.is_empty() {
            return Err(IdentityError::InvalidSan(
                "at least one SAN is required".to_owned(),
            ));
        }
        let not_before = OffsetDateTime::now_utc() - TimeDuration::hours(CLOCK_SKEW_BACKDATE_HOURS);
        let not_after = not_before + TimeDuration::days(i64::from(validity_days));

        let identity = Identity::self_signed_builder()
            .subject_alt_names(&sans)
            .not_before(not_before)
            .not_after(not_after)
            .build()
            .map_err(|e| IdentityError::InvalidSan(format!("{e:?}")))?;

        let leaf = identity
            .certificate_chain()
            .as_slice()
            .first()
            .ok_or(IdentityError::EmptyCertificateChain)?;
        let cert_sha256 = *leaf.hash().as_ref();

        Ok(Self {
            identity,
            cert_sha256,
            not_before_unix: not_before.unix_timestamp(),
            not_after_unix: not_after.unix_timestamp(),
        })
    }

    /// Loads a production CA/ACME PEM certificate chain and private key asynchronously.
    pub async fn load_pemfiles(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self, IdentityError> {
        let identity = Identity::load_pemfiles(cert_path, key_path)
            .await
            .map_err(|e| IdentityError::PemLoad(format!("{e}")))?;
        let leaf = identity
            .certificate_chain()
            .as_slice()
            .first()
            .ok_or(IdentityError::EmptyCertificateChain)?;
        let cert_sha256 = *leaf.hash().as_ref();
        Ok(Self {
            identity,
            cert_sha256,
            not_before_unix: 0,
            not_after_unix: 0,
        })
    }

    /// Raw 32-byte SHA-256 digest of the leaf DER certificate (ready for browser `serverCertificateHashes`).
    #[inline]
    #[must_use]
    pub const fn cert_sha256(&self) -> [u8; 32] {
        self.cert_sha256
    }

    /// `wtransport::tls::Sha256Digest` for native client hash pinning.
    #[inline]
    #[must_use]
    pub fn wt_digest(&self) -> Sha256Digest {
        Sha256Digest::new(self.cert_sha256)
    }

    /// Clones the underlying `wtransport::Identity` for server startup.
    #[inline]
    #[must_use]
    pub fn clone_identity(&self) -> Identity {
        self.identity.clone_identity()
    }

    /// Consumes this wrapper and returns the underlying `wtransport::Identity`.
    #[inline]
    #[must_use]
    pub fn into_identity(self) -> Identity {
        self.identity
    }

    /// `not_before` UNIX timestamp in seconds (`0` when loaded from external PEM files).
    #[inline]
    #[must_use]
    pub const fn not_before_unix(&self) -> i64 {
        self.not_before_unix
    }

    /// `not_after` UNIX timestamp in seconds (`0` when loaded from external PEM files).
    #[inline]
    #[must_use]
    pub const fn not_after_unix(&self) -> i64 {
        self.not_after_unix
    }
}
