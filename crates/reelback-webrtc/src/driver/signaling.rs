//! Host-owned signaling and ICE gathering for data-only sessions.
use super::{WebRtcError, WebRtcSession};
use str0m::Candidate;

/// STUN/TURN endpoints used by the host gatherer. The Sans-IO driver never
/// resolves URLs, authenticates to TURN, or manages relay allocations itself.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IceServerConfig {
    /// STUN, STUNS, TURN or TURNS URLs.
    pub urls: Vec<String>,
    /// Optional TURN username.
    pub username: Option<String>,
    /// Optional TURN credential. Keep this outside public SDP and logs.
    pub credential: Option<String>,
}
impl std::fmt::Debug for IceServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IceServerConfig")
            .field("urls", &self.urls)
            .finish_non_exhaustive()
    }
}

/// Owned signaling values for a host-defined codec and authenticated signaling channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalingMessage {
    /// Local description from the offerer.
    OfferSdp(String),
    /// Local description from the answerer.
    AnswerSdp(String),
    /// One trickled candidate, optionally scoped by the signaling peer.
    IceCandidate {
        /// SDP candidate attribute value without the a= prefix.
        candidate: String,
        /// Associated media section ID.
        sdp_mid: Option<String>,
        /// Zero-based media section index.
        sdp_mline_index: Option<u16>,
    },
    /// Gathering completed for the current ICE generation.
    EndOfCandidates,
}
impl SignalingMessage {
    /// Wrap an offer SDP.
    pub fn offer(sdp: impl Into<String>) -> Self {
        Self::OfferSdp(sdp.into())
    }
    /// Wrap an answer SDP.
    pub fn answer(sdp: impl Into<String>) -> Self {
        Self::AnswerSdp(sdp.into())
    }
    /// Trickle a candidate for the single data section.
    pub fn ice_candidate(candidate: impl Into<String>) -> Self {
        Self::IceCandidate {
            candidate: candidate.into(),
            sdp_mid: None,
            sdp_mline_index: Some(0),
        }
    }
}

impl WebRtcSession {
    pub(super) fn register_remote(&mut self, sdp: &str) -> Result<(), WebRtcError> {
        if sdp.len() > crate::MAX_SDP_BYTES {
            return Err(WebRtcError::InvalidCandidate("candidate too large".into()));
        }
        let value = sdp.trim();
        let candidate = Candidate::from_sdp_string(value.strip_prefix("a=").unwrap_or(value))
            .map_err(|e| WebRtcError::InvalidCandidate(e.to_string()))?;
        self.rtc.add_remote_candidate(candidate);
        self.needs_drain = true;
        Ok(())
    }

    pub(super) fn register_local(&mut self, candidate: Candidate) -> Result<(), WebRtcError> {
        let Some(candidate) = self.rtc.add_local_candidate(candidate) else {
            return Err(WebRtcError::InvalidCandidate(
                "candidate ignored by ICE agent".into(),
            ));
        };
        let sdp = candidate.to_sdp_string();
        if !self.local_candidates.contains(&sdp) {
            self.local_candidates.push(sdp);
        }
        self.needs_drain = true;
        Ok(())
    }
}
