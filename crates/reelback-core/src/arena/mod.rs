//! Mode A rollback over the fast lane. Every header identifies the *sender's*
//! player slot. Bind transport sessions explicitly before accepting peer data.
mod peer;
mod room;
mod wire;
pub use peer::PeerInputAckState;
pub use room::*;
pub use wire::*;
