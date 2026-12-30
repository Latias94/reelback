//! Mode A rollback over the fast lane. Every header identifies the *sender's*
//! player slot. Bind transport sessions explicitly before accepting peer data.
mod desync;
mod peer;
mod room;
mod sync;
mod wire;
pub use peer::PeerInputAckState;
pub use room::*;
pub use sync::*;
pub use wire::*;
