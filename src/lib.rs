//! The server side of Device Bound Session Credentials (DBSC) as a tower middleware.
//!
//! `DbscLayer` answers the registration and refresh requests of the browser, and gives every
//! other request a `Dbsc` handle. The app uses the handle to start a registration after a login,
//! to check that a request carries a valid bound cookie, and to end a session on logout.
//! `RequireBoundLayer` does that check for every route behind it.
//!
//! Browsers without DBSC never register, so their sessions stay `Bound::NotRegistered` and the
//! app treats them as before.

mod layer;
pub mod proof;
pub mod protocol;
mod require_bound;
pub mod store;
mod telemetry;

pub use jsonwebtoken::Algorithm;
pub use layer::{Bound, Dbsc, DbscConfig, DbscLayer, DbscService};
pub use protocol::ScopeRule;
pub use require_bound::{RequireBound, RequireBoundLayer};
pub use store::memory::{MemoryKeyStore, MemorySessionStore};
#[cfg(feature = "redis")]
pub use store::redis::{RedisKeyStore, RedisSessionStore};
pub use store::{DbscSession, KeyStore, PreviousCookie, SessionStore};
pub use telemetry::describe_metrics;

#[cfg(test)]
mod tests;
