//! Where the sessions, challenges and keys live. Apps pick an implementation, the memory one or
//! the Redis one, or write their own.

use std::future::Future;
use std::time::Duration;

use jsonwebtoken::Algorithm;
use jsonwebtoken::jwk::Jwk;
use serde::{Deserialize, Serialize};

pub mod memory;
#[cfg(feature = "redis")]
pub mod redis;

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "DBSC store: {}", self.0)
  }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// A device bound session. The key lives in the `KeyStore` under the same id.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DbscSession {
  pub id: String,
  /// The app's own session, for example its session cookie's id.
  pub binding: String,
  pub algorithm: Algorithm,
  /// SHA-256 of the current bound cookie value. The value itself is never stored.
  pub cookie_hash: [u8; 32],
  /// Unix seconds.
  pub cookie_expires: u64,
  /// The cookie before the last refresh. It stays valid a little longer, for the requests that
  /// were already on their way with it.
  #[serde(default)]
  pub previous_cookie: Option<PreviousCookie>,
  /// Unix seconds.
  pub expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct PreviousCookie {
  pub hash: [u8; 32],
  /// Unix seconds.
  pub expires: u64,
}

/// Sessions, their binding to the app's sessions, challenges and registration tokens.
pub trait SessionStore: Clone + Send + Sync + 'static {
  /// Also indexes the session by its binding, replacing an earlier session of the same binding.
  fn create(&self, session: &DbscSession) -> impl Future<Output = Result<()>> + Send;
  fn get(&self, id: &str) -> impl Future<Output = Result<Option<DbscSession>>> + Send;
  fn find_by_binding(&self, binding: &str) -> impl Future<Output = Result<Option<String>>> + Send;
  /// Replaces a session and keeps its expiry. A session that is gone stays gone.
  fn update(&self, session: &DbscSession) -> impl Future<Output = Result<()>> + Send;
  /// Removes the session and its binding.
  fn delete(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

  /// A challenge belongs to a session id, or to a registration token before the session exists.
  fn add_challenge(
    &self,
    owner: &str,
    challenge: &str,
    ttl: Duration,
  ) -> impl Future<Output = Result<()>> + Send;
  /// True only once for each challenge that was added and has not expired.
  fn take_challenge(
    &self,
    owner: &str,
    challenge: &str,
  ) -> impl Future<Output = Result<bool>> + Send;

  fn add_registration(
    &self,
    token: &str,
    binding: &str,
    ttl: Duration,
  ) -> impl Future<Output = Result<()>> + Send;
  /// The binding of a registration token, only once.
  fn take_registration(&self, token: &str) -> impl Future<Output = Result<Option<String>>> + Send;
}

/// The public keys of the sessions.
pub trait KeyStore: Clone + Send + Sync + 'static {
  fn put(
    &self,
    session_id: &str,
    key: &Jwk,
    ttl: Duration,
  ) -> impl Future<Output = Result<()>> + Send;
  fn get(&self, session_id: &str) -> impl Future<Output = Result<Option<Jwk>>> + Send;
  fn delete(&self, session_id: &str) -> impl Future<Output = Result<()>> + Send;
}

/// Contract tests that every store implementation must pass.
#[cfg(test)]
pub(crate) mod contract {
  use super::*;
  use std::time::{SystemTime, UNIX_EPOCH};

  fn now() -> u64 {
    SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .unwrap()
      .as_secs()
  }

  pub fn session(id: &str, binding: &str) -> DbscSession {
    DbscSession {
      id: id.into(),
      binding: binding.into(),
      algorithm: Algorithm::ES256,
      cookie_hash: [1; 32],
      cookie_expires: now() + 600,
      previous_cookie: None,
      expires: now() + 3600,
    }
  }

  /// `prefix` keeps the runs apart in a shared store.
  pub async fn sessions(store: impl SessionStore, prefix: &str) {
    let id = format!("{prefix}-session");
    let binding = format!("{prefix}-binding");
    assert_eq!(store.get(&id).await.unwrap(), None);
    store.create(&session(&id, &binding)).await.unwrap();
    assert_eq!(store.get(&id).await.unwrap(), Some(session(&id, &binding)));
    assert_eq!(
      store.find_by_binding(&binding).await.unwrap(),
      Some(id.clone())
    );

    let mut updated = session(&id, &binding);
    updated.cookie_hash = [2; 32];
    updated.previous_cookie = Some(PreviousCookie {
      hash: [1; 32],
      expires: 42,
    });
    store.update(&updated).await.unwrap();
    assert_eq!(store.get(&id).await.unwrap(), Some(updated));
    let gone = format!("{prefix}-gone");
    store.update(&session(&gone, &binding)).await.unwrap();
    assert_eq!(
      store.get(&gone).await.unwrap(),
      None,
      "update does not create"
    );

    let replacement = format!("{prefix}-replacement");
    store
      .create(&session(&replacement, &binding))
      .await
      .unwrap();
    assert_eq!(
      store.find_by_binding(&binding).await.unwrap(),
      Some(replacement.clone())
    );
    assert_eq!(
      store.get(&id).await.unwrap(),
      None,
      "the earlier session of the binding is gone"
    );

    store.delete(&replacement).await.unwrap();
    assert_eq!(store.get(&replacement).await.unwrap(), None);
    assert_eq!(store.find_by_binding(&binding).await.unwrap(), None);
  }

  pub async fn challenges(store: impl SessionStore, prefix: &str) {
    let owner = format!("{prefix}-owner");
    let ttl = Duration::from_secs(60);
    store.add_challenge(&owner, "c1", ttl).await.unwrap();
    store.add_challenge(&owner, "c2", ttl).await.unwrap();
    assert!(!store.take_challenge("someone-else", "c1").await.unwrap());
    assert!(
      store.take_challenge(&owner, "c2").await.unwrap(),
      "an older challenge stays valid"
    );
    assert!(store.take_challenge(&owner, "c1").await.unwrap());
    assert!(
      !store.take_challenge(&owner, "c1").await.unwrap(),
      "a challenge is single use"
    );

    store
      .add_challenge(&owner, "short", Duration::from_secs(1))
      .await
      .unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(
      !store.take_challenge(&owner, "short").await.unwrap(),
      "an expired challenge"
    );

    let token = format!("{prefix}-token");
    store
      .add_registration(&token, "binding", ttl)
      .await
      .unwrap();
    assert_eq!(
      store.take_registration(&token).await.unwrap().as_deref(),
      Some("binding")
    );
    assert_eq!(
      store.take_registration(&token).await.unwrap(),
      None,
      "a token is single use"
    );
  }

  pub async fn keys(store: impl KeyStore, prefix: &str) {
    let id = format!("{prefix}-key");
    let key: Jwk = serde_json::from_value(serde_json::json!({
      "kty": "EC", "crv": "P-256",
      "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
      "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    }))
    .unwrap();
    assert!(store.get(&id).await.unwrap().is_none());
    store.put(&id, &key, Duration::from_secs(60)).await.unwrap();
    assert_eq!(store.get(&id).await.unwrap(), Some(key));
    store.delete(&id).await.unwrap();
    assert!(store.get(&id).await.unwrap().is_none());
  }
}
